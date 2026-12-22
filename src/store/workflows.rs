//! Durable workflow runs and their step journal.
//!
//! Values, errors, and scripts are stored as given: callers scrub secrets first.
//! All timestamps are unix milliseconds.

use rusqlite::types::{Assign, FromSql, FromSqlError, FromSqlResult, ToSql, Type, ValueRef};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use super::{Store, StoreError, sha256_hex};
use crate::clock::unix_millis as now_ms;

/// Defines an enum stored as lowercase text in SQLite and in JSON.
macro_rules! text_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "lowercase")]
        pub enum $name {
            $($(#[$vdoc])* $variant),+
        }

        impl $name {
            /// The stored text form.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }

        impl ToSql for $name {
            fn to_sql(&self, assign: Assign<'_>) -> rusqlite::Result<()> {
                self.as_str().to_sql(assign)
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                match value.as_str()? {
                    $($text => Ok(Self::$variant),)+
                    other => Err(FromSqlError::Other(
                        format!("unknown {} \"{other}\"", stringify!($name)).into(),
                    )),
                }
            }
        }
    };
}

text_enum!(
    /// Lifecycle state of a workflow run.
    RunStatus {
        Running => "running",
        Suspended => "suspended",
        Completed => "completed",
        Failed => "failed",
        Cancelled => "cancelled",
    }
);

text_enum!(
    /// What a journaled step is.
    StepKind {
        Run => "run",
        Sleep => "sleep",
        Signal => "signal",
    }
);

text_enum!(
    /// State of a journaled step.
    StepStatus {
        Pending => "pending",
        Done => "done",
        Failed => "failed",
    }
);

/// A row of `workflow_runs`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WorkflowRun {
    pub run_id: String,
    pub script_sha256: String,
    pub script: String,
    pub status: RunStatus,
    pub claim_owner: Option<String>,
    pub claim_expires_at_ms: Option<i64>,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// A row of `workflow_journal`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JournalEntry {
    pub seq: u32,
    pub name: String,
    pub kind: StepKind,
    pub status: StepStatus,
    pub value: Option<Value>,
    pub error: Option<String>,
    pub wake_at_ms: Option<i64>,
    pub updated_at_ms: i64,
}

/// A run together with its journal in seq order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WorkflowDetail {
    pub run: WorkflowRun,
    pub journal: Vec<JournalEntry>,
}

/// The step a run is waiting on: its lowest-seq pending step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitingStep {
    pub seq: u32,
    pub kind: StepKind,
    pub name: String,
    pub wake_at_ms: Option<i64>,
}

/// One line of the run list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkflowSummary {
    pub run_id: String,
    pub status: RunStatus,
    pub waiting: Option<WaitingStep>,
    pub updated_at_ms: i64,
}

/// What a successful claim hands the caller.
#[derive(Debug, Clone, PartialEq)]
pub enum Claim {
    /// The caller owns the run. Carries the journal in seq order, empty for a
    /// fresh run.
    Run(Vec<JournalEntry>),
    /// The run completed earlier; nothing was claimed.
    Finished(Value),
}

/// How a step ended.
#[derive(Debug, Clone, PartialEq)]
pub enum StepOutcome {
    Done(Value),
    Failed(String),
}

/// How the claim holder leaves a run.
#[derive(Debug, Clone, PartialEq)]
pub enum RunOutcome {
    Completed(Value),
    Failed(String),
    Suspended,
}

/// Renders control, format and default-ignorable characters as Rust escapes, so shown
/// text cannot hide content or drive or reorder the terminal or prompt it appears in.
pub fn escape_control(text: &str) -> String {
    escape_where(text, is_hidden)
}

/// [`escape_control`] for multi-line text: newlines and tabs keep their layout.
pub fn escape_keeping_layout(text: &str) -> String {
    escape_where(text, |c| c != '\n' && c != '\t' && is_hidden(c))
}

fn escape_where(text: &str, escape: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if escape(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Control characters, plus Unicode format (Cf), line and paragraph separator, and
/// default-ignorable characters.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Errors from workflow store operations.
#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error(
        "workflow run \"{}\" was started by a different script (sha256 {stored_sha256}); use a new runId",
        escape_control(run_id)
    )]
    ScriptMismatch {
        run_id: String,
        stored_sha256: String,
    },
    #[error(
        "workflow run \"{}\" is executing in another call; retry after it returns",
        escape_control(run_id)
    )]
    Busy { run_id: String },
    #[error("workflow run \"{}\" is cancelled", escape_control(run_id))]
    Cancelled { run_id: String },
    #[error(
        "workflow run \"{}\" is failed: {}",
        escape_control(run_id),
        escape_control(error)
    )]
    Failed { run_id: String, error: String },
    #[error(
        "workflow run \"{}\" is {}; nothing to cancel",
        escape_control(run_id),
        status.as_str()
    )]
    NotCancellable { run_id: String, status: RunStatus },
    #[error(
        "workflow run \"{}\" is no longer claimed by this call",
        escape_control(run_id)
    )]
    ClaimLost { run_id: String },
    #[error(
        "workflow step name \"{}\" is already used in run \"{}\"",
        escape_control(name),
        escape_control(run_id)
    )]
    StepNameUsed { run_id: String, name: String },
    #[error(
        "workflow run \"{}\" has no pending step \"{}\"",
        escape_control(run_id),
        escape_control(name)
    )]
    NoPendingStep { run_id: String, name: String },
    #[error(
        "workflow run \"{}\" is {}; its steps cannot be resolved",
        escape_control(run_id),
        status.as_str()
    )]
    NotResolvable { run_id: String, status: RunStatus },
    #[error("workflow run \"{}\" not found", escape_control(run_id))]
    NotFound { run_id: String },
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<rusqlite::Error> for WorkflowError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

/// Deletes completed, failed, and cancelled runs last updated before `cutoff_ms`,
/// journal first. A pruned `run_id` is free: claiming it starts a new run.
pub(super) fn prune_finished(conn: &Connection, cutoff_ms: i64) -> rusqlite::Result<()> {
    for sql in [
        "DELETE FROM workflow_journal WHERE run_id IN (
             SELECT run_id FROM workflow_runs
             WHERE status IN (?1, ?2, ?3) AND updated_at_ms < ?4
         )",
        "DELETE FROM workflow_runs WHERE status IN (?1, ?2, ?3) AND updated_at_ms < ?4",
    ] {
        conn.execute(
            sql,
            params![
                RunStatus::Completed,
                RunStatus::Failed,
                RunStatus::Cancelled,
                cutoff_ms
            ],
        )?;
    }
    Ok(())
}

impl Store {
    /// Claims `run_id` for `owner` for `lease_ms`, creating the run if absent.
    ///
    /// Succeeds on an absent or suspended run, or a running one whose lease has
    /// expired. A completed run returns [`Claim::Finished`] without claiming.
    pub fn claim_workflow(
        &self,
        run_id: &str,
        script: &str,
        owner: &str,
        lease_ms: u64,
    ) -> Result<Claim, WorkflowError> {
        let sha256 = sha256_hex(script.as_bytes());
        let now = now_ms();
        let expires = now.saturating_add(i64::try_from(lease_ms).unwrap_or(i64::MAX));
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        // The compare-and-swap. It writes first, so the transaction holds the
        // write lock while the reads below classify the outcome.
        let claimed = tx.execute(
            "INSERT INTO workflow_runs (run_id, script_sha256, script, status, claim_owner,
                 claim_expires_at_ms, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
             ON CONFLICT(run_id) DO UPDATE SET
                 status = excluded.status,
                 claim_owner = excluded.claim_owner,
                 claim_expires_at_ms = excluded.claim_expires_at_ms,
                 updated_at_ms = excluded.updated_at_ms
             WHERE script_sha256 = excluded.script_sha256
                 AND (status = ?8 OR (status = ?4 AND claim_expires_at_ms <= ?7))",
            params![
                run_id,
                sha256,
                script,
                RunStatus::Running,
                owner,
                expires,
                now,
                RunStatus::Suspended
            ],
        )?;
        if claimed == 1 {
            let journal = journal(&tx, run_id)?;
            tx.commit()?;
            return Ok(Claim::Run(journal));
        }

        let run = run(&tx, run_id)?;
        let run_id = run.run_id;
        if run.script_sha256 != sha256 {
            return Err(WorkflowError::ScriptMismatch {
                run_id,
                stored_sha256: run.script_sha256,
            });
        }
        match run.status {
            RunStatus::Completed => Ok(Claim::Finished(run.result.unwrap_or(Value::Null))),
            RunStatus::Failed => Err(WorkflowError::Failed {
                run_id,
                error: run.error.unwrap_or_default(),
            }),
            RunStatus::Cancelled => Err(WorkflowError::Cancelled { run_id }),
            RunStatus::Running | RunStatus::Suspended => Err(WorkflowError::Busy { run_id }),
        }
    }

    /// Appends a pending step, only while `owner` still holds the run's claim,
    /// so a run cancelled or reclaimed mid-execute journals no new step.
    pub fn append_step(
        &self,
        run_id: &str,
        owner: &str,
        seq: u32,
        name: &str,
        kind: StepKind,
        wake_at_ms: Option<i64>,
    ) -> Result<(), WorkflowError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let inserted = conn.execute(
            "INSERT INTO workflow_journal (run_id, seq, name, kind, status, wake_at_ms, updated_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
             WHERE EXISTS (
                 SELECT 1 FROM workflow_runs WHERE run_id = ?1 AND status = ?8 AND claim_owner = ?9
             )
             ON CONFLICT(run_id, name) DO NOTHING",
            params![
                run_id,
                seq,
                name,
                kind,
                StepStatus::Pending,
                wake_at_ms,
                now_ms(),
                RunStatus::Running,
                owner
            ],
        )?;
        if inserted == 1 {
            return Ok(());
        }
        let run = run(&conn, run_id)?;
        let run_id = run.run_id;
        if run.status == RunStatus::Cancelled {
            return Err(WorkflowError::Cancelled { run_id });
        }
        if run.status != RunStatus::Running || run.claim_owner.as_deref() != Some(owner) {
            return Err(WorkflowError::ClaimLost { run_id });
        }
        Err(WorkflowError::StepNameUsed {
            run_id,
            name: name.to_owned(),
        })
    }

    /// Settles the pending step at `seq`. Returns `false` if it is no longer pending.
    pub fn settle_step(
        &self,
        run_id: &str,
        seq: u32,
        outcome: &StepOutcome,
    ) -> Result<bool, WorkflowError> {
        let (status, value_json, error) = step_columns(outcome)?;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let settled = conn.execute(
            "UPDATE workflow_journal
             SET status = ?1, value_json = ?2, error = ?3, updated_at_ms = ?4
             WHERE run_id = ?5 AND seq = ?6 AND status = ?7",
            params![
                status,
                value_json,
                error,
                now_ms(),
                run_id,
                seq,
                StepStatus::Pending
            ],
        )?;
        Ok(settled == 1)
    }

    /// Releases the claim held by `owner`. Returns `false`, changing nothing, if
    /// `owner` no longer holds it (cancelled or reclaimed).
    pub fn release_workflow(
        &self,
        run_id: &str,
        owner: &str,
        outcome: &RunOutcome,
    ) -> Result<bool, WorkflowError> {
        let (status, result_json, error) = match outcome {
            RunOutcome::Completed(value) => (RunStatus::Completed, Some(to_json(value)?), None),
            RunOutcome::Failed(error) => (RunStatus::Failed, None, Some(error)),
            RunOutcome::Suspended => (RunStatus::Suspended, None, None),
        };
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let released = conn.execute(
            "UPDATE workflow_runs
             SET status = ?1, result_json = ?2, error = ?3, claim_owner = NULL,
                 claim_expires_at_ms = NULL, updated_at_ms = ?4
             WHERE run_id = ?5 AND claim_owner = ?6",
            params![status, result_json, error, now_ms(), run_id, owner],
        )?;
        Ok(released == 1)
    }

    /// Settles the pending step called `name` of a running or suspended run.
    pub fn resolve_step(
        &self,
        run_id: &str,
        name: &str,
        outcome: &StepOutcome,
    ) -> Result<(), WorkflowError> {
        let (status, value_json, error) = step_columns(outcome)?;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let resolved = conn.execute(
            "UPDATE workflow_journal
             SET status = ?1, value_json = ?2, error = ?3, updated_at_ms = ?4
             WHERE run_id = ?5 AND name = ?6 AND status = ?7
               AND EXISTS (
                   SELECT 1 FROM workflow_runs WHERE run_id = ?5 AND status IN (?8, ?9)
               )",
            params![
                status,
                value_json,
                error,
                now_ms(),
                run_id,
                name,
                StepStatus::Pending,
                RunStatus::Running,
                RunStatus::Suspended
            ],
        )?;
        if resolved == 1 {
            return Ok(());
        }
        let run = run(&conn, run_id)?;
        if !matches!(run.status, RunStatus::Running | RunStatus::Suspended) {
            return Err(WorkflowError::NotResolvable {
                run_id: run.run_id,
                status: run.status,
            });
        }
        Err(WorkflowError::NoPendingStep {
            run_id: run_id.to_owned(),
            name: name.to_owned(),
        })
    }

    /// Cancels a running or suspended run; cancelling a cancelled run is a no-op.
    pub fn cancel_workflow(&self, run_id: &str) -> Result<(), WorkflowError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let cancelled = conn.execute(
            "UPDATE workflow_runs
             SET status = ?1, claim_owner = NULL, claim_expires_at_ms = NULL, updated_at_ms = ?2
             WHERE run_id = ?3 AND status IN (?4, ?5)",
            params![
                RunStatus::Cancelled,
                now_ms(),
                run_id,
                RunStatus::Running,
                RunStatus::Suspended
            ],
        )?;
        if cancelled == 1 {
            return Ok(());
        }
        let run = run(&conn, run_id)?;
        if run.status == RunStatus::Cancelled {
            return Ok(());
        }
        Err(WorkflowError::NotCancellable {
            run_id: run.run_id,
            status: run.status,
        })
    }

    /// Lists all runs, most recently updated first.
    pub fn list_workflows(&self) -> Result<Vec<WorkflowSummary>, WorkflowError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT r.run_id, r.status, r.updated_at_ms, j.seq, j.kind, j.name, j.wake_at_ms
             FROM workflow_runs r
             LEFT JOIN workflow_journal j ON j.run_id = r.run_id AND j.seq = (
                 SELECT MIN(seq) FROM workflow_journal WHERE run_id = r.run_id AND status = ?1
             )
             ORDER BY r.updated_at_ms DESC, r.rowid DESC",
        )?;
        let rows = stmt.query_map(params![StepStatus::Pending], |row| {
            let waiting = match row.get::<_, Option<u32>>(3)? {
                Some(seq) => Some(WaitingStep {
                    seq,
                    kind: row.get(4)?,
                    name: row.get(5)?,
                    wake_at_ms: row.get(6)?,
                }),
                None => None,
            };
            Ok(WorkflowSummary {
                run_id: row.get(0)?,
                status: row.get(1)?,
                updated_at_ms: row.get(2)?,
                waiting,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns a run and its journal.
    pub fn inspect_workflow(&self, run_id: &str) -> Result<WorkflowDetail, WorkflowError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        // One read snapshot, so the run and its journal agree.
        let tx = conn.transaction()?;
        Ok(WorkflowDetail {
            run: run(&tx, run_id)?,
            journal: journal(&tx, run_id)?,
        })
    }
}

fn run(conn: &Connection, run_id: &str) -> Result<WorkflowRun, WorkflowError> {
    conn.query_row(
        "SELECT run_id, script_sha256, script, status, claim_owner, claim_expires_at_ms,
             result_json, error, created_at_ms, updated_at_ms
         FROM workflow_runs WHERE run_id = ?1",
        params![run_id],
        |row| {
            Ok(WorkflowRun {
                run_id: row.get(0)?,
                script_sha256: row.get(1)?,
                script: row.get(2)?,
                status: row.get(3)?,
                claim_owner: row.get(4)?,
                claim_expires_at_ms: row.get(5)?,
                result: json_column(row, 6)?,
                error: row.get(7)?,
                created_at_ms: row.get(8)?,
                updated_at_ms: row.get(9)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| WorkflowError::NotFound {
        run_id: run_id.to_owned(),
    })
}

fn journal(conn: &Connection, run_id: &str) -> Result<Vec<JournalEntry>, WorkflowError> {
    let mut stmt = conn.prepare(
        "SELECT seq, name, kind, status, value_json, error, wake_at_ms, updated_at_ms
         FROM workflow_journal WHERE run_id = ?1 ORDER BY seq",
    )?;
    let rows = stmt.query_map(params![run_id], |row| {
        Ok(JournalEntry {
            seq: row.get(0)?,
            name: row.get(1)?,
            kind: row.get(2)?,
            status: row.get(3)?,
            value: json_column(row, 4)?,
            error: row.get(5)?,
            wake_at_ms: row.get(6)?,
            updated_at_ms: row.get(7)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn json_column(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<Value>> {
    let Some(text) = row.get::<_, Option<String>>(index)? else {
        return Ok(None);
    };
    serde_json::from_str(&text).map(Some).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

fn to_json(value: &Value) -> Result<String, StoreError> {
    Ok(serde_json::to_string(value)?)
}

/// The `status`, `value_json`, and `error` columns for a settled step.
fn step_columns(
    outcome: &StepOutcome,
) -> Result<(StepStatus, Option<String>, Option<&str>), StoreError> {
    Ok(match outcome {
        StepOutcome::Done(value) => (StepStatus::Done, Some(to_json(value)?), None),
        StepOutcome::Failed(error) => (StepStatus::Failed, None, Some(error)),
    })
}
