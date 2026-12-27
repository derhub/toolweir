//! Append-only event log. Each append is one `BEGIN IMMEDIATE` transaction that
//! checks the lease epoch, assigns the next dense `seq`, writes the projections, and
//! inserts the event; a refused append writes nothing.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use tw_model::{
    Body, CallId, Class, EarlierSend, EffectEvent, EffectKey, Event, LineageId, MODEL_VERSION,
    Outcome, Resolution, Resolver, RunEnd, RunId, Seq, StepKey, WallMs,
};

use crate::lease::{self, Epoch};
use crate::ledger::{self, EffectRow, EffectState, RepeatCheck, Reservation};
use crate::{Store, StoreError, corrupt, now};

/// Result of an append that passed the epoch check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
#[expect(
    clippy::large_enum_variant,
    reason = "returned once per append and never collected"
)]
pub enum Appended {
    Recorded(Event),
    /// A class Write `Intended` whose effect key the ledger already holds; nothing
    /// was written.
    DuplicateBlocked,
    /// [`Store::append_send`] only: another run sent the same content; nothing was written.
    Repeats(EarlierSend),
}

impl Store {
    pub fn append(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        body: Body,
    ) -> Result<Appended, StoreError> {
        self.append_checked(run, epoch, body, None)
    }

    /// Appends the `Intended` of a new send. A write whose content another run sent is
    /// held back per `check`, in the transaction that reserves it, so of two runs racing
    /// to send the same content one sees the other.
    pub fn append_send(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        body: Body,
        check: RepeatCheck<'_>,
    ) -> Result<Appended, StoreError> {
        self.append_checked(run, epoch, body, Some(check))
    }

    fn append_checked(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        body: Body,
        check: Option<RepeatCheck<'_>>,
    ) -> Result<Appended, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        lease::check_epoch(&tx, run, epoch)?;
        let at = now();
        if let Reservation::DuplicateBlocked = project(&tx, run, at, &body)? {
            return Ok(Appended::DuplicateBlocked);
        }
        if let Some(check) = check
            && let Body::Effect(EffectEvent::Intended {
                class: Class::Write,
                content,
                ..
            }) = &body
            && let Some(earlier) = ledger::earlier_send(&tx, content, run, check)?
        {
            return Ok(Appended::Repeats(earlier));
        }
        let event = insert_event(&tx, run, at, body)?;
        tx.commit()?;
        Ok(Appended::Recorded(event))
    }

    /// Appends the `RunStarted` of the fork `run` and ends its unfinished `parent` as
    /// superseded by it, in one transaction, so never both can go on or neither.
    pub fn append_superseding(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        started: Body,
        parent: (&RunId, Epoch),
    ) -> Result<Event, StoreError> {
        let (parent, parent_epoch) = parent;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        lease::check_epoch(&tx, run, epoch)?;
        lease::check_epoch(&tx, parent, parent_epoch)?;
        let at = now();
        project(&tx, run, at, &started)?;
        let event = insert_event(&tx, run, at, started)?;
        let end = RunEnd::Superseded(run.clone());
        let finished = Body::Finished { end };
        project(&tx, parent, at, &finished)?;
        insert_event(&tx, parent, at, finished)?;
        tx.commit()?;
        Ok(event)
    }

    /// Every event of `run` in `seq` order.
    pub fn read_run(&self, run: &RunId) -> Result<Vec<Event>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, at, v, body FROM events WHERE run = ?1 ORDER BY seq")?;
        let rows = stmt.query_map(params![run.as_str()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (seq, at, v, body) = row?;
            Ok(Event {
                run: run.clone(),
                seq: seq_from_column(seq)?,
                at: WallMs::new(at),
                v: u16::try_from(v).map_err(|_| corrupt("model version", v))?,
                body: serde_json::from_str(&body)?,
            })
        })
        .collect()
    }
}

/// One row of the `runs` projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub run: RunId,
    pub lineage: LineageId,
    /// `running`, `suspended`, `completed`, `failed`, `diverged`, or
    /// `superseded`.
    pub state: String,
    pub started_at: WallMs,
}

impl Store {
    /// Every run, most recently started first.
    pub fn list_runs(&self) -> Result<Vec<RunSummary>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT run, lineage, state, started_at FROM runs ORDER BY started_at DESC, run",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (run, lineage, state, started_at) = row?;
            Ok(RunSummary {
                run: RunId::parse(&run).map_err(|_| corrupt("run id", run))?,
                lineage: LineageId::parse(&lineage).map_err(|_| corrupt("lineage id", lineage))?,
                state,
                started_at: WallMs::new(started_at),
            })
        })
        .collect()
    }

    /// Calls whose latest event is `Intended`: in flight, or orphaned by a crash.
    pub fn open_intents(&self) -> Result<Vec<(RunId, CallId)>, StoreError> {
        self.calls_where("SELECT run, call FROM calls WHERE state = 'intended' ORDER BY run, call")
    }

    /// Writes of unfinished runs whose outcome is unknown.
    pub fn unknown_writes(&self) -> Result<Vec<(RunId, CallId)>, StoreError> {
        self.calls_where(
            "SELECT run, call FROM calls JOIN runs USING (run)
             WHERE calls.state = 'unknown' AND class = 'write' AND ended_at IS NULL
             ORDER BY run, call",
        )
    }

    fn calls_where(&self, sql: &str) -> Result<Vec<(RunId, CallId)>, StoreError> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (run, call) = row?;
            Ok((
                RunId::parse(&run).map_err(|_| corrupt("run id", run))?,
                CallId::parse(&call).map_err(|_| corrupt("call id", call))?,
            ))
        })
        .collect()
    }
}

/// Gives `body` the next `seq` of `run`. Its projections are already written.
fn insert_event(
    tx: &Transaction<'_>,
    run: &RunId,
    at: WallMs,
    body: Body,
) -> Result<Event, StoreError> {
    let seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM events WHERE run = ?1",
        params![run.as_str()],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO events (run, seq, at, v, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            run.as_str(),
            seq,
            at.get(),
            MODEL_VERSION,
            serde_json::to_string(&body)?
        ],
    )?;
    Ok(Event {
        run: run.clone(),
        seq: seq_from_column(seq)?,
        at,
        v: MODEL_VERSION,
        body,
    })
}

fn seq_from_column(raw: i64) -> Result<Seq, StoreError> {
    u64::try_from(raw)
        .map(Seq::new)
        .map_err(|_| corrupt("seq", raw))
}

/// Writes the projections of `body`; for a duplicate write it writes nothing.
fn project(
    tx: &Transaction<'_>,
    run: &RunId,
    at: WallMs,
    body: &Body,
) -> Result<Reservation, StoreError> {
    let lineage: Option<String> = tx
        .query_row(
            "SELECT lineage FROM runs WHERE run = ?1",
            params![run.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    match (body, lineage) {
        (Body::RunStarted { .. }, Some(_)) => Err(StoreError::RunExists(run.clone())),
        (
            Body::RunStarted {
                script,
                policy,
                lineage,
                ..
            },
            None,
        ) => {
            tx.execute(
                "INSERT INTO runs (run, lineage, script, policy, state, started_at)
                 VALUES (?1, ?2, ?3, ?4, 'running', ?5)",
                params![
                    run.as_str(),
                    lineage.as_str(),
                    script.to_string(),
                    policy.to_string(),
                    at.get()
                ],
            )?;
            Ok(Reservation::Reserved)
        }
        (_, None) => Err(StoreError::UnknownRun(run.clone())),
        (Body::Effect(effect), Some(lineage)) => project_effect(tx, run, &lineage, at, effect),
        (Body::Suspended { .. }, Some(_)) => set_run_state(tx, run, "suspended"),
        (Body::Resumed, Some(_)) => set_run_state(tx, run, "running"),
        (Body::Finished { end }, Some(_)) => {
            let state = match end {
                RunEnd::Completed(_) => "completed",
                RunEnd::Failed(_) => "failed",
                RunEnd::Diverged => "diverged",
                RunEnd::Superseded(_) => "superseded",
            };
            tx.execute(
                "UPDATE runs SET state = ?1, ended_at = ?2 WHERE run = ?3",
                params![state, at.get(), run.as_str()],
            )?;
            Ok(Reservation::Reserved)
        }
    }
}

fn set_run_state(
    tx: &Transaction<'_>,
    run: &RunId,
    state: &str,
) -> Result<Reservation, StoreError> {
    tx.execute(
        "UPDATE runs SET state = ?1 WHERE run = ?2",
        params![state, run.as_str()],
    )?;
    Ok(Reservation::Reserved)
}

fn project_effect(
    tx: &Transaction<'_>,
    run: &RunId,
    lineage: &str,
    at: WallMs,
    effect: &EffectEvent,
) -> Result<Reservation, StoreError> {
    let state = match effect {
        EffectEvent::Intended {
            call,
            step,
            target,
            class,
            effect,
            content,
            upstream_key,
            ..
        } => {
            let has_upstream_key = upstream_key.is_some();
            check_reintent(tx, run, call, *class, effect, has_upstream_key)?;
            if *class == Class::Write {
                let row = EffectRow {
                    effect: *effect,
                    content: *content,
                    lineage: LineageId::parse(lineage)
                        .map_err(|_| corrupt("lineage id", lineage))?,
                    run: run.clone(),
                    call: call.clone(),
                    state: EffectState::Intended,
                    at,
                };
                if let Reservation::DuplicateBlocked = ledger::reserve(tx, &row, has_upstream_key)?
                {
                    return Ok(Reservation::DuplicateBlocked);
                }
            }
            tx.execute(
                "INSERT INTO calls (run, call, target, step, class, state, at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'intended', ?6)
                 ON CONFLICT (run, call) DO UPDATE SET
                     target = excluded.target, step = excluded.step, class = excluded.class,
                     state = 'intended', at = excluded.at",
                params![
                    run.as_str(),
                    call.as_str(),
                    serde_json::to_string(target)?,
                    serde_json::to_string(step)?,
                    class_column(*class),
                    at.get()
                ],
            )?;
            return Ok(Reservation::Reserved);
        }
        EffectEvent::ApprovalRequested {
            call, step, class, ..
        } => return upsert_call(tx, (run, call), at, step, *class, "awaiting_approval"),
        EffectEvent::Reused {
            call,
            step,
            class,
            outcome,
            ..
        } => {
            let state = match outcome {
                Outcome::ToolError(_) => "error",
                Outcome::Ok(_) | Outcome::NotSent | Outcome::DryRun(_) => "done",
            };
            return upsert_call(tx, (run, call), at, step, *class, state);
        }
        EffectEvent::Completed {
            call,
            outcome: Outcome::DryRun(_),
            issued: Some(issued),
            ..
        } => return upsert_call(tx, (run, call), at, &issued.step, Class::Write, "dry_run"),
        EffectEvent::ApprovalDecided { call, approved, .. } => {
            let to = if *approved { "approved" } else { "denied" };
            let decided = tx.execute(
                "UPDATE calls SET state = ?1, at = ?2
                 WHERE run = ?3 AND call = ?4 AND state = 'awaiting_approval'",
                params![to, at.get(), run.as_str(), call.as_str()],
            )?;
            if decided == 1 {
                return Ok(Reservation::Reserved);
            }
            return Err(StoreError::InvalidTransition {
                run: run.clone(),
                call: call.clone(),
                from: "awaiting_approval",
                to,
            });
        }
        EffectEvent::Denied { call, .. } => {
            // A refusal is recorded instead of `Intended`, never after one, unless that
            // attempt sent nothing or the user resolved it as not done.
            let denied = tx.execute(
                "INSERT INTO calls (run, call, state, at) VALUES (?1, ?2, 'denied', ?3)
                 ON CONFLICT (run, call) DO UPDATE SET state = 'denied', at = excluded.at
                 WHERE calls.state IN ('approved','not_done','not_sent')",
                params![run.as_str(), call.as_str(), at.get()],
            )?;
            return moved(tx, denied, run, call, "denied");
        }
        EffectEvent::Completed { outcome, .. } => match outcome {
            Outcome::Ok(_) => EffectState::Done,
            Outcome::ToolError(_) => EffectState::Error,
            Outcome::NotSent => EffectState::NotSent,
            // Only an event that says what was not sent makes sense of this outcome.
            Outcome::DryRun(_) => {
                return Err(corrupt("dry-run event without its call", effect.call()));
            }
        },
        EffectEvent::Unknown { .. } => EffectState::Unknown,
        EffectEvent::Resolved { to, .. } => match to {
            Resolution::Done(_) => EffectState::Done,
            Resolution::NotDone => EffectState::NotDone,
        },
    };
    // Terminal events leave only `intended`; a resolution leaves only `unknown`, unless
    // it is the answer to a resend, which has its own `Intended`.
    let from = match effect {
        EffectEvent::Resolved {
            by: Resolver::UpstreamKeyRetry,
            ..
        } => EffectState::Intended,
        EffectEvent::Resolved { .. } => EffectState::Unknown,
        _ => EffectState::Intended,
    };
    let call: &CallId = effect.call();
    let refused = || StoreError::InvalidTransition {
        run: run.clone(),
        call: call.clone(),
        from: from.as_str(),
        to: state.as_str(),
    };
    let class: Option<Option<String>> = tx
        .query_row(
            "SELECT class FROM calls WHERE run = ?1 AND call = ?2 AND state = ?3",
            params![run.as_str(), call.as_str(), from.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(class) = class else {
        return Err(refused());
    };
    tx.execute(
        "UPDATE calls SET state = ?1, at = ?2 WHERE run = ?3 AND call = ?4",
        params![state.as_str(), at.get(), run.as_str(), call.as_str()],
    )?;
    if class.as_deref() == Some(class_column(Class::Write))
        && !ledger::set_state(tx, run, call, from, state, at)?
    {
        return Err(refused());
    }
    Ok(Reservation::Reserved)
}

/// Records a call in `state` without a send: a new call, or one that was approved or is
/// known not to be applied.
fn upsert_call(
    tx: &Transaction<'_>,
    (run, call): (&RunId, &CallId),
    at: WallMs,
    step: &StepKey,
    class: Class,
    state: &'static str,
) -> Result<Reservation, StoreError> {
    let changed = tx.execute(
        "INSERT INTO calls (run, call, target, step, class, state, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (run, call) DO UPDATE SET
             class = excluded.class, state = excluded.state, at = excluded.at
         WHERE calls.state IN ('approved','not_done','not_sent')",
        params![
            run.as_str(),
            call.as_str(),
            serde_json::to_string(step.target())?,
            serde_json::to_string(step)?,
            class_column(class),
            state,
            at.get()
        ],
    )?;
    moved(tx, changed, run, call, state)
}

/// Refuses with the state the call is in when its upsert changed no row.
fn moved(
    tx: &Transaction<'_>,
    changed: usize,
    run: &RunId,
    call: &CallId,
    to: &'static str,
) -> Result<Reservation, StoreError> {
    if changed == 1 {
        return Ok(Reservation::Reserved);
    }
    let state = tx.query_row(
        "SELECT state FROM calls WHERE run = ?1 AND call = ?2",
        params![run.as_str(), call.as_str()],
        |row| row.get(0),
    )?;
    Err(StoreError::CannotMove {
        run: run.clone(),
        call: call.clone(),
        state,
        to,
    })
}

/// A call id is intended again only to retry it: after `NotSent`, or for a Read after
/// `Unknown`, with the same class, and for a Write with the same effect key. A Write is
/// intended again after `Unknown` only under an upstream key, which its upstream dedups. It is also
/// intended after an approval, and after `NotDone`, where a Write needs a new effect
/// key because the old one stays with the attempt the user resolved. Any other reuse
/// would detach the call from its ledger row. While a Write waits to be retried, another
/// call with its step may take over that row; the ledger then decides who may send.
fn check_reintent(
    tx: &Transaction<'_>,
    run: &RunId,
    call: &CallId,
    class: Class,
    effect: &EffectKey,
    has_upstream_key: bool,
) -> Result<(), StoreError> {
    let existing: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT state, class FROM calls WHERE run = ?1 AND call = ?2",
            params![run.as_str(), call.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((state, existing_class)) = existing else {
        return Ok(());
    };
    let same_class = existing_class.as_deref() == Some(class_column(class));
    let same_effect = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM effects WHERE run = ?1 AND call = ?2 AND effect_key = ?3)",
        params![run.as_str(), call.as_str(), effect.as_bytes()],
        |row| row.get::<_, bool>(0),
    )?;
    let row_taken_over = !tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM effects WHERE run = ?1 AND call = ?2 AND state = 'not_sent')",
        params![run.as_str(), call.as_str()],
        |row| row.get::<_, bool>(0),
    )?;
    let allowed = match (state.as_str(), class) {
        ("approved", _) => same_class,
        ("not_done", _) => !same_effect,
        ("not_sent", Class::Write) => same_class && (same_effect || row_taken_over),
        ("unknown", Class::Write) => same_class && same_effect && has_upstream_key,
        ("not_sent" | "unknown", Class::Read) => same_class,
        _ => false,
    };
    if allowed {
        return Ok(());
    }
    Err(StoreError::Reintent {
        run: run.clone(),
        call: call.clone(),
        state,
    })
}

fn class_column(class: Class) -> &'static str {
    match class {
        Class::Read => "read",
        Class::Write => "write",
    }
}
