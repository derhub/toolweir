//! Append-only event log. Each append is one `BEGIN IMMEDIATE` transaction that
//! checks the lease epoch, assigns the next dense `seq`, writes the projections, and
//! inserts the event; a refused append writes nothing.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use tw_model::{
    Body, CallId, Class, EffectEvent, EffectKey, Event, LineageId, MODEL_VERSION, Outcome,
    Resolution, RunEnd, RunId, Seq, WallMs,
};

use crate::lease::{self, Epoch};
use crate::ledger::{self, EffectRow, EffectState, Reservation};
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
}

impl Store {
    pub fn append(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        body: Body,
    ) -> Result<Appended, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        lease::check_epoch(&tx, run, epoch)?;
        let at = now();
        if let Reservation::DuplicateBlocked = project(&tx, run, at, &body)? {
            return Ok(Appended::DuplicateBlocked);
        }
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
        tx.commit()?;
        Ok(Appended::Recorded(Event {
            run: run.clone(),
            seq: seq_from_column(seq)?,
            at,
            v: MODEL_VERSION,
            body,
        }))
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
    /// `running`, `completed`, or `failed`.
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
        let mut stmt = self
            .conn
            .prepare("SELECT run, call FROM calls WHERE state = 'intended' ORDER BY run, call")?;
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
        (Body::Finished { end }, Some(_)) => {
            let state = match end {
                RunEnd::Completed(_) => "completed",
                RunEnd::Failed(_) => "failed",
            };
            tx.execute(
                "UPDATE runs SET state = ?1, ended_at = ?2 WHERE run = ?3",
                params![state, at.get(), run.as_str()],
            )?;
            Ok(Reservation::Reserved)
        }
    }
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
            ..
        } => {
            check_reintent(tx, run, call, *class, effect)?;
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
                if let Reservation::DuplicateBlocked = ledger::reserve(tx, &row)? {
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
        EffectEvent::Denied { call, .. } => {
            // A refusal is recorded instead of `Intended`, never after one.
            let inserted = tx.execute(
                "INSERT INTO calls (run, call, state, at) VALUES (?1, ?2, 'denied', ?3)
                 ON CONFLICT (run, call) DO NOTHING",
                params![run.as_str(), call.as_str(), at.get()],
            )?;
            if inserted == 0 {
                return Err(StoreError::InvalidTransition {
                    run: run.clone(),
                    call: call.clone(),
                    from: "new",
                    to: "denied",
                });
            }
            return Ok(Reservation::Reserved);
        }
        EffectEvent::Completed { outcome, .. } => match outcome {
            Outcome::Ok(_) => EffectState::Done,
            Outcome::ToolError(_) => EffectState::Error,
            Outcome::NotSent => EffectState::NotSent,
        },
        EffectEvent::Unknown { .. } => EffectState::Unknown,
        EffectEvent::Resolved { to, .. } => match to {
            Resolution::Done(_) => EffectState::Done,
            Resolution::NotDone => EffectState::NotDone,
        },
    };
    // Terminal events leave only `intended`; a resolution leaves only `unknown`.
    let from = match effect {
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

/// A call id is intended again only to retry it: after `NotSent`, or for a Read after
/// `Unknown`, with the same class, and for a Write with the same effect key. Any other
/// reuse would detach the call from its ledger row.
fn check_reintent(
    tx: &Transaction<'_>,
    run: &RunId,
    call: &CallId,
    class: Class,
    effect: &EffectKey,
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
    let retryable = match class {
        Class::Write => state == EffectState::NotSent.as_str(),
        Class::Read => {
            state == EffectState::NotSent.as_str() || state == EffectState::Unknown.as_str()
        }
    };
    let same_effect = class == Class::Read || {
        let held: Option<Vec<u8>> = tx
            .query_row(
                "SELECT effect_key FROM effects WHERE run = ?1 AND call = ?2",
                params![run.as_str(), call.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        held.as_deref() == Some(effect.as_bytes().as_slice())
    };
    if same_class && retryable && same_effect {
        return Ok(());
    }
    Err(StoreError::InvalidTransition {
        run: run.clone(),
        call: call.clone(),
        from: EffectState::NotSent.as_str(),
        to: "intended",
    })
}

fn class_column(class: Class) -> &'static str {
    match class {
        Class::Read => "read",
        Class::Write => "write",
    }
}
