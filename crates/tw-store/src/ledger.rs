//! Cross-run effect ledger: one payload-free row per class Write effect, keyed by
//! `effect_key`. The primary key is the duplicate guard; no lock is taken.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use tw_model::{CallId, ContentKey, EarlierSend, EffectKey, LineageId, RunId, WallMs};

use crate::{Store, StoreError, corrupt};

/// Projection of a write's lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffectState {
    Intended,
    Done,
    /// The tool reported `isError`.
    Error,
    /// The transport proved nothing was written; the same key may be reserved again.
    NotSent,
    Unknown,
    NotDone,
    Compensated,
    CompStuck,
}

impl EffectState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Intended => "intended",
            Self::Done => "done",
            Self::Error => "error",
            Self::NotSent => "not_sent",
            Self::Unknown => "unknown",
            Self::NotDone => "not_done",
            Self::Compensated => "compensated",
            Self::CompStuck => "comp_stuck",
        }
    }

    fn parse(raw: &str) -> Result<Self, StoreError> {
        Ok(match raw {
            "intended" => Self::Intended,
            "done" => Self::Done,
            "error" => Self::Error,
            "not_sent" => Self::NotSent,
            "unknown" => Self::Unknown,
            "not_done" => Self::NotDone,
            "compensated" => Self::Compensated,
            "comp_stuck" => Self::CompStuck,
            other => return Err(corrupt("effect state", other)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectRow {
    pub effect: EffectKey,
    pub content: ContentKey,
    pub lineage: LineageId,
    pub run: RunId,
    pub call: CallId,
    pub state: EffectState,
    pub at: WallMs,
}

pub(crate) enum Reservation {
    Reserved,
    DuplicateBlocked,
}

/// Which earlier sends of the same content a write is held back for.
#[derive(Debug, Clone, Copy)]
pub struct RepeatCheck<'a> {
    /// Older sends do not count.
    pub since: WallMs,
    /// The send the user was shown when they approved this one; it and every older one no
    /// longer count. It counts again once its row changed: it may have been sent once more, or
    /// found to be applied, which the user did not know.
    pub accepted: Option<&'a EarlierSend>,
}

/// The latest write of a run other than `run` with the same content that was, or may have
/// been, applied and still stands.
pub(crate) fn earlier_send(
    conn: &Connection,
    content: &ContentKey,
    run: &RunId,
    check: RepeatCheck<'_>,
) -> Result<Option<EarlierSend>, StoreError> {
    let accepted = check.accepted;
    let found = conn
        .query_row(
            "SELECT run, call, at FROM effects
             WHERE content_key = ?1 AND at >= ?2 AND run != ?3
               AND state NOT IN ('not_sent','not_done','compensated')
               AND (?4 IS NULL OR at > ?4 OR (at != ?4 AND run = ?5 AND call = ?6))
             ORDER BY at DESC LIMIT 1",
            params![
                content.as_bytes(),
                check.since.get(),
                run.as_str(),
                accepted.map(|send| send.at.get()),
                accepted.map(|send| send.run.as_str()),
                accepted.map(|send| send.call.as_str()),
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((run, call, at)) = found else {
        return Ok(None);
    };
    Ok(Some(EarlierSend {
        run: RunId::parse(&run).map_err(|_| corrupt("run id", run))?,
        call: CallId::parse(&call).map_err(|_| corrupt("call id", call))?,
        at: WallMs::new(at),
    }))
}

/// Inserts the ledger row for a write, or takes over a row whose send proved
/// `NotSent`. A write with an upstream key also takes back its own `Unknown` row, to be
/// resent under that key. Any other existing row blocks the write.
pub(crate) fn reserve(
    tx: &Transaction<'_>,
    row: &EffectRow,
    has_upstream_key: bool,
) -> Result<Reservation, StoreError> {
    let changed = tx.execute(
        "INSERT INTO effects (effect_key, content_key, lineage, run, call, state, at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'intended', ?6)
         ON CONFLICT (effect_key) DO UPDATE SET
             content_key = excluded.content_key, run = excluded.run, call = excluded.call,
             state = 'intended', at = excluded.at
         WHERE effects.state = 'not_sent'
             OR (?7 AND effects.state = 'unknown'
                 AND effects.run = excluded.run AND effects.call = excluded.call)",
        params![
            row.effect.as_bytes(),
            row.content.as_bytes(),
            row.lineage.as_str(),
            row.run.as_str(),
            row.call.as_str(),
            row.at.get(),
            has_upstream_key,
        ],
    )?;
    Ok(if changed == 1 {
        Reservation::Reserved
    } else {
        Reservation::DuplicateBlocked
    })
}

/// Moves the ledger row of `(run, call)` from `from` to `to`; false when no row in
/// state `from` exists.
pub(crate) fn set_state(
    tx: &Transaction<'_>,
    run: &RunId,
    call: &CallId,
    from: EffectState,
    to: EffectState,
    at: WallMs,
) -> Result<bool, StoreError> {
    let changed = tx.execute(
        "UPDATE effects SET state = ?1, at = ?2 WHERE run = ?3 AND call = ?4 AND state = ?5",
        params![
            to.as_str(),
            at.get(),
            run.as_str(),
            call.as_str(),
            from.as_str()
        ],
    )?;
    Ok(changed == 1)
}

/// Moves the applied write `(run, call)` to what a rollback did about it; false when it has
/// no write that was applied and is not compensated.
pub(crate) fn set_compensation(
    tx: &Transaction<'_>,
    run: &RunId,
    call: &CallId,
    to: EffectState,
    at: WallMs,
) -> Result<bool, StoreError> {
    let changed = tx.execute(
        "UPDATE effects SET state = ?1, at = ?2
         WHERE run = ?3 AND call = ?4 AND state IN ('done','comp_stuck')",
        params![to.as_str(), at.get(), run.as_str(), call.as_str()],
    )?;
    Ok(changed == 1)
}

/// The compensator of the write `of` was applied, whatever the user said of the write since.
pub(crate) fn compensated(
    tx: &Transaction<'_>,
    of: &EffectKey,
    at: WallMs,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE effects SET state = 'compensated', at = ?1
         WHERE effect_key = ?2 AND state IN ('done','comp_stuck')",
        params![at.get(), of.as_bytes()],
    )?;
    Ok(())
}

impl Store {
    /// The send [`Store::append_send`] would hold a write of `run` back for.
    pub fn earlier_send(
        &self,
        content: &ContentKey,
        run: &RunId,
        check: RepeatCheck<'_>,
    ) -> Result<Option<EarlierSend>, StoreError> {
        earlier_send(&self.conn, content, run, check)
    }

    /// The ledger row of the write `(run, call)` that was, or may have been, applied.
    pub fn applied_effect(
        &self,
        run: &RunId,
        call: &CallId,
    ) -> Result<Option<EffectRow>, StoreError> {
        let effect: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT effect_key FROM effects
                 WHERE run = ?1 AND call = ?2 AND state NOT IN ('not_sent','not_done')",
                params![run.as_str(), call.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(effect) = effect else {
            return Ok(None);
        };
        let effect: [u8; 32] = effect
            .try_into()
            .map_err(|bytes: Vec<u8>| corrupt("effect key", format!("{bytes:?}")))?;
        self.effect(&EffectKey::from_bytes(effect))
    }

    pub fn effect(&self, effect: &EffectKey) -> Result<Option<EffectRow>, StoreError> {
        let raw = self
            .conn
            .query_row(
                "SELECT content_key, lineage, run, call, state, at FROM effects WHERE effect_key = ?1",
                params![effect.as_bytes()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((content, lineage, run, call, state, at)) = raw else {
            return Ok(None);
        };
        let content: [u8; 32] = content
            .try_into()
            .map_err(|bytes: Vec<u8>| corrupt("content key", format!("{bytes:?}")))?;
        Ok(Some(EffectRow {
            effect: *effect,
            content: ContentKey::from_bytes(content),
            lineage: LineageId::parse(&lineage).map_err(|_| corrupt("lineage id", lineage))?,
            run: RunId::parse(&run).map_err(|_| corrupt("run id", run))?,
            call: CallId::parse(&call).map_err(|_| corrupt("call id", call))?,
            state: EffectState::parse(&state)?,
            at: WallMs::new(at),
        }))
    }
}
