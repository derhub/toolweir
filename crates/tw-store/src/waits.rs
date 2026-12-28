//! What runs wait for: open waits, and the signals sent to a run. A signal is stored
//! outside the log, because whoever sends it does not hold the run; the event that
//! delivers it marks it delivered in the same transaction.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use tw_model::{BlobRef, CallId, MasterKey, RunId, SignalId, SignalName, WaitEvent, WallMs};

use crate::{Blob, Store, StoreError, blobs, corrupt, now};

/// What became of a signal sent to a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queued {
    New,
    /// The run already has a signal of this id; nothing was stored.
    Duplicate,
}

/// A signal no wait has taken yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub id: SignalId,
    pub payload: BlobRef,
    /// When it was sent.
    pub at: WallMs,
}

impl Store {
    /// Keeps a signal for `run`, whoever holds the run, until a wait takes it.
    pub fn put_signal(
        &mut self,
        run: &RunId,
        id: &SignalId,
        name: &SignalName,
        payload: &[u8],
    ) -> Result<Queued, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sent: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM signals WHERE run = ?1 AND id = ?2)",
            params![run.as_str(), id.as_str()],
            |row| row.get(0),
        )?;
        if sent {
            return Ok(Queued::Duplicate);
        }
        let ended: Option<bool> = tx
            .query_row(
                "SELECT ended_at IS NOT NULL FROM runs WHERE run = ?1",
                params![run.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        match ended {
            None => return Err(StoreError::UnknownRun(run.clone())),
            Some(true) => return Err(StoreError::RunEnded(run.clone())),
            Some(false) => {}
        }
        let payload = blobs::insert_blob(&tx, &self.master, run, payload)?;
        tx.execute(
            "INSERT INTO signals (run, id, name, payload, at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run.as_str(),
                id.as_str(),
                name.as_str(),
                payload.get(),
                now().get()
            ],
        )?;
        tx.commit()?;
        Ok(Queued::New)
    }

    /// The signal of this name sent first, but not after `until`, that no wait has taken.
    pub fn next_signal(
        &self,
        run: &RunId,
        name: &SignalName,
        until: Option<WallMs>,
    ) -> Result<Option<Signal>, StoreError> {
        self.signal_where(
            "SELECT id, payload, at FROM signals
             WHERE run = ?1 AND name = ?2 AND call IS NULL AND (?3 IS NULL OR at <= ?3)
             ORDER BY seq LIMIT 1",
            params![run.as_str(), name.as_str(), until.map(WallMs::get)],
        )
    }

    /// The signal of this id and name, unless a wait has taken it.
    pub fn signal(
        &self,
        run: &RunId,
        id: &SignalId,
        name: &SignalName,
    ) -> Result<Option<Signal>, StoreError> {
        self.signal_where(
            "SELECT id, payload, at FROM signals
             WHERE run = ?1 AND id = ?2 AND name = ?3 AND call IS NULL",
            params![run.as_str(), id.as_str(), name.as_str()],
        )
    }

    /// The signals of `run` that no wait has taken and that `other` was not sent, in the
    /// order they were sent.
    pub fn signals_left(
        &self,
        run: &RunId,
        other: &RunId,
    ) -> Result<Vec<(SignalId, SignalName)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name FROM signals WHERE run = ?1 AND call IS NULL
                 AND id NOT IN (SELECT id FROM signals WHERE run = ?2)
             ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![run.as_str(), other.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (id, name) = row?;
            Ok((
                SignalId::parse(&id).map_err(|_| corrupt("signal id", id))?,
                SignalName::parse(&name).map_err(|_| corrupt("signal name", name))?,
            ))
        })
        .collect()
    }

    fn signal_where(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
    ) -> Result<Option<Signal>, StoreError> {
        let row: Option<(String, i64, i64)> = self
            .conn
            .query_row(sql, args, |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .optional()?;
        row.map(|(id, payload, at)| {
            Ok(Signal {
                id: SignalId::parse(&id).map_err(|_| corrupt("signal id", id))?,
                payload: BlobRef::new(payload),
                at: WallMs::new(at),
            })
        })
        .transpose()
    }

    /// Unfinished runs that can go on by themselves at `at`: a wait is due or its signal is
    /// there, or the process that woke the run is gone. Runs that wait for the user are not
    /// among them. With each run comes the owner of its lease while that has not expired.
    pub fn runs_to_wake(&self, at: WallMs) -> Result<Vec<(RunId, Option<String>)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT run, (SELECT owner FROM leases
                          WHERE leases.run = runs.run AND expires_at > ?1)
             FROM runs
             WHERE state IN ('running','sleeping','awaiting_signal') AND (
                 EXISTS (
                     SELECT 1 FROM waits WHERE waits.run = runs.run AND (
                         wake_at <= ?1 OR EXISTS (
                             SELECT 1 FROM signals
                             WHERE signals.run = waits.run AND name = waits.signal
                               AND signals.call IS NULL
                               AND (wake_at IS NULL OR signals.at <= wake_at))))
                 OR (state = 'running' AND EXISTS (
                     SELECT 1 FROM events WHERE events.run = runs.run AND (
                         json_extract(body, '$.suspended.waiting.timer') IS NOT NULL
                         OR json_extract(body, '$.suspended.waiting.signal') IS NOT NULL))))
             ORDER BY started_at, run",
        )?;
        let rows = stmt.query_map(params![at.get()], |row| {
            Ok((row.get::<_, String>(0)?, row.get(1)?))
        })?;
        rows.map(|row| {
            let (run, owner) = row?;
            let run = RunId::parse(&run).map_err(|_| corrupt("run id", run))?;
            Ok((run, owner))
        })
        .collect()
    }

    /// Who holds the lease on `run` at `at`, alive or not.
    pub fn lease_owner(&self, run: &RunId, at: WallMs) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT owner FROM leases WHERE run = ?1 AND expires_at > ?2",
                params![run.as_str(), at.get()],
                |row| row.get(0),
            )
            .optional()?)
    }
}

/// Copies the signals of `from` that no wait has taken and whose name `passes`, to `to`, as
/// sent when they were. One whose payload was shredded stays behind.
pub(crate) fn pass_on(
    tx: &Transaction<'_>,
    master: &MasterKey,
    from: &RunId,
    to: &RunId,
    passes: impl Fn(&SignalName) -> bool,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT seq, name, payload FROM signals WHERE run = ?1 AND call IS NULL ORDER BY seq",
    )?;
    let untaken = stmt
        .query_map(params![from.as_str()], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<Result<Vec<(i64, String, i64)>, _>>()?;
    for (seq, name, payload) in untaken {
        let name = SignalName::parse(&name).map_err(|_| corrupt("signal name", name))?;
        if !passes(&name) {
            continue;
        }
        let data = match blobs::read_blob(tx, master, from, BlobRef::new(payload))? {
            Some(Blob::Data(data)) => data,
            Some(Blob::Shredded) => continue,
            None => return Err(corrupt("signal payload", payload)),
        };
        let copy = blobs::insert_blob(tx, master, to, &data)?;
        tx.execute(
            "INSERT INTO signals (run, id, name, payload, at)
             SELECT ?1, id, name, ?2, at FROM signals WHERE seq = ?3",
            params![to.as_str(), copy.get(), seq],
        )?;
    }
    Ok(())
}

/// Opens or ends one wait. A wait ends once: ending it again is refused.
pub(crate) fn project(
    tx: &Transaction<'_>,
    run: &RunId,
    event: &WaitEvent,
) -> Result<(), StoreError> {
    let refused = |to| StoreError::InvalidTransition {
        run: run.clone(),
        call: event.call().clone(),
        from: "waiting",
        to,
    };
    match event {
        WaitEvent::TimerSet { call, wake_at, .. } => open(tx, run, call, None, Some(*wake_at)),
        WaitEvent::SignalAwaited {
            call,
            name,
            wake_at,
            ..
        } => open(tx, run, call, Some(name), *wake_at),
        WaitEvent::TimerFired { call } => {
            let ended = tx.execute(
                "DELETE FROM waits WHERE run = ?1 AND call = ?2 AND wake_at IS NOT NULL",
                params![run.as_str(), call.as_str()],
            )?;
            if ended == 1 {
                Ok(())
            } else {
                Err(refused("fired"))
            }
        }
        WaitEvent::SignalReceived { call, signal, .. } => {
            let taken = tx.execute(
                "UPDATE signals SET call = ?2
                 WHERE run = ?1 AND id = ?3 AND call IS NULL
                   AND name = (SELECT signal FROM waits WHERE run = ?1 AND call = ?2)",
                params![run.as_str(), call.as_str(), signal.as_str()],
            )?;
            if taken != 1 {
                return Err(refused("received"));
            }
            tx.execute(
                "DELETE FROM waits WHERE run = ?1 AND call = ?2",
                params![run.as_str(), call.as_str()],
            )?;
            Ok(())
        }
    }
}

/// Drops the open waits of a run that ended.
pub(crate) fn close(tx: &Transaction<'_>, run: &RunId) -> Result<(), StoreError> {
    tx.execute("DELETE FROM waits WHERE run = ?1", params![run.as_str()])?;
    Ok(())
}

/// Drops the open waits `left` by scripts of the run that ended.
pub(crate) fn drop_left(
    tx: &Transaction<'_>,
    run: &RunId,
    left: &[CallId],
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare("DELETE FROM waits WHERE run = ?1 AND call = ?2")?;
    for call in left {
        stmt.execute(params![run.as_str(), call.as_str()])?;
    }
    Ok(())
}

fn open(
    tx: &Transaction<'_>,
    run: &RunId,
    call: &CallId,
    signal: Option<&SignalName>,
    wake_at: Option<WallMs>,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO waits (run, call, signal, wake_at) VALUES (?1, ?2, ?3, ?4)",
        params![
            run.as_str(),
            call.as_str(),
            signal.map(SignalName::as_str),
            wake_at.map(WallMs::get)
        ],
    )?;
    Ok(())
}
