//! Run ownership by lease row. The epoch is a fencing token: takeover increments it,
//! and every append must carry the current one.

use std::fmt;
use std::time::Duration;

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use tw_model::{RunId, WallMs};

use crate::{Store, StoreError, corrupt};

/// Fencing token of one lease holding; strictly increasing per run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(u64);

impl Epoch {
    pub const fn get(self) -> u64 {
        self.0
    }

    fn from_column(raw: i64) -> Result<Self, StoreError> {
        u64::try_from(raw)
            .map(Self)
            .map_err(|_| corrupt("lease epoch", raw))
    }

    fn to_column(self) -> Result<i64, StoreError> {
        i64::try_from(self.0).map_err(|_| corrupt("lease epoch", self.0))
    }
}

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Store {
    /// Takes the lease on `run` for `owner` until `now + ttl`.
    ///
    /// A first holder gets epoch 1. The live holder renews and keeps its epoch. An
    /// expired lease passes to any owner with the epoch incremented, so the previous
    /// holder's appends are refused from then on.
    pub fn acquire(
        &mut self,
        run: &RunId,
        owner: &str,
        now: WallMs,
        ttl: Duration,
    ) -> Result<Epoch, StoreError> {
        self.acquire_inner(run, owner, None, now, ttl)
    }

    /// [`Self::acquire`], but a live lease held by `gone` also passes to `owner` with the
    /// epoch incremented. The caller asserts `gone` can no longer append (its process
    /// has exited); the fencing epoch refuses it if that assertion is wrong.
    pub fn take_over(
        &mut self,
        run: &RunId,
        owner: &str,
        gone: &str,
        now: WallMs,
        ttl: Duration,
    ) -> Result<Epoch, StoreError> {
        self.acquire_inner(run, owner, Some(gone), now, ttl)
    }

    fn acquire_inner(
        &mut self,
        run: &RunId,
        owner: &str,
        gone: Option<&str>,
        now: WallMs,
        ttl: Duration,
    ) -> Result<Epoch, StoreError> {
        let expires_at = expiry(now, ttl);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT owner, epoch, expires_at FROM leases WHERE run = ?1",
                params![run.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let epoch = match current {
            None => Epoch(1),
            Some((holder, epoch, until)) => {
                let epoch = Epoch::from_column(epoch)?;
                let live = until > now.get() && gone != Some(holder.as_str());
                match (live, holder == owner) {
                    (true, true) => epoch,
                    (true, false) => {
                        return Err(StoreError::LeaseHeld {
                            run: run.clone(),
                            owner: holder,
                            expires_at: until,
                        });
                    }
                    (false, _) => Epoch(epoch.0 + 1),
                }
            }
        };
        tx.execute(
            "INSERT INTO leases (run, owner, epoch, expires_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (run) DO UPDATE SET
                 owner = excluded.owner, epoch = excluded.epoch, expires_at = excluded.expires_at",
            params![run.as_str(), owner, epoch.to_column()?, expires_at],
        )?;
        tx.commit()?;
        Ok(epoch)
    }

    /// Extends the lease to at least `now + ttl` while `owner` still holds `epoch`; a
    /// longer extension granted for a slow call stays.
    pub fn heartbeat(
        &mut self,
        run: &RunId,
        owner: &str,
        epoch: Epoch,
        now: WallMs,
        ttl: Duration,
    ) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE leases SET expires_at = MAX(expires_at, ?1) WHERE run = ?2 AND owner = ?3 AND epoch = ?4",
            params![expiry(now, ttl), run.as_str(), owner, epoch.to_column()?],
        )?;
        if changed == 0 {
            return Err(StoreError::StaleEpoch {
                run: run.clone(),
                epoch,
            });
        }
        Ok(())
    }

    /// Ends the lease early, so the next owner need not wait for it to expire. The epoch
    /// stays, and the next acquisition increments it. A lease already lost is no error.
    pub fn release(&mut self, run: &RunId, owner: &str, epoch: Epoch) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE leases SET expires_at = 0 WHERE run = ?1 AND owner = ?2 AND epoch = ?3",
            params![run.as_str(), owner, epoch.to_column()?],
        )?;
        Ok(())
    }
}

/// Fails unless `epoch` is the run's current lease epoch.
pub(crate) fn check_epoch(
    tx: &Transaction<'_>,
    run: &RunId,
    epoch: Epoch,
) -> Result<(), StoreError> {
    let current: Option<i64> = tx
        .query_row(
            "SELECT epoch FROM leases WHERE run = ?1",
            params![run.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    if current == Some(epoch.to_column()?) {
        return Ok(());
    }
    Err(StoreError::StaleEpoch {
        run: run.clone(),
        epoch,
    })
}

fn expiry(now: WallMs, ttl: Duration) -> i64 {
    let ttl = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
    now.get().saturating_add(ttl)
}
