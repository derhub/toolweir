//! What is deleted once a run is long over: first its payloads, then its events, then its
//! ledger rows, which are all that tells a repeated write.
//!
//! A fork, the run it was forked from, and the rollbacks of either need one another's log, so
//! they lose it together, counted from when the last of them ended. None of them loses anything
//! while one has not ended, is held by a process, or holds a write whose outcome or
//! compensation is not settled. Ledger rows go only with every row of their lineage: which
//! attempt of a step comes next is counted from the rows that are left.
//!
//! Reviews, the scripts they name, and guest modules are kept.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use rusqlite::{Transaction, TransactionBehavior, params};
use tw_model::{CallId, RunId, WallMs};

use crate::{Store, StoreError, blobs, corrupt};

const fn days(days: u64) -> Duration {
    Duration::from_secs(days * 24 * 60 * 60)
}

const PAYLOADS: Duration = days(30);
const EVENTS: Duration = days(180);
const LEDGER: Duration = days(365);

/// What [`Store::purge`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Purged {
    /// Runs whose payloads can no longer be read.
    pub shredded: usize,
    /// Runs whose events were deleted.
    pub events: usize,
    /// Ledger rows deleted.
    pub ledger: usize,
    /// Calls with an unsettled outcome or compensation, which alone keep runs that are old
    /// enough to lose something.
    pub held: Vec<(RunId, CallId)>,
    /// A reader kept the WAL, which may still hold the deleted keys until a later purge.
    pub wal_held: bool,
}

/// Runs that need one another's log.
struct Family {
    runs: Vec<String>,
    /// When the last of them ended or had a call settled; `None` while one has not ended.
    over_since: Option<i64>,
}

impl Store {
    /// Deletes what is past its retention period at `now`.
    pub fn purge(&mut self, now: WallMs) -> Result<Purged, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut purged = Purged::default();
        let unsettled = unsettled(&tx)?;
        let leased = leased(&tx, now)?;
        for Family { runs, over_since } in families(&tx)? {
            let past = |kept| over_since.is_some_and(|since| since <= before(now, kept));
            if !past(PAYLOADS) || runs.iter().any(|run| leased.contains(run)) {
                continue;
            }
            let held: Vec<_> = unsettled
                .iter()
                .filter(|(run, _)| runs.iter().any(|of| of == run.as_str()))
                .cloned()
                .collect();
            if !held.is_empty() {
                purged.held.extend(held);
                continue;
            }
            for run in &runs {
                purged.shredded += tx.execute("DELETE FROM run_keys WHERE run = ?1", [run])?;
                if past(EVENTS) {
                    purged.events += usize::from(delete_log(&tx, run)?);
                }
            }
        }
        purged.ledger = delete_ledger(&tx, before(now, LEDGER))?;
        tx.commit()?;
        purged.held.sort();
        purged.wal_held = !blobs::checkpoint(&self.conn)?;
        Ok(purged)
    }
}

fn before(now: WallMs, kept: Duration) -> i64 {
    now.get()
        .saturating_sub(i64::try_from(kept.as_millis()).unwrap_or(i64::MAX))
}

/// True when `run` still had events.
fn delete_log(tx: &Transaction<'_>, run: &str) -> Result<bool, StoreError> {
    let events = tx.execute("DELETE FROM events WHERE run = ?1", [run])?;
    for table in ["blobs", "calls", "waits", "signals"] {
        tx.execute(&format!("DELETE FROM {table} WHERE run = ?1"), [run])?;
    }
    Ok(events > 0)
}

/// Deletes the rows of every lineage that was last touched by `cutoff` and has no events left,
/// so no run that has not ended either.
fn delete_ledger(tx: &Transaction<'_>, cutoff: i64) -> Result<usize, StoreError> {
    let lineages: Vec<String> = tx
        .prepare(
            "SELECT lineage FROM runs GROUP BY lineage
             HAVING MAX(ended_at) <= ?1
                AND NOT EXISTS (SELECT 1 FROM effects
                                WHERE effects.lineage = runs.lineage AND at > ?1)
                AND NOT EXISTS (SELECT 1 FROM events JOIN runs AS logged USING (run)
                                WHERE logged.lineage = runs.lineage)",
        )?
        .query_map([cutoff], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let mut rows = 0;
    for lineage in lineages {
        rows += tx.execute("DELETE FROM effects WHERE lineage = ?1", [&lineage])?;
        tx.execute(
            "DELETE FROM leases WHERE run IN (SELECT run FROM runs WHERE lineage = ?1)",
            [&lineage],
        )?;
        tx.execute("DELETE FROM runs WHERE lineage = ?1", [&lineage])?;
    }
    Ok(rows)
}

fn unsettled(tx: &Transaction<'_>) -> Result<Vec<(RunId, CallId)>, StoreError> {
    let rows: Vec<(String, String)> = tx
        .prepare(
            "SELECT run, call FROM calls WHERE state IN ('intended','unknown')
             UNION
             SELECT run, call FROM effects WHERE state IN ('intended','unknown','comp_stuck')",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    rows.into_iter()
        .map(|(run, call)| {
            Ok((
                RunId::parse(&run).map_err(|_| corrupt("run id", run))?,
                CallId::parse(&call).map_err(|_| corrupt("call id", call))?,
            ))
        })
        .collect()
}

fn leased(tx: &Transaction<'_>, now: WallMs) -> Result<HashSet<String>, StoreError> {
    Ok(tx
        .prepare("SELECT run FROM leases WHERE expires_at > ?1")?
        .query_map(params![now.get()], |row| row.get(0))?
        .collect::<Result<_, _>>()?)
}

/// Every run that has a log, with those it is a fork or a rollback of.
fn families(tx: &Transaction<'_>) -> Result<Vec<Family>, StoreError> {
    let runs: Vec<(String, Option<i64>)> = tx
        .prepare(
            "SELECT run, CASE WHEN ended_at IS NULL THEN NULL ELSE MAX(
                 ended_at,
                 COALESCE((SELECT MAX(at) FROM calls WHERE calls.run = runs.run), 0)) END
             FROM runs WHERE EXISTS (SELECT 1 FROM events WHERE events.run = runs.run)
             ORDER BY run",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let related: Vec<(String, String)> = tx
        .prepare(
            "SELECT run, other FROM (
                 SELECT run, COALESCE(
                     json_extract(body, '$.run_started.origin.parent'),
                     json_extract(body, '$.effect.compensation_for.compensates[0]')) AS other
                 FROM events)
             WHERE other IS NOT NULL",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;

    let mut family_of: HashMap<&str, usize> = runs
        .iter()
        .enumerate()
        .map(|(family, (run, _))| (run.as_str(), family))
        .collect();
    for (run, other) in &related {
        let (Some(&into), Some(&from)) =
            (family_of.get(run.as_str()), family_of.get(other.as_str()))
        else {
            continue;
        };
        for family in family_of.values_mut().filter(|family| **family == from) {
            *family = into;
        }
    }
    let mut families: BTreeMap<usize, Family> = BTreeMap::new();
    for (run, over_since) in &runs {
        let family = families
            .entry(family_of[run.as_str()])
            .or_insert_with(|| Family {
                runs: Vec::new(),
                over_since: Some(0),
            });
        family.runs.push(run.clone());
        let both = family.over_since.zip(*over_since);
        family.over_since = both.map(|(earlier, this)| earlier.max(this));
    }
    Ok(families.into_values().collect())
}
