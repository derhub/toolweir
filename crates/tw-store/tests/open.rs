#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{Body, WaitEvent, Waiting, WallMs};
use tw_store::{Store, StoreError};

/// The legacy toolweir store stamps `user_version` 1 too; only `application_id`
/// tells the two apart.
#[test]
fn legacy_database_is_refused_and_left_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("toolweir.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE workflow_runs (id TEXT); PRAGMA user_version = 1;")
            .unwrap();
    }
    let before = std::fs::read(&path).unwrap();

    let err = Store::open(&path, &master(), &key()).err().unwrap();

    assert_eq!(
        (err.to_string(), std::fs::read(&path).unwrap() == before),
        (
            "database is not a toolweir event store (application_id 0, user_version 1); refusing to open it"
                .to_owned(),
            true
        )
    );
}

#[test]
fn store_reopens_its_own_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (store, _) = start_run(&path, &run, "owner", &lineage("l"));
    drop(store);

    let events = Store::open(&path, &master(), &key())
        .unwrap()
        .read_run(&run)
        .unwrap();

    assert_eq!(events.len(), 1);
}

/// Its argument digests were made another way, so nothing in it can be told from a new write.
#[test]
fn older_store_with_events_is_refused_and_left_untouched() {
    for version in 1..=5 {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live.db");
        let (store, _) = start_run(&live, &run_id("run1"), "owner", &lineage("l"));
        let raw = rusqlite::Connection::open(&live).unwrap();
        raw.pragma_update(None, "user_version", version).unwrap();
        // Copied while open, as a crash leaves it: the events are in the WAL alone.
        let path = dir.path().join("tw.db");
        let wal = dir.path().join("tw.db-wal");
        std::fs::copy(&live, &path).unwrap();
        std::fs::copy(dir.path().join("live.db-wal"), &wal).unwrap();
        drop((store, raw));
        let bytes = || (std::fs::read(&path).unwrap(), std::fs::read(&wal).unwrap());
        let before = bytes();

        let err = Store::open(&path, &master(), &key()).err().unwrap();

        let shown = path.display();
        assert_eq!(
            err.to_string(),
            format!(
                "the store {shown} was written by an older toolweir (schema {version}, this toolweir needs 6) and holds runs. This toolweir compares arguments in another way, so it could send a write of that store again without asking, or roll one back with a rounded id. Nothing in the store was changed. Finish or inspect its runs with the toolweir that wrote it, or move {shown}, {shown}-wal and {shown}-shm away to start with an empty store, which does not know what was sent before"
            )
        );
        assert!(bytes() == before, "schema {version} was changed");
    }
}

/// A toolweir that knows version 6 alone must not open the store once this one has.
#[test]
fn version_6_store_keeps_its_log_and_is_stamped_7() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&path, &run, "owner", &lineage("l"));
    let write = intended_write("c1", effect_key(&lineage("l"), 0));
    recorded(store.append(&run, epoch, write).unwrap());
    let before = (store.read_run(&run).unwrap(), store.list_runs().unwrap());
    drop(store);
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.pragma_update(None, "user_version", 6).unwrap();
    drop(raw);

    let store = Store::open(&path, &master(), &key()).unwrap();

    let after = (store.read_run(&run).unwrap(), store.list_runs().unwrap());
    assert_eq!(after, before);
    let raw = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = raw
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 7);
}

/// A write is known by its ledger row alone.
#[test]
fn older_store_with_only_a_ledger_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&path, &run, "owner", &lineage("l"));
    let write = intended_write("c1", effect_key(&lineage("l"), 1));
    recorded(store.append(&run, epoch, write).unwrap());
    drop(store);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM events; PRAGMA user_version = 5;")
        .unwrap();

    let err = Store::open(&path, &master(), &key()).err().unwrap();

    assert!(
        matches!(&err, StoreError::Outdated { found: 5, path: named } if *named == path),
        "{err}"
    );
}

/// Version 2 allowed fewer run states, which a `CHECK` in its tables lists.
#[test]
fn older_store_without_events_is_upgraded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    drop(Store::open(&path, &master(), &key()).unwrap());
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DROP TABLE runs;
             CREATE TABLE runs (
                 run TEXT PRIMARY KEY, lineage TEXT NOT NULL, script TEXT NOT NULL,
                 policy TEXT NOT NULL,
                 state TEXT NOT NULL CHECK (state IN ('running','completed','failed')),
                 started_at INTEGER NOT NULL, ended_at INTEGER
             );
             DROP TABLE modules; DROP TABLE breakers; DROP TABLE rate_slots;
             DROP TABLE waits; DROP TABLE signals;
             PRAGMA user_version = 2;",
        )
        .unwrap();

    let run = run_id("run1");
    let (mut store, epoch) = start_run(&path, &run, "owner", &lineage("l"));
    let (call, wake_at) = (call_id("c-1"), WallMs::new(5));
    let set = Body::Wait(WaitEvent::TimerSet {
        call: call.clone(),
        ms: 5,
        wake_at,
    });
    recorded(store.append(&run, epoch, set).unwrap());
    let waiting = Waiting::Timer { call, wake_at };
    let suspended = Body::Suspended { waiting };
    recorded(store.append(&run, epoch, suspended).unwrap());
    drop(store);

    let store = Store::open(&path, &master(), &key()).unwrap();
    assert_eq!(store.list_runs().unwrap()[0].state, "sleeping");
}
