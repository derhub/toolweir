#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{Body, RunEnd, WaitEvent, Waiting, WallMs};
use tw_store::Store;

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
            "database is not a tw event store (application_id 0, user_version 1); refusing to open it"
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

/// Version 2 allowed fewer run and call states, which a `CHECK` in its tables lists.
#[test]
fn version_2_database_keeps_its_runs_and_accepts_the_new_states() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&path, &run, "owner", &lineage("l"));
    recorded(
        store
            .append(
                &run,
                epoch,
                intended_write("c1", effect_key(&lineage("l"), 1)),
            )
            .unwrap(),
    );
    drop(store);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE r AS SELECT * FROM runs;
             DROP TABLE runs;
             CREATE TABLE runs (
                 run TEXT PRIMARY KEY, lineage TEXT NOT NULL, script TEXT NOT NULL,
                 policy TEXT NOT NULL,
                 state TEXT NOT NULL CHECK (state IN ('running','completed','failed')),
                 started_at INTEGER NOT NULL, ended_at INTEGER
             );
             INSERT INTO runs SELECT * FROM r;
             DROP TABLE r;
             DROP TABLE modules; DROP TABLE breakers; DROP TABLE rate_slots;
             PRAGMA user_version = 2;",
        )
        .unwrap();

    let mut store = Store::open(&path, &master(), &key()).unwrap();
    let waiting = Waiting::Resolution(call_id("c1"));
    recorded(store.append(&run, epoch, unknown("c1")).unwrap());
    recorded(
        store
            .append(&run, epoch, Body::Suspended { waiting })
            .unwrap(),
    );

    let runs = store.list_runs().unwrap();
    assert_eq!(
        (runs.len(), &runs[0].run, runs[0].state.to_string()),
        (1, &run, "suspended".to_owned())
    );
}

#[test]
fn version_3_database_accepts_a_superseded_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (store, epoch) = start_run(&path, &run, "owner", &lineage("l"));
    drop(store);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE r AS SELECT * FROM runs;
             DROP TABLE runs;
             CREATE TABLE runs (
                 run TEXT PRIMARY KEY, lineage TEXT NOT NULL, script TEXT NOT NULL,
                 policy TEXT NOT NULL,
                 state TEXT NOT NULL
                     CHECK (state IN ('running','suspended','completed','failed','diverged')),
                 started_at INTEGER NOT NULL, ended_at INTEGER
             );
             INSERT INTO runs SELECT * FROM r;
             DROP TABLE r;
             PRAGMA user_version = 3;",
        )
        .unwrap();

    let mut store = Store::open(&path, &master(), &key()).unwrap();
    let end = RunEnd::Superseded(run_id("child"));
    recorded(store.append(&run, epoch, Body::Finished { end }).unwrap());

    let runs = store.list_runs().unwrap();
    assert_eq!(
        (runs.len(), &runs[0].run, runs[0].state.to_string()),
        (1, &run, "superseded".to_owned())
    );
}

#[test]
fn version_4_database_accepts_a_sleeping_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (store, epoch) = start_run(&path, &run, "owner", &lineage("l"));
    drop(store);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE r AS SELECT * FROM runs;
             DROP TABLE runs;
             CREATE TABLE runs (
                 run TEXT PRIMARY KEY, lineage TEXT NOT NULL, script TEXT NOT NULL,
                 policy TEXT NOT NULL,
                 state TEXT NOT NULL CHECK (state IN
                     ('running','suspended','completed','failed','diverged','superseded')),
                 started_at INTEGER NOT NULL, ended_at INTEGER
             );
             INSERT INTO runs SELECT * FROM r;
             DROP TABLE r;
             DROP TABLE waits; DROP TABLE signals;
             PRAGMA user_version = 4;",
        )
        .unwrap();

    let mut store = Store::open(&path, &master(), &key()).unwrap();
    let call = call_id("c-1");
    let wake_at = WallMs::new(5);
    let set = Body::Wait(WaitEvent::TimerSet {
        call: call.clone(),
        ms: 5,
        wake_at,
    });
    recorded(store.append(&run, epoch, set).unwrap());
    let waiting = Waiting::Timer { call, wake_at };
    recorded(
        store
            .append(&run, epoch, Body::Suspended { waiting })
            .unwrap(),
    );

    assert_eq!(store.list_runs().unwrap()[0].state, "sleeping");
}
