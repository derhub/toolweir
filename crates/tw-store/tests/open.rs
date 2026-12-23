#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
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
