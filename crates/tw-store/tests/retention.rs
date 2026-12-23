#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_store::{Blob, EffectState, StoreError};

#[test]
fn shred_makes_payload_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let (run, lin) = (run_id("run1"), lineage("lin1"));
    let (mut store, epoch) = start_run(&path, &run, "owner", &lin);
    let args = store.put_blob(&run, br#"{"title":"t"}"#).unwrap();
    let result = store.put_blob(&run, br#"{"number":7}"#).unwrap();
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );

    let shredded = store.shred_run(&run).unwrap();

    assert_eq!(
        (
            shredded,
            store.get_blob(&run, args).unwrap(),
            store.get_blob(&run, result).unwrap(),
            store
                .effect(&effect_key(&lin, 0))
                .unwrap()
                .map(|row| row.state),
        ),
        (
            true,
            Some(Blob::Shredded),
            Some(Blob::Shredded),
            Some(EffectState::Intended)
        )
    );
}

#[test]
fn shredded_run_takes_no_new_payload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("lin1"));
    store.put_blob(&run, b"first").unwrap();
    store.shred_run(&run).unwrap();

    let err = store.put_blob(&run, b"second").unwrap_err();

    assert!(
        matches!(err, StoreError::Shredded(ref r) if *r == run),
        "{err}"
    );
}

#[test]
fn shred_with_a_wal_reader_is_not_reported_done_until_retried() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("lin1"));
    let blob = store.put_blob(&run, b"payload").unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM events;")
        .unwrap();

    let busy = store.shred_run(&run).map_err(|err| err.to_string());
    reader.execute_batch("COMMIT").unwrap();
    let retried = store.shred_run(&run).unwrap();

    assert_eq!(
        (busy, retried, store.get_blob(&run, blob).unwrap()),
        (
            Err(
                "a reader holds the WAL; the shredded key may remain in it until a retry succeeds"
                    .to_owned()
            ),
            false,
            Some(Blob::Shredded)
        )
    );
}
