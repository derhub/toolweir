#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::WallMs;
use tw_store::StoreError;

#[test]
fn stale_epoch_append_refused() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, first_epoch) =
        start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));
    // The first owner's lease, taken at 1_000 ms, has expired at 1_000 + TTL.
    let expired_at = WallMs::new(1_000 + TTL.as_millis() as i64);
    let second_epoch = store.acquire(&run, "second", expired_at, TTL).unwrap();

    let err = store.append(&run, first_epoch, denied("c1")).unwrap_err();

    assert_eq!(
        err.to_string(),
        "run run1: epoch 1 is not the current lease epoch"
    );
    assert_eq!(second_epoch.get(), 2);
    assert_eq!(
        store.read_run(&run).unwrap().len(),
        1,
        "stale append wrote an event"
    );
    recorded(store.append(&run, second_epoch, denied("c1")).unwrap());
}

#[test]
fn live_lease_is_not_taken_over() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, _) = start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));

    let err = store
        .acquire(&run, "second", WallMs::new(2_000), TTL)
        .unwrap_err();

    assert!(matches!(err, StoreError::LeaseHeld { .. }), "got {err}");
    assert_eq!(
        err.to_string(),
        "run run1 is leased by first until 31000 ms"
    );
}

#[test]
fn heartbeat_with_stale_epoch_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, first_epoch) =
        start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));
    store
        .acquire(&run, "second", WallMs::new(40_000), TTL)
        .unwrap();

    let err = store
        .heartbeat(&run, "first", first_epoch, WallMs::new(40_001), TTL)
        .unwrap_err();

    assert_eq!(
        err.to_string(),
        "run run1: epoch 1 is not the current lease epoch"
    );
}

#[test]
fn take_over_from_gone_holder_bumps_epoch_and_fences_it() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, first_epoch) =
        start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));

    // The lease is live at 2_000 ms; the caller vouches that "first" has exited.
    let second_epoch = store
        .take_over(&run, "second", "first", WallMs::new(2_000), TTL)
        .unwrap();
    let err = store.append(&run, first_epoch, denied("c1")).unwrap_err();

    assert_eq!(
        (second_epoch.get(), err.to_string()),
        (
            2,
            "run run1: epoch 1 is not the current lease epoch".to_owned()
        )
    );
}

#[test]
fn take_over_naming_another_holder_leaves_a_live_lease() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, _) = start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));

    let err = store
        .take_over(&run, "second", "someone-else", WallMs::new(2_000), TTL)
        .unwrap_err();

    assert_eq!(
        err.to_string(),
        "run run1 is leased by first until 31000 ms"
    );
}
