#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{Body, EffectEvent, RunEnd, WallMs};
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

/// The first owner's send returns after its run was taken over and the call recovered.
#[test]
fn stale_lease_append_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, first_epoch) =
        start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));
    recorded(
        store
            .append(
                &run,
                first_epoch,
                intended_write("c1", effect_key(&lineage("l"), 1)),
            )
            .unwrap(),
    );
    let second_epoch = store
        .take_over(&run, "second", "first", WallMs::new(2_000), TTL)
        .unwrap();
    recorded(store.append(&run, second_epoch, unknown("c1")).unwrap());

    let late = store
        .append(&run, first_epoch, completed_not_sent("c1"))
        .unwrap_err();

    let terminal = store
        .read_run(&run)
        .unwrap()
        .into_iter()
        .filter(|event| {
            matches!(
                event.body,
                Body::Effect(EffectEvent::Completed { .. } | EffectEvent::Unknown { .. })
            )
        })
        .count();
    assert_eq!(
        (late.to_string(), terminal),
        (
            "run run1: epoch 1 is not the current lease epoch".to_owned(),
            1
        )
    );
}

#[test]
fn released_lease_is_free_at_once_and_fences_its_old_holder() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let (mut store, first_epoch) =
        start_run(&dir.path().join("tw.db"), &run, "first", &lineage("l"));

    store.release(&run, "first", first_epoch).unwrap();
    let second_epoch = store
        .acquire(&run, "second", WallMs::new(1_001), TTL)
        .unwrap();
    let late = store.append(&run, first_epoch, denied("c1")).unwrap_err();
    // Releasing a lease someone else holds by now changes nothing.
    store.release(&run, "first", first_epoch).unwrap();
    let third = store
        .acquire(&run, "third", WallMs::new(1_002), TTL)
        .unwrap_err();

    assert_eq!(
        (second_epoch.get(), late.to_string(), third.to_string()),
        (
            2,
            "run run1: epoch 1 is not the current lease epoch".to_owned(),
            "run run1 is leased by second until 31001 ms".to_owned()
        )
    );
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

/// A parent taken over since the fork looked at it may have sent more: nothing is written.
#[test]
fn superseding_run_starts_only_while_it_holds_its_parent() {
    let dir = tempfile::tempdir().unwrap();
    let (parent, child) = (run_id("parent"), run_id("child"));
    let (mut store, stale) = start_run(&dir.path().join("tw.db"), &parent, "first", &lineage("l"));
    let held = store
        .take_over(&parent, "second", "first", WallMs::new(2_000), TTL)
        .unwrap();
    let epoch = store
        .acquire(&child, "second", WallMs::new(2_000), TTL)
        .unwrap();
    let started = || run_started(&lineage("l"));

    let refused = store
        .append_superseding(&child, epoch, started(), (&parent, stale), |_| false)
        .unwrap_err();
    let after_refusal = (
        store.read_run(&child).unwrap().len(),
        store.read_run(&parent).unwrap().len(),
    );
    store
        .append_superseding(&child, epoch, started(), (&parent, held), |_| false)
        .unwrap();

    let ended = store.read_run(&parent).unwrap().pop().unwrap().body;
    assert_eq!(
        (
            refused.to_string(),
            after_refusal,
            store.read_run(&child).unwrap().len(),
            ended
        ),
        (
            "run parent: epoch 1 is not the current lease epoch".to_owned(),
            (0, 1),
            1,
            Body::Finished {
                end: RunEnd::Superseded(child)
            }
        )
    );
}
