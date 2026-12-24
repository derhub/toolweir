#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{Body, EffectEvent, Outcome, WallMs};
use tw_store::{Appended, EffectRow, EffectState};

#[test]
fn ledger_unique_effect_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let lin = lineage("lin1");
    let (parent, child) = (run_id("parent"), run_id("child"));
    let (mut store, parent_epoch) = start_run(&path, &parent, "owner", &lin);
    let first = recorded(
        store
            .append(
                &parent,
                parent_epoch,
                intended_write("c1", effect_key(&lin, 0)),
            )
            .unwrap(),
    );

    // A second run of the same lineage issuing the same step at attempt 0.
    let child_epoch = store
        .acquire(&child, "owner", WallMs::new(1_000), TTL)
        .unwrap();
    recorded(
        store
            .append(&child, child_epoch, run_started(&lin))
            .unwrap(),
    );
    let duplicate = store
        .append(
            &child,
            child_epoch,
            intended_write("c1", effect_key(&lin, 0)),
        )
        .unwrap();

    assert_eq!(duplicate, Appended::DuplicateBlocked);
    assert_eq!(
        store.read_run(&child).unwrap().len(),
        1,
        "blocked append wrote an event"
    );
    assert_eq!(
        store.effect(&effect_key(&lin, 0)).unwrap(),
        Some(EffectRow {
            effect: effect_key(&lin, 0),
            content: match &first.body {
                Body::Effect(EffectEvent::Intended { content, .. }) => *content,
                other => panic!("unexpected body {other:?}"),
            },
            lineage: lin.clone(),
            run: parent.clone(),
            call: call_id("c1"),
            state: EffectState::Intended,
            at: first.at,
        })
    );

    let rerun = store
        .append(
            &child,
            child_epoch,
            intended_write("c1", effect_key(&lin, 1)),
        )
        .unwrap();
    assert!(
        matches!(rerun, Appended::Recorded(_)),
        "attempt 1 was blocked: {rerun:?}"
    );
}

fn row(
    lin: &tw_model::LineageId,
    run: &tw_model::RunId,
    call: &str,
    state: EffectState,
    at: WallMs,
) -> EffectRow {
    EffectRow {
        effect: effect_key(lin, 0),
        content: content_key(),
        lineage: lin.clone(),
        run: run.clone(),
        call: call_id(call),
        state,
        at,
    }
}

#[test]
fn ledger_not_sent_write_may_be_reserved_again() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    let not_sent = Body::Effect(EffectEvent::Completed {
        reason: None,
        will_retry: false,
        call: call_id("c1"),
        outcome: Outcome::NotSent,
    });
    recorded(store.append(&run, epoch, not_sent).unwrap());

    let retry = recorded(
        store
            .append(&run, epoch, intended_write("c2", effect_key(&lin, 0)))
            .unwrap(),
    );

    assert_eq!(
        store.effect(&effect_key(&lin, 0)).unwrap(),
        Some(row(&lin, &run, "c2", EffectState::Intended, retry.at))
    );
}

#[test]
fn not_sent_call_whose_row_another_call_took_over_is_a_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    let intend = |call| intended_write(call, effect_key(&lin, 0));
    for body in [intend("c1"), completed_not_sent("c1"), intend("c2")] {
        recorded(store.append(&run, epoch, body).unwrap());
    }

    let while_in_flight = store.append(&run, epoch, intend("c1")).unwrap();
    recorded(store.append(&run, epoch, completed_not_sent("c2")).unwrap());
    let taken_back = recorded(store.append(&run, epoch, intend("c1")).unwrap());

    assert_eq!(while_in_flight, Appended::DuplicateBlocked);
    assert_eq!(
        store.effect(&effect_key(&lin, 0)).unwrap(),
        Some(row(&lin, &run, "c1", EffectState::Intended, taken_back.at))
    );
}

#[test]
fn ledger_tracks_completion_state() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    let unknown = recorded(store.append(&run, epoch, unknown("c1")).unwrap());

    assert_eq!(
        store.effect(&effect_key(&lin, 0)).unwrap(),
        Some(row(&lin, &run, "c1", EffectState::Unknown, unknown.at))
    );
}

#[test]
fn not_sent_after_unknown_is_refused_and_blocks_resend() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    let unknown = recorded(store.append(&run, epoch, unknown("c1")).unwrap());
    let not_sent = Body::Effect(EffectEvent::Completed {
        reason: None,
        will_retry: false,
        call: call_id("c1"),
        outcome: Outcome::NotSent,
    });

    let err = store.append(&run, epoch, not_sent).unwrap_err();
    let resend = store
        .append(&run, epoch, intended_write("c2", effect_key(&lin, 0)))
        .unwrap();

    assert_eq!(
        err.to_string(),
        "run run1 call c1: no intended record to move to not_sent"
    );
    assert_eq!(resend, Appended::DuplicateBlocked);
    assert_eq!(store.read_run(&run).unwrap().last(), Some(&unknown));
    assert_eq!(
        store.effect(&effect_key(&lin, 0)).unwrap(),
        Some(row(&lin, &run, "c1", EffectState::Unknown, unknown.at))
    );
}

#[test]
fn resolution_of_a_call_not_unknown_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    let resolved = Body::Effect(EffectEvent::Resolved {
        call: call_id("c1"),
        to: tw_model::Resolution::NotDone,
        by: tw_model::Resolver::User,
    });

    let err = store.append(&run, epoch, resolved).unwrap_err();

    assert_eq!(
        err.to_string(),
        "run run1 call c1: no unknown record to move to not_done"
    );
}

#[test]
fn denied_after_intended_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    let intended = recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );

    let err = store.append(&run, epoch, denied("c1")).unwrap_err();

    assert_eq!(
        err.to_string(),
        "run run1 call c1 is intended; it cannot move to denied"
    );
    assert_eq!(store.read_run(&run).unwrap().last(), Some(&intended));
}
