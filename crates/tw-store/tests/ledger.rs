#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{
    Body, Compensation, EarlierSend, EffectEvent, Outcome, SentKey, StepKey, UpstreamKey, WallMs,
};
use tw_store::{Appended, EffectRow, EffectState, RepeatCheck};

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
        issued: None,
        held: None,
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
        issued: None,
        held: None,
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
        next_attempt: None,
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

#[test]
fn unknown_write_is_sent_again_only_under_an_upstream_key() {
    for keyed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let lin = lineage("lin1");
        let run = run_id("r1");
        let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
        let mut write = intended_write("c1", effect_key(&lin, 0));
        if let (true, Body::Effect(EffectEvent::Intended { upstream_key, .. })) =
            (keyed, &mut write)
        {
            *upstream_key = Some(SentKey {
                key: UpstreamKey::derive(&effect_key(&lin, 0)),
                arg: "/key".to_owned(),
                digest: None,
            });
        }
        recorded(store.append(&run, epoch, write.clone()).unwrap());
        recorded(store.append(&run, epoch, unknown("c1")).unwrap());

        let again = store.append(&run, epoch, write);

        assert_eq!(
            matches!(again, Ok(Appended::Recorded(_))),
            keyed,
            "{again:?}"
        );
        let state = store.effect(&effect_key(&lin, 0)).unwrap().unwrap().state;
        let expected = if keyed {
            EffectState::Intended
        } else {
            EffectState::Unknown
        };
        assert_eq!(state, expected);
    }
}

#[test]
fn send_of_content_another_run_sent_is_held_back_until_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let (lin1, lin2) = (lineage("lin1"), lineage("lin2"));
    let (first, second) = (run_id("r1"), run_id("r2"));
    let (mut store, epoch) = start_run(&path, &first, "owner", &lin1);
    recorded(
        store
            .append(&first, epoch, intended_write("c1", effect_key(&lin1, 0)))
            .unwrap(),
    );
    let sent = recorded(store.append(&first, epoch, completed_ok("c1")).unwrap());
    drop(store);
    let (mut store, epoch) = start_run(&path, &second, "owner", &lin2);
    let earlier = EarlierSend {
        run: first,
        call: call_id("c1"),
        at: sent.at,
    };
    let mut send = |since: i64, accepted: Option<&EarlierSend>| {
        let check = RepeatCheck {
            since: WallMs::new(since),
            accepted,
        };
        let body = intended_write("c1", effect_key(&lin2, 0));
        store
            .append_send(&second, epoch, body, check, None)
            .unwrap()
    };

    let held = send(sent.at.get(), None);
    let accepted = send(sent.at.get(), Some(&earlier));

    assert_eq!(held, Appended::Repeats(earlier));
    assert!(matches!(accepted, Appended::Recorded(_)), "{accepted:?}");
}

#[test]
fn accepted_send_counts_again_once_its_row_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let lin = lineage("lin1");
    let first = run_id("r1");
    let (mut store, epoch) = start_run(&path, &first, "owner", &lin);
    let intended = intended_write("c1", effect_key(&lin, 0));
    recorded(store.append(&first, epoch, intended).unwrap());
    let lost = recorded(store.append(&first, epoch, unknown("c1")).unwrap());
    let shown = EarlierSend {
        run: first.clone(),
        call: call_id("c1"),
        at: lost.at,
    };
    let check = RepeatCheck {
        since: WallMs::new(0),
        accepted: Some(&shown),
    };
    let other = run_id("r2");

    let before = store.earlier_send(&content_key(), &other, check).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let resolved = Body::Effect(EffectEvent::Resolved {
        call: call_id("c1"),
        to: tw_model::Resolution::Done(tw_model::BlobRef::new(0)),
        by: tw_model::Resolver::User,
        next_attempt: None,
    });
    let settled = recorded(store.append(&first, epoch, resolved).unwrap());
    let after = store.earlier_send(&content_key(), &other, check).unwrap();

    assert_eq!(
        (before, after),
        (
            None,
            Some(EarlierSend {
                run: first,
                call: call_id("c1"),
                at: settled.at,
            })
        )
    );
}

#[test]
fn compensation_moves_only_an_applied_write_and_its_success_is_final() {
    let dir = tempfile::tempdir().unwrap();
    let lin = lineage("lin1");
    let run = run_id("run1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    let write = effect_key(&lin, 0);
    let about = |call: &str, by: Compensation| {
        Body::Effect(EffectEvent::CompensationFor {
            call: call_id(call),
            compensates: (run.clone(), call_id("c1")),
            by,
        })
    };
    let done = |call: &str| {
        Body::Effect(EffectEvent::Completed {
            call: call_id(call),
            outcome: Outcome::Ok(tw_model::BlobRef::new(0)),
            reason: None,
            will_retry: false,
            issued: None,
            held: None,
        })
    };
    let step = StepKey::Compensation {
        target: target(),
        of: write,
    };
    let mut undo = intended_write("c2", tw_model::EffectKey::derive(&key(), &lin, &step, 0));
    if let Body::Effect(EffectEvent::Intended { step: of, .. }) = &mut undo {
        *of = step;
    }

    recorded(
        store
            .append(&run, epoch, intended_write("c1", write))
            .unwrap(),
    );
    let too_early = store.append(&run, epoch, about("c2", Compensation::Call));
    let mut states = Vec::new();
    for body in [
        done("c1"),
        about("c2", Compensation::Call),
        undo,
        about("c3", Compensation::Skipped),
        done("c2"),
    ] {
        recorded(store.append(&run, epoch, body).unwrap());
        states.push(store.effect(&write).unwrap().unwrap().state);
    }

    assert_eq!(
        too_early.unwrap_err().to_string(),
        "run run1 call c1: no done record to move to comp_stuck"
    );
    assert_eq!(
        states,
        [
            EffectState::Done,
            EffectState::CompStuck,
            EffectState::CompStuck,
            EffectState::Done,
            EffectState::Compensated,
        ]
    );
}

#[test]
fn rollback_logs_nothing_once_another_owner_holds_the_run_it_reverses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let lin = lineage("lin1");
    let (target_run, rollback) = (run_id("r1"), run_id("r2"));
    let (mut store, held) = start_run(&path, &target_run, "owner", &lin);
    recorded(
        store
            .append(&target_run, held, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    recorded(store.append(&target_run, held, completed_ok("c1")).unwrap());
    drop(store);
    let (mut store, epoch) = start_run(&path, &rollback, "owner", &lin);
    let about = |call: &str| {
        Body::Effect(EffectEvent::CompensationFor {
            call: call_id(call),
            compensates: (target_run.clone(), call_id("c1")),
            by: Compensation::Call,
        })
    };
    let check = RepeatCheck {
        since: WallMs::new(0),
        accepted: None,
    };
    let reverses = (&target_run, held);

    recorded(
        store
            .append_compensation(&rollback, epoch, about("c1"), reverses)
            .unwrap(),
    );
    let ttl = std::time::Duration::from_secs(60);
    store
        .take_over(&target_run, "other", "owner", WallMs::new(0), ttl)
        .unwrap();
    let logged = store.read_run(&rollback).unwrap();
    let refused = [
        store.append_compensation(&rollback, epoch, about("c2"), reverses),
        store.append_send(
            &rollback,
            epoch,
            intended_write("c1", effect_key(&lin, 1)),
            check,
            Some(reverses),
        ),
    ]
    .map(|result| result.unwrap_err().to_string());

    assert_eq!(
        refused,
        [(); 2].map(|()| "run r1: epoch 1 is not the current lease epoch".to_owned())
    );
    assert_eq!(store.read_run(&rollback).unwrap(), logged);
}
