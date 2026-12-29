#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{Fixture, NeverAsked, approve, call, events, sandbox};
use serde_json::json;
use tw_gateway::{
    ApprovalRequest, Approver, Choice, Delivered, ForkRequest, Gateway, Left, Rollback,
    RollbackRequest, Stuck, Verdict,
};
use tw_model::{CallId, RunId, SchemaHash, SecretName, UnknownCause, Waiting, WallMs};
use tw_sandbox::{End, Report};
use tw_secrets::{Keyring, SecretsFile, Vault};
use tw_store::{EffectState, StoreError};

const THREE_THINGS: &str = r#"for (const n of [1, 2, 3]) await tw.call("fake.make_thing", { n });"#;
const UNDO_THING: &str =
    r#"compensate = { tool = "undo_thing", args = { id = "$result/id", n = "$args/n" } }"#;

/// Gives every question the same answer and keeps what was asked about.
struct Answers(bool, Rc<RefCell<Vec<String>>>);

impl Approver for Answers {
    fn approve(&self, request: &ApprovalRequest<'_>) -> bool {
        let id = &request.args["id"];
        self.1.borrow_mut().push(format!("{} {id}", request.target));
        self.0
    }
}

/// Agrees, but only after another process took over the run being rolled back, as when its
/// lease ran out while the user was deciding.
struct AgreesTooLate(PathBuf, RunId);

impl Approver for AgreesTooLate {
    fn approve(&self, _: &ApprovalRequest<'_>) -> bool {
        let Self(dir, run) = self;
        let mut store = Fixture::at(dir).store();
        // Taken at time zero, so that lease has expired for the next one to ask.
        let (at, ttl) = (WallMs::new(0), Duration::from_secs(1));
        let Err(StoreError::LeaseHeld { owner, .. }) = store.acquire(run, "other", at, ttl) else {
            panic!("the rollback does not hold {run}");
        };
        store.take_over(run, "other", &owner, at, ttl).unwrap();
        true
    }
}

/// A reviewed write `<server>.<tool>` with `more` keys.
fn entry(target: &str, decision: &str, more: &str) -> String {
    let (server, tool) = target.split_once('.').unwrap();
    let schema = SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
    format!(
        "[server.{server}.tool.{tool}]\nclass = \"write\"\ndecision = \"{decision}\"\nschema = \"{schema}\"\n{more}\n"
    )
}

/// Everything is sent without approval, and only `make_thing` can be reversed.
fn policy() -> String {
    entry("fake.make_thing", "allow", UNDO_THING)
        + &entry("fake.undo_thing", "allow", "")
        + &entry("fake.write_once", "allow", "")
        + &entry("fake.die_after_read", "allow", "")
}

fn open(fx: &Fixture, policy: &str, approver: impl Approver + 'static) -> Gateway {
    fx.gateway_of(&[("fake", 0.0)], policy, "", approver)
}

async fn execute(gateway: &Gateway, script: &str) -> Report {
    sandbox().execute(gateway, script).await.unwrap()
}

fn of(run: &RunId) -> RollbackRequest<'_> {
    RollbackRequest {
        run,
        retry: &[],
        skip: &[],
        compensated: &[],
    }
}

fn from_first<'a>(parent: &'a RunId, rest: Option<Choice>) -> ForkRequest<'a> {
    ForkRequest {
        parent,
        at: "c-1",
        keep: &[],
        rerun: &[],
        rest,
        source: None,
        dry_run: false,
    }
}

fn calls(ids: &[&str]) -> Vec<CallId> {
    ids.iter().map(|id| call(id)).collect()
}

fn made(n: u32) -> String {
    format!(r#"make_thing {{"n": {n}}}"#)
}

fn undone(n: u32) -> String {
    format!(r#"undo_thing {{"id": "thing-{n}", "n": {n}}}"#)
}

/// How `undo_thing` treats the things named, as `<id> error` or `<id> die` lines.
fn undo_fails(dir: &Path, how: &str) {
    std::fs::write(dir.join("undo"), how).unwrap();
}

fn states(gateway: &Gateway, run: &RunId) -> Vec<Option<EffectState>> {
    let store = gateway.store();
    ["c-1", "c-2", "c-3"]
        .map(|id| store.applied_effect(run, &call(id)).unwrap())
        .map(|row| row.map(|row| row.state))
        .to_vec()
}

/// What rolling back `request` does, without the id of the run it did it in.
async fn roll_back(gateway: &Gateway, request: &RollbackRequest<'_>) -> Rollback {
    let done = gateway.rollback(request).await.unwrap();
    Rollback { run: None, ..done }
}

async fn refusal(gateway: &Gateway, request: &RollbackRequest<'_>) -> String {
    gateway.rollback(request).await.unwrap_err().to_string()
}

fn compensated(ids: &[&str]) -> Rollback {
    Rollback {
        run: None,
        compensated: calls(ids),
        stuck: None,
        left: Vec::new(),
    }
}

/// `c-2` of [`THREE_THINGS`] is stuck because its compensator reported an error.
async fn stuck_at_second(gateway: &Gateway, dir: &Path) -> RunId {
    let run = execute(gateway, THREE_THINGS).await.run;
    undo_fails(dir, "thing-2 error");
    let failed = gateway.rollback(&of(&run)).await.unwrap();
    assert!(failed.stuck.is_some(), "{failed:?}");
    undo_fails(dir, "");
    run
}

#[tokio::test]
async fn compensate_reverse_order() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let parent = execute(&gateway, THREE_THINGS).await.run;

    let rolled_back = roll_back(&gateway, &of(&parent)).await;
    let child = sandbox()
        .fork(&gateway, &from_first(&parent, Some(Choice::Rerun)))
        .await
        .unwrap();

    assert_eq!(
        (rolled_back, child.end, fx.call_log()),
        (
            compensated(&["c-3", "c-2", "c-1"]),
            End::Completed(json!(null)),
            vec![
                made(1),
                made(2),
                made(3),
                undone(3),
                undone(2),
                undone(1),
                made(1),
                made(2),
                made(3),
            ]
        )
    );
}

#[tokio::test]
async fn compensation_follows_completion_not_issue() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let undo = |tool: &str| {
        format!(r#"compensate = {{ tool = "undo_thing", args = {{ id = "{tool}" }} }}"#)
    };
    let policy = entry("late.slow", "allow", &undo("slow"))
        + &entry("late.undo_thing", "allow", "")
        + &entry("fake.write_once", "allow", &undo("write_once"))
        + &entry("fake.undo_thing", "allow", "");
    let gateway = fx.gateway_of(&[("late", 0.5), ("fake", 0.0)], &policy, "", NeverAsked);
    let run = execute(
        &gateway,
        r#"await Promise.all([tw.call("late.slow"), tw.call("fake.write_once")]);"#,
    )
    .await
    .run;

    assert_eq!(
        roll_back(&gateway, &of(&run)).await,
        compensated(&["c-1", "c-2"])
    );
}

#[tokio::test]
async fn compensation_failure_halts() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let run = execute(&gateway, THREE_THINGS).await.run;
    undo_fails(dir.path(), "thing-2 error");

    let done = gateway.rollback(&of(&run)).await.unwrap();

    let by = done.run.clone().unwrap();
    assert_eq!(
        (
            done,
            fx.call_log().split_off(3),
            states(&gateway, &run),
            events(&gateway, &by),
        ),
        (
            Rollback {
                run: Some(by),
                compensated: calls(&["c-3"]),
                stuck: Some(Stuck {
                    call: call("c-2"),
                    outcome: Delivered::ToolError {
                        call: call("c-2"),
                        result: json!({"content": [], "isError": true}),
                    },
                }),
                left: Vec::new(),
            },
            vec![undone(3), undone(2)],
            vec![
                Some(EffectState::Done),
                Some(EffectState::CompStuck),
                Some(EffectState::Compensated),
            ],
            [
                "started",
                "compensation_for c-1",
                "intended c-1",
                "completed c-1",
                "compensation_for c-2",
                "intended c-2",
                "completed c-2",
                "finished",
            ]
            .map(ToOwned::to_owned)
            .to_vec(),
        )
    );
}

#[tokio::test]
async fn stuck_write_is_retried_only_when_named_and_approved() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let asked = Rc::default();
    let gateway = open(&fx, &policy(), Answers(true, Rc::clone(&asked)));
    let run = stuck_at_second(&gateway, dir.path()).await;
    let sent = fx.call_log().len();

    let plain = refusal(&gateway, &of(&run)).await;
    let sent_by_plain = fx.call_log().len() - sent;
    let retried = roll_back(
        &gateway,
        &RollbackRequest {
            retry: &calls(&["c-2"]),
            ..of(&run)
        },
    )
    .await;

    assert_eq!(
        (plain, sent_by_plain, retried),
        (
            format!(
                "run {run} cannot be rolled back: say what to do with c-2 (fake.make_thing): an \
                 earlier try to compensate it did not succeed; use --retry, --skip, or --compensated"
            ),
            0,
            compensated(&["c-2", "c-1"]),
        )
    );
    assert_eq!(
        (fx.call_log().split_off(sent), asked.take()),
        (
            vec![undone(2), undone(1)],
            vec![r#"fake.undo_thing "thing-2""#.to_owned()],
        )
    );
}

#[tokio::test]
async fn stuck_write_can_be_skipped_or_marked_compensated() {
    let mut seen = Vec::new();
    for skip in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = open(&fx, &policy(), NeverAsked);
        let run = stuck_at_second(&gateway, dir.path()).await;
        let sent = fx.call_log().len();
        let named = calls(&["c-2"]);
        let (skip, compensated): (&[_], &[_]) = if skip { (&named, &[]) } else { (&[], &named) };
        let request = RollbackRequest {
            skip,
            compensated,
            ..of(&run)
        };
        let done = roll_back(&gateway, &request).await;
        seen.push((
            done.compensated,
            fx.call_log().split_off(sent),
            states(&gateway, &run)[1],
        ));
    }

    assert_eq!(
        seen,
        [EffectState::Done, EffectState::Compensated].map(|state| (
            calls(&["c-1"]),
            vec![undone(1)],
            Some(state)
        ))
    );
}

#[tokio::test]
async fn unknown_compensator_is_never_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let run = execute(&gateway, THREE_THINGS).await.run;
    undo_fails(dir.path(), "thing-2 die");

    let halted = gateway.rollback(&of(&run)).await.unwrap();
    let by = halted.run.unwrap();
    let named = calls(&["c-2"]);
    let retry = RollbackRequest {
        retry: &named,
        ..of(&run)
    };
    let refused = refusal(&gateway, &retry).await;
    gateway
        .resolve(&by, &call("c-2"), Verdict::Done(&json!(null)))
        .unwrap();
    let resolved = states(&gateway, &run)[1];
    let rest = roll_back(&gateway, &of(&run)).await;

    assert_eq!(
        (halted.stuck, refused, resolved, rest),
        (
            Some(Stuck {
                call: call("c-2"),
                outcome: Delivered::Unknown {
                    call: call("c-2"),
                    cause: UnknownCause::TransportLost,
                },
            }),
            format!(
                "run {run} cannot be rolled back: whether c-2 (fake.make_thing) was compensated is \
                 unknown; settle it first with toolweir resolve {by} c-2 done|not-done"
            ),
            Some(EffectState::Compensated),
            compensated(&["c-1"]),
        )
    );
    assert_eq!(
        fx.call_log().split_off(3),
        [undone(3), undone(2), undone(1)]
    );
}

#[tokio::test]
async fn rollback_that_cannot_reverse_every_write_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let fixed = execute(
        &gateway,
        r#"await tw.call("fake.make_thing", { n: 1 }); await tw.call("fake.write_once");
           await tw.call("fake.make_thing", { n: 3 });"#,
    )
    .await
    .run;
    let unknown = execute(
        &gateway,
        r#"await tw.call("fake.make_thing", { n: 5 }); await tw.call("fake.die_after_read");"#,
    )
    .await
    .run;
    let sent = fx.call_log();

    let refused = [
        refusal(&gateway, &of(&fixed)).await,
        refusal(&gateway, &of(&unknown)).await,
    ];
    let untouched = fx.call_log() == sent;
    let named = calls(&["c-2"]);
    let skipping = RollbackRequest {
        skip: &named,
        ..of(&fixed)
    };
    let skipped = roll_back(&gateway, &skipping).await;

    assert_eq!(
        (refused, untouched, skipped),
        (
            [
                format!(
                    "run {fixed} cannot be rolled back: say what to do with c-2 (fake.write_once): \
                     policy declares no compensator for it; use --retry, --skip, or --compensated"
                ),
                format!(
                    "run {unknown} cannot be rolled back: the outcome of c-2 (fake.die_after_read) \
                     is unknown; settle it first with toolweir resolve {unknown} <call> done|not-done"
                ),
            ],
            true,
            compensated(&["c-3", "c-1"]),
        )
    );
}

#[tokio::test]
async fn unusable_compensators_are_refused_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let undo = |tool: &str| {
        format!(r#"compensate = {{ tool = "{tool}", args = {{ id = "$result/id" }} }}"#)
    };
    let read = entry("fake.read_thing", "allow", "").replace("\"write\"", "\"read\"");
    let policy = entry("fake.make_thing", "allow", &undo("undo_thing"))
        + "secrets = [\"id\"]\n"
        + &entry("fake.write_once", "allow", &undo("undo_thing"))
        + &entry("fake.echo_encoded", "allow", &undo("read_thing"))
        + &read;
    // The id of the thing is a secret, so its result is logged without it.
    let keys = keyring_core::mock::Store::new().unwrap();
    Vault::new(
        Box::new(Keyring::new(keys.clone())),
        dir.path().join("keys.lock"),
        SecretsFile::default(),
    )
    .set_secret(&SecretName::parse("id").unwrap(), "thing-7")
    .unwrap();
    let keys = Keyring::new(keys);
    let gateway = fx.gateway_keyed(&[("fake", 0.0)], &policy, "", NeverAsked, keys);
    let run = execute(
        &gateway,
        r#"await tw.call("fake.make_thing", { n: 7 });
           await tw.call("fake.write_once");
           await tw.call("fake.echo_encoded");"#,
    )
    .await
    .run;

    assert_eq!(
        (refusal(&gateway, &of(&run)).await, fx.call_log().len()),
        (
            format!(
                "run {run} cannot be rolled back: say what to do with c-3 (fake.echo_encoded): \
                 policy calls its compensator a read; c-2 (fake.write_once): its compensator needs \
                 a value that its arguments and structured result do not have; c-1 \
                 (fake.make_thing): its compensator needs a value that was redacted; use --retry, \
                 --skip, or --compensated"
            ),
            3,
        )
    );
}

#[tokio::test]
async fn declined_compensator_leaves_the_write_stuck() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let ask =
        entry("fake.make_thing", "allow", UNDO_THING) + &entry("fake.undo_thing", "approve", "");
    let gateway = open(&fx, &ask, Answers(false, Rc::default()));
    let run = execute(&gateway, THREE_THINGS).await.run;

    let done = gateway.rollback(&of(&run)).await.unwrap();

    assert_eq!(
        (
            done.stuck.map(|stuck| stuck.call),
            fx.call_log().len(),
            states(&gateway, &run),
        ),
        (
            Some(call("c-3")),
            3,
            vec![
                Some(EffectState::Done),
                Some(EffectState::Done),
                Some(EffectState::CompStuck),
            ],
        )
    );
}

#[tokio::test]
async fn rollback_ends_an_unfinished_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let ask = policy() + &entry("fake.echo_encoded", "approve", "");
    let gateway = open(&fx, &ask, NeverAsked);
    let waiting = execute(
        &gateway,
        r#"await tw.call("fake.make_thing", { n: 1 }); await tw.call("fake.echo_encoded");"#,
    )
    .await;
    assert_eq!(waiting.end, End::Suspended(Waiting::Approval(call("c-2"))));

    let done = roll_back(&gateway, &of(&waiting.run)).await;
    let approval = gateway.pending_approval(&waiting.run, &call("c-2"));
    let resumed = sandbox().resume(&gateway, &waiting.run).await;

    assert_eq!(done, compensated(&["c-1"]));
    assert!(approval.is_err() && resumed.is_err());
    assert_eq!(fx.call_log(), [made(1), undone(1)]);
}

#[tokio::test]
async fn second_rollback_and_rollback_of_a_rollback_send_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let run = execute(&gateway, THREE_THINGS).await.run;
    let by = gateway.rollback(&of(&run)).await.unwrap().run.unwrap();
    let sent = fx.call_log();

    let again = gateway.rollback(&of(&run)).await.unwrap();
    let named = calls(&["c-2"]);
    let retry = RollbackRequest {
        retry: &named,
        ..of(&run)
    };

    assert_eq!(
        (
            again,
            refusal(&gateway, &retry).await,
            refusal(&gateway, &of(&by)).await,
            fx.call_log(),
        ),
        (
            compensated(&[]),
            format!("run {run} cannot be rolled back: c-2 is no write of it that still stands"),
            format!("run {by} cannot be rolled back: it is itself a rollback"),
            sent,
        )
    );
}

#[tokio::test]
async fn rollback_of_a_fork_leaves_what_its_parent_sent() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let parent = execute(&gateway, r#"await tw.call("fake.make_thing", { n: 1 });"#)
        .await
        .run;
    let request = ForkRequest {
        source: Some(THREE_THINGS),
        ..from_first(&parent, None)
    };
    let child = sandbox().fork(&gateway, &request).await.unwrap();

    assert_eq!(
        roll_back(&gateway, &of(&child.run)).await,
        Rollback {
            left: vec![Left {
                call: call("c-1"),
                reason: format!("run {parent} sent it as c-1; roll that run back to reverse it"),
            }],
            ..compensated(&["c-3", "c-2"])
        }
    );
}

#[tokio::test]
async fn no_fork_goes_on_with_a_rolled_back_result() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let ask = policy() + &entry("fake.echo_encoded", "approve", "");
    let gateway = open(&fx, &ask, NeverAsked);
    let parent = execute(&gateway, r#"await tw.call("fake.make_thing", { n: 1 });"#)
        .await
        .run;
    let request = ForkRequest {
        source: Some(
            r#"await tw.call("fake.make_thing", { n: 1 }); await tw.call("fake.echo_encoded");"#,
        ),
        ..from_first(&parent, None)
    };
    let waiting = sandbox().fork(&gateway, &request).await.unwrap();
    assert_eq!(waiting.end, End::Suspended(Waiting::Approval(call("c-2"))));
    gateway.rollback(&of(&parent)).await.unwrap();

    let resumed = sandbox().resume(&gateway, &waiting.run).await.unwrap_err();
    let mut kept = Vec::new();
    for rest in [None, Some(Choice::Keep)] {
        let forked = sandbox().fork(&gateway, &from_first(&parent, rest)).await;
        kept.push(forked.unwrap_err().to_string());
    }

    let refused = format!(
        "run {parent} cannot be forked: c-1 (fake.make_thing) was rolled back, so its result \
         cannot be kept; send it again with --rerun"
    );
    assert_eq!(
        (resumed.to_string(), kept),
        (
            format!("run {parent} call c-1 was rolled back, so no fork can go on with its result"),
            vec![refused.clone(), refused],
        )
    );
}

#[tokio::test]
async fn waiting_fork_does_not_reach_a_result_rolled_back_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let ask = policy() + &entry("fake.echo_encoded", "approve", "");
    let gateway = open(&fx, &ask, NeverAsked);
    let parent = execute(
        &gateway,
        r#"await tw.call("fake.make_thing", { n: 1 });
           await tw.call("fake.make_thing", { n: 2 });"#,
    )
    .await
    .run;
    let request = ForkRequest {
        source: Some(
            r#"await tw.call("fake.make_thing", { n: 1 });
               await tw.call("fake.echo_encoded");
               await tw.call("fake.make_thing", { n: 2 });"#,
        ),
        ..from_first(&parent, Some(Choice::Keep))
    };
    let waiting = sandbox().fork(&gateway, &request).await.unwrap();
    let skip = calls(&["c-1"]);
    let rollback = RollbackRequest {
        skip: &skip,
        ..of(&parent)
    };
    gateway.rollback(&rollback).await.unwrap();
    approve(&gateway, &waiting.run, "c-2");
    let sent = fx.call_log();

    let resumed = sandbox().resume(&gateway, &waiting.run).await;

    let error = resumed.unwrap_err();
    assert_eq!(
        (format!("{error:#}"), fx.call_log()),
        (
            format!("run {parent} call c-2 was rolled back, so no fork can go on with its result"),
            sent,
        )
    );
}

#[tokio::test]
async fn fork_does_not_start_when_a_write_it_inherits_was_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let both = r#"await tw.call("fake.make_thing", { n: 1 });
                  await tw.call("fake.make_thing", { n: 2 });"#;
    let parent = execute(&gateway, both).await.run;
    let drops_second = ForkRequest {
        source: Some(r#"await tw.call("fake.make_thing", { n: 1 });"#),
        ..from_first(&parent, Some(Choice::Keep))
    };
    let child = sandbox().fork(&gateway, &drops_second).await.unwrap().run;
    gateway.rollback(&of(&parent)).await.unwrap();
    let (sent, runs) = (fx.call_log(), gateway.store().list_runs().unwrap());

    let takes_both = ForkRequest {
        source: Some(both),
        ..from_first(&child, Some(Choice::Rerun))
    };
    let forked = sandbox().fork(&gateway, &takes_both).await;

    assert_eq!(
        (
            forked.unwrap_err().to_string(),
            fx.call_log(),
            gateway.store().list_runs().unwrap(),
        ),
        (
            format!("run {parent} call c-2 was rolled back, so no fork can go on with its result"),
            sent,
            runs,
        )
    );
}

#[tokio::test]
async fn run_with_a_stuck_write_is_not_forked() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let run = stuck_at_second(&gateway, dir.path()).await;

    let forked = sandbox()
        .fork(&gateway, &from_first(&run, Some(Choice::Rerun)))
        .await;

    assert_eq!(
        forked.unwrap_err().to_string(),
        format!(
            "run {run} cannot be forked: the compensation of c-2 (fake.make_thing) is stuck; \
             settle it first with toolweir rollback {run}"
        )
    );
}

#[tokio::test]
async fn compensator_is_not_sent_once_another_process_took_the_run_over() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx, &policy(), NeverAsked);
    let run = execute(&gateway, r#"await tw.call("fake.make_thing", { n: 1 });"#)
        .await
        .run;
    let ask =
        entry("fake.make_thing", "allow", UNDO_THING) + &entry("fake.undo_thing", "approve", "");
    let late = open(&fx, &ask, AgreesTooLate(dir.path().to_owned(), run.clone()));

    let fenced = late.rollback(&of(&run)).await;
    let named = calls(&["c-1"]);
    let by_hand = RollbackRequest {
        compensated: &named,
        ..of(&run)
    };
    let marked = roll_back(&gateway, &by_hand).await;

    assert!(fenced.is_err(), "{fenced:?}");
    assert_eq!(
        (marked, states(&gateway, &run)[0], fx.call_log()),
        (
            compensated(&[]),
            Some(EffectState::Compensated),
            vec![made(1)],
        )
    );
}

#[tokio::test]
async fn keyed_compensator_is_resent_only_while_its_run_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let policy = entry(
        "keyed.make_thing",
        "allow",
        r#"compensate = { tool = "keyed_write", args = { id = "$result/id" } }"#,
    ) + &entry(
        "keyed.keyed_write",
        "allow",
        r#"upstream_key = { arg = "/key", window_hours = 24 }"#,
    );
    let server = format!(
        "[servers.keyed]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\n\
         env = {{ CALL_LOG = {:?}, APPLIED = {:?} }}\n",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py"),
        dir.path().join("call.log").to_str().unwrap(),
        dir.path().join("applied").to_str().unwrap(),
    );
    let gateway = fx.gateway_of(&[], &policy, &server, NeverAsked);
    let run = execute(&gateway, r#"await tw.call("keyed.make_thing", { n: 1 });"#)
        .await
        .run;
    gateway.rollback(&of(&run)).await.unwrap();
    let mut store = fx.store();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = WallMs::new(i64::try_from(now.as_millis()).unwrap());

    let epoch = store
        .acquire(&run, "other", now, Duration::from_secs(600))
        .unwrap();
    let mut seen = Vec::new();
    for held in [true, false] {
        if !held {
            store.release(&run, "other", epoch).unwrap();
        }
        gateway.settle_unknowns(None, |_| {}).await.unwrap();
        seen.push((fx.call_log().len(), states(&gateway, &run)[0]));
    }

    assert_eq!(
        seen,
        [
            (2, Some(EffectState::CompStuck)),
            (3, Some(EffectState::Compensated)),
        ]
    );
}

#[tokio::test]
async fn compensator_that_would_be_refused_is_found_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let undo = |tool: &str, args: &str| {
        format!(r#"compensate = {{ tool = "{tool}", args = {{ {args} }} }}"#)
    };
    let policy = entry("fake.write_once", "allow", &undo("find_key", ""))
        + &entry("fake.find_key", "deny", "")
        + &entry("fake.slow", "allow", &undo("no_such_tool", ""))
        + &entry(
            "fake.echo_encoded",
            "allow",
            &undo("undo_thing", r#"id = { "$secret" = "token" }"#),
        )
        + &entry(
            "fake.read_thing",
            "allow",
            &undo("keyed_write", r#"key = "k""#),
        )
        + &entry(
            "fake.keyed_write",
            "allow",
            r#"upstream_key = { arg = "/key", window_hours = 24 }"#,
        )
        + &entry("fake.make_thing", "allow", UNDO_THING)
        + &entry("fake.undo_thing", "allow", "");
    let gateway = open(&fx, &policy, NeverAsked);
    let run = execute(
        &gateway,
        r#"for (const tool of ["write_once", "slow", "echo_encoded", "read_thing"])
             await tw.call(`fake.${tool}`);
           await tw.call("fake.make_thing", { n: 5 });"#,
    )
    .await
    .run;
    let (sent, runs) = (fx.call_log(), gateway.store().list_runs().unwrap());

    let refused = refusal(&gateway, &of(&run)).await;

    assert_eq!(
        (refused, fx.call_log(), gateway.store().list_runs().unwrap()),
        (
            format!(
                "run {run} cannot be rolled back: say what to do with c-4 (fake.read_thing): its \
                 compensator would be refused (upstream_key:slot_unusable); c-3 \
                 (fake.echo_encoded): its compensator would be refused (secret:not_allowed); c-2 \
                 (fake.slow): its compensator would be refused (upstream:unknown_tool); c-1 \
                 (fake.write_once): its compensator would be refused (policy:deny); use --retry, \
                 --skip, or --compensated"
            ),
            sent,
            runs,
        )
    );
}

#[tokio::test]
async fn rollback_with_nothing_to_undo_still_ends_an_unfinished_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let ask = policy() + &entry("fake.echo_encoded", "approve", "");
    let gateway = open(&fx, &ask, NeverAsked);
    let waiting = execute(&gateway, r#"await tw.call("fake.echo_encoded");"#).await;
    assert_eq!(waiting.end, End::Suspended(Waiting::Approval(call("c-1"))));

    let done = roll_back(&gateway, &of(&waiting.run)).await;
    let approval = gateway.pending_approval(&waiting.run, &call("c-1"));
    let resumed = sandbox().resume(&gateway, &waiting.run).await;

    assert_eq!(done, compensated(&[]));
    assert!(approval.is_err() && resumed.is_err());
    assert_eq!(fx.call_log(), Vec::<String>::new());
}

#[tokio::test]
async fn skipping_a_declined_compensator_does_not_let_a_plain_rollback_send_it() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let ask =
        entry("fake.make_thing", "allow", UNDO_THING) + &entry("fake.undo_thing", "approve", "");
    let declining = open(&fx, &ask, Answers(false, Rc::default()));
    let run = execute(&declining, r#"await tw.call("fake.make_thing", { n: 1 });"#)
        .await
        .run;
    declining.rollback(&of(&run)).await.unwrap();
    let named = calls(&["c-1"]);
    let skipping = RollbackRequest {
        skip: &named,
        ..of(&run)
    };
    declining.rollback(&skipping).await.unwrap();
    let state = states(&declining, &run)[0];

    let allowing = open(&fx, &policy(), NeverAsked);
    let refused = refusal(&allowing, &of(&run)).await;

    assert_eq!(
        (state, refused, fx.call_log()),
        (
            Some(EffectState::Done),
            format!(
                "run {run} cannot be rolled back: say what to do with c-1 (fake.make_thing): an \
                 earlier try to compensate it did not succeed; use --retry, --skip, or --compensated"
            ),
            vec![made(1)],
        )
    );
}
