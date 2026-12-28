#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use common::{Fixture, approve, call, events, sandbox};
use serde_json::{Value, json};
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{Body, Disposition, ModuleHash, RunId, Waiting};
use tw_sandbox::{End, GUEST_MODULE, Report, Sandbox};
use tw_store::EffectState;

const THREE_WRITES: &str = r#"
    const texts = [];
    for (const n of [1, 2, 3]) {
        texts.push((await tw.call("fake.write_once", { n }, { step: `w${n}` })).content[0].text);
    }
    return texts;
"#;

fn at<'a>(parent: &'a RunId, step: &'a str) -> ForkRequest<'a> {
    ForkRequest {
        parent,
        at: step,
        keep: &[],
        rerun: &[],
        rest: None,
        source: None,
        dry_run: false,
    }
}

fn steps(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

async fn execute(gateway: &Gateway, script: &str) -> Report {
    sandbox().execute(gateway, script).await.unwrap()
}

async fn fork(gateway: &Gateway, request: &ForkRequest<'_>) -> Report {
    sandbox().fork(gateway, request).await.unwrap()
}

/// `(run, call, arguments)` of the write the approval of `id` is shown next to.
fn changed_from(gateway: &Gateway, run: &RunId, id: &str) -> Option<(RunId, String, Value)> {
    let pending = gateway.pending_approval(run, &call(id)).unwrap();
    let changed = pending.request().changed?;
    Some((
        changed.sent.run.clone(),
        changed.sent.call.to_string(),
        Value::Object(changed.args.clone()),
    ))
}

/// `(run, call)` of the send that the approval of `id` says is carried over.
fn carried_from(gateway: &Gateway, run: &RunId, id: &str) -> Option<(RunId, String)> {
    let pending = gateway.pending_approval(run, &call(id)).ok()?;
    let request = pending.request();
    let sent = request.repeats.filter(|_| request.carried_over)?;
    Some((sent.run.clone(), sent.call.to_string()))
}

/// Makes every send so far older than the 7 days in which any run would be asked.
fn age(dir: &std::path::Path) {
    rusqlite::Connection::open(dir.join("tw.db"))
        .unwrap()
        .execute("UPDATE effects SET at = at - 604800001", [])
        .unwrap();
}

fn dispositions(gateway: &Gateway, run: &RunId) -> Vec<(String, Disposition)> {
    let events = gateway.store().read_run(run).unwrap();
    let Body::RunStarted { origin, .. } = &events[0].body else {
        panic!("{events:?}");
    };
    let origin = origin.as_ref().unwrap();
    let named = |(call, choice): &(tw_model::CallId, _)| (call.to_string(), *choice);
    origin.dispositions.iter().map(named).collect()
}

/// What the fake server answers `write_once` with.
fn answer(n: u32) -> String {
    format!(r#"{{"tool": "write_once", "args": {{"n": {n}}}}}"#)
}

#[tokio::test]
async fn fork_keep_rerun() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(&gateway, THREE_WRITES).await;
    let before = fx.call_log().len();

    let (keep, rerun) = (steps(&["w2"]), steps(&["c-3"]));
    let request = ForkRequest {
        keep: &keep,
        rerun: &rerun,
        ..at(&parent.run, "w1")
    };
    let forked = fork(&gateway, &request).await;

    assert_eq!(
        (
            forked.end,
            fx.call_log().split_off(before),
            events(&gateway, &forked.run),
            dispositions(&gateway, &forked.run),
        ),
        (
            End::Completed(json!([answer(1), answer(2), answer(3)])),
            vec![r#"write_once {"n": 3}"#.to_owned()],
            steps(&[
                "started",
                "reused c-1",
                "reused c-2",
                "intended c-3",
                "completed c-3",
                "finished",
            ]),
            vec![
                ("c-2".to_owned(), Disposition::Keep),
                ("c-3".to_owned(), Disposition::Rerun { attempt: 1 }),
            ],
        )
    );
}

#[tokio::test]
async fn fork_reordered_and_concurrent() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(
        &gateway,
        r#"
            await tw.call("fake.write_once", { n: 1 });
            await tw.call("fake.write_once", { n: 2 });
            await Promise.all([7, 7].map((n) => tw.call("fake.write_once", { n })));
        "#,
    )
    .await;
    let sent = fx.call_log();
    // The parent's two concurrent writes end in either order. The fork's c-1 stands for the
    // parent's c-3 and its c-2 for c-4, and it is given them in the order they ended there.
    let ended: Vec<String> = events(&gateway, &parent.run)
        .iter()
        .filter_map(|event| match event.as_str() {
            "completed c-3" => Some("reused c-1".to_owned()),
            "completed c-4" => Some("reused c-2".to_owned()),
            _ => None,
        })
        .collect();

    let request = ForkRequest {
        source: Some(
            r#"
                await Promise.all([7, 7].map((n) => tw.call("fake.write_once", { n })));
                await tw.call("fake.write_once", { n: 2 });
                await tw.call("fake.write_once", { n: 1 });
                return "same";
            "#,
        ),
        rest: Some(Choice::Keep),
        ..at(&parent.run, "c-1")
    };
    let forked = fork(&gateway, &request).await;

    assert_eq!(
        (forked.end, fx.call_log(), events(&gateway, &forked.run)),
        (
            End::Completed(json!("same")),
            sent,
            [
                steps(&["started"]),
                ended,
                steps(&["reused c-3", "reused c-4", "finished"]),
            ]
            .concat()
        )
    );
}

#[tokio::test]
async fn fork_changed_args_suspect() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(
        &gateway,
        r#"for (const n of [1, 2]) await tw.call("fake.write_once", { n });"#,
    )
    .await;
    let sent = fx.call_log();

    let request = ForkRequest {
        source: Some(r#"for (const n of [1, 5]) await tw.call("fake.write_once", { n });"#),
        rest: Some(Choice::Keep),
        ..at(&parent.run, "c-1")
    };
    let forked = fork(&gateway, &request).await;

    assert_eq!(
        (
            forked.end,
            fx.call_log(),
            changed_from(&gateway, &forked.run, "c-2"),
        ),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            sent.clone(),
            Some((parent.run, "c-2".to_owned(), json!({ "n": 2 }))),
        )
    );

    approve(&gateway, &forked.run, "c-2");
    let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();

    assert_eq!(
        (resumed.end, fx.call_log().split_off(sent.len())),
        (
            End::Completed(json!(null)),
            vec![r#"write_once {"n": 5}"#.to_owned()]
        )
    );
}

#[tokio::test]
async fn fork_labeled_args_change_not_reused() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(
        &gateway,
        r#"await tw.call("fake.write_once", { n: 1 }, { step: "pay" });"#,
    )
    .await;
    let sent = fx.call_log();

    // Another position than the parent's, so only the label ties the two together.
    let request = ForkRequest {
        source: Some(
            r#"
                await tw.read("fake", "mem://a");
                await tw.call("fake.write_once", { n: 2 }, { step: "pay" });
                return "paid";
            "#,
        ),
        ..at(&parent.run, "pay")
    };
    let forked = fork(&gateway, &request).await;

    assert_eq!(
        (
            forked.end,
            fx.call_log().split_off(sent.len()),
            events(&gateway, &forked.run),
            changed_from(&gateway, &forked.run, "c-2"),
        ),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            vec!["read mem://a".to_owned()],
            steps(&[
                "started",
                "intended c-1",
                "completed c-1",
                "approval_requested c-2",
                "suspended",
            ]),
            Some((parent.run, "c-1".to_owned(), json!({ "n": 1 }))),
        )
    );

    // The parent's write holds the label's first effect key; the approved one gets its own.
    approve(&gateway, &forked.run, "c-2");
    let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();

    assert_eq!(
        (resumed.end, fx.call_log().last().unwrap().as_str()),
        (End::Completed(json!("paid")), r#"write_once {"n": 2}"#)
    );
}

/// A dropped label leaves the arguments the same: that is a repeat of the parent's write,
/// also once the write is older than the 7 days in which any run would be asked.
#[tokio::test]
async fn fork_same_write_under_another_step_asks() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(
        &gateway,
        r#"await tw.call("fake.write_once", { n: 1 }, { step: "pay" });"#,
    )
    .await;

    age(dir.path());

    let request = ForkRequest {
        source: Some(r#"await tw.call("fake.write_once", { n: 1 });"#),
        ..at(&parent.run, "pay")
    };
    let forked = fork(&gateway, &request).await;

    let pending = gateway.pending_approval(&forked.run, &call("c-1")).unwrap();
    let repeats = pending.request().repeats.unwrap().clone();
    let before = fx.call_log().len();
    approve(&gateway, &forked.run, "c-1");
    let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();
    assert_eq!(
        (
            forked.end,
            before,
            (repeats.run, repeats.call),
            resumed.end,
            fx.call_log().len()
        ),
        (
            End::Suspended(Waiting::Approval(call("c-1"))),
            1,
            (parent.run, call("c-1")),
            End::Completed(json!(null)),
            2
        )
    );
}

/// One kept write stands for one call, not for every call that looks like it.
#[tokio::test]
async fn kept_write_is_reused_once() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let write = r#"await tw.call("fake.write_once", { n: 1 }, { step: "pay" });"#;
    let parent = execute(&gateway, write).await;

    let twice = [write, write].concat();
    let request = ForkRequest {
        source: Some(&twice),
        ..at(&parent.run, "pay")
    };
    let forked = fork(&gateway, &request).await;

    assert!(matches!(forked.end, End::Failed(_)), "{:?}", forked.end);
    assert_eq!(
        (events(&gateway, &forked.run), fx.call_log().len()),
        (
            steps(&["started", "reused c-1", "denied c-2", "finished"]),
            1
        )
    );
}

#[tokio::test]
async fn sibling_forks_rerun_distinct_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(
        &gateway,
        r#"await tw.read("fake", "mem://a"); await tw.call("fake.write_once", { n: 1 });"#,
    )
    .await;
    let rerun = steps(&["c-2"]);
    let request = ForkRequest {
        rerun: &rerun,
        ..at(&parent.run, "c-1")
    };

    let first = fork(&gateway, &request).await;
    let after_first = fx.call_log();
    let second = fork(&gateway, &request).await;
    let after_second = fx.call_log();
    // The sibling sent the same write since, which this user was not told of.
    approve(&gateway, &second.run, "c-2");
    let approved = sandbox().resume(&gateway, &second.run).await.unwrap();

    let write = r#"write_once {"n": 1}"#;
    let sent = steps(&["read mem://a", write, write]);
    assert_eq!(
        (
            first.end,
            after_first,
            second.end,
            after_second,
            approved.end,
            fx.call_log(),
            [&first.run, &second.run].map(|run| dispositions(&gateway, run)),
        ),
        (
            End::Completed(json!(null)),
            sent.clone(),
            End::Suspended(Waiting::Approval(call("c-2"))),
            sent.clone(),
            End::Completed(json!(null)),
            [sent, steps(&[write])].concat(),
            [1, 2].map(|attempt| vec![("c-2".to_owned(), Disposition::Rerun { attempt })]),
        )
    );
}

#[tokio::test]
async fn fork_supersedes_unfinished_parent() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(
        &gateway,
        r#"
            await tw.call("fake.write_once", { n: 1 });
            await tw.call("fake.read_thing");
        "#,
    )
    .await;
    assert_eq!(
        parent.end,
        End::Suspended(Waiting::Approval(call("c-2"))),
        "the parent must be waiting"
    );
    let shown = gateway.pending_approval(&parent.run, &call("c-2")).unwrap();

    let request = ForkRequest {
        source: Some(r#"await tw.call("fake.write_once", { n: 1 }); return "done";"#),
        ..at(&parent.run, "c-1")
    };
    let forked = fork(&gateway, &request).await;
    let resumed = sandbox().resume(&gateway, &parent.run).await.unwrap_err();
    let decided = gateway.decide(&shown, true).unwrap_err();

    let last = |run| gateway.store().read_run(run).unwrap().pop().unwrap().body;
    let ended = format!("run {} has already ended", parent.run);
    assert_eq!(
        (
            forked.end,
            last(&parent.run),
            resumed.to_string(),
            decided.to_string(),
            fx.call_log(),
        ),
        (
            End::Completed(json!("done")),
            Body::Finished {
                end: tw_model::RunEnd::Superseded(forked.run)
            },
            ended.clone(),
            ended,
            vec![r#"write_once {"n": 1}"#.to_owned()],
        )
    );
}

#[tokio::test]
async fn fork_uses_current_module() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(&gateway, THREE_WRITES).await;
    // The same guest with an empty custom section named "x": other bytes, another hash.
    let newer = [GUEST_MODULE, &[0, 2, 1, b'x']].concat();

    let request = ForkRequest {
        rest: Some(Choice::Keep),
        ..at(&parent.run, "w1")
    };
    let forked = Sandbox::with_module(newer.clone(), |_| {})
        .unwrap()
        .fork(&gateway, &request)
        .await
        .unwrap();

    let runtime = |run| match &gateway.store().read_run(run).unwrap()[0].body {
        Body::RunStarted { runtime, .. } => runtime.unwrap(),
        body => panic!("{body:?}"),
    };
    assert_eq!(
        (forked.end, runtime(&parent.run), runtime(&forked.run)),
        (
            End::Completed(json!([answer(1), answer(2), answer(3)])),
            ModuleHash::of(GUEST_MODULE),
            ModuleHash::of(&newer),
        )
    );
}

/// The match is made again from the logs when a fork resumes, for calls before and after
/// the one it waited on, and a fork of a fork takes over what that one reused.
#[tokio::test]
async fn resumed_fork_and_its_own_fork_keep_matching() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = execute(&gateway, THREE_WRITES).await;
    let sent = fx.call_log().len();
    let source = r#"
        const write = (n) => tw.call("fake.write_once", { n }, { step: `w${n}` });
        await write(1);
        await tw.call("fake.read_thing");
        await write(2);
        await write(3);
        return "all";
    "#;

    let rerun = steps(&["w3"]);
    let request = ForkRequest {
        source: Some(source),
        rest: Some(Choice::Keep),
        rerun: &rerun,
        ..at(&parent.run, "w1")
    };
    let first = fork(&gateway, &request).await;
    approve(&gateway, &first.run, "c-2");
    let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();
    let again = ForkRequest {
        rest: Some(Choice::Keep),
        ..at(&first.run, "c-1")
    };
    let second = fork(&gateway, &again).await;
    let source_of_w2 = gateway
        .store()
        .read_run(&second.run)
        .unwrap()
        .into_iter()
        .find_map(|event| match event.body {
            Body::Effect(tw_model::EffectEvent::Reused { call, from, .. })
                if call.as_str() == "c-3" =>
            {
                Some((from.run, from.call))
            }
            _ => None,
        });

    assert_eq!(
        (
            first.end,
            resumed.end,
            second.end,
            fx.call_log().split_off(sent),
            source_of_w2,
        ),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            End::Completed(json!("all")),
            End::Completed(json!("all")),
            steps(&["read_thing {}", r#"write_once {"n": 3}"#]),
            Some((parent.run, call("c-2"))),
        )
    );
}

/// A call that was still in flight when the chosen step ended is not part of the cut.
#[tokio::test]
async fn write_that_ended_after_the_cut_needs_a_decision() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(
        &[("fake", 0.0), ("late", 0.5)],
        &["fake.write_once", "late.slow"],
    );
    let parent = execute(
        &gateway,
        r#"await Promise.all([tw.call("late.slow"), tw.call("fake.write_once")]);"#,
    )
    .await;

    let refused = sandbox()
        .fork(&gateway, &at(&parent.run, "c-2"))
        .await
        .unwrap_err();

    let rows = ["c-1", "c-2"].map(|id| {
        let events = gateway.store().read_run(&parent.run).unwrap();
        events.iter().find_map(|event| match &event.body {
            Body::Effect(tw_model::EffectEvent::Intended { call, effect, .. })
                if call.as_str() == id =>
            {
                Some(gateway.store().effect(effect).unwrap().unwrap().state)
            }
            _ => None,
        })
    });
    assert_eq!(
        (
            refused.to_string(),
            gateway.store().list_runs().unwrap().len(),
            rows
        ),
        (
            format!(
                "run {} cannot be forked: say what to do with c-1 (late.slow), sent after the fork point: --keep or --rerun",
                parent.run
            ),
            1,
            [Some(EffectState::Done), Some(EffectState::Done)],
        )
    );
}

fn writing(numbers: &[u32]) -> String {
    format!(
        r#"for (const n of {numbers:?}) await tw.call("fake.write_once", {{ n }}); return "end";"#
    )
}

/// The first step kept, every later write kept, and `source` to run.
fn edited<'a>(parent: &'a RunId, source: &'a str) -> ForkRequest<'a> {
    ForkRequest {
        source: Some(source),
        rest: Some(Choice::Keep),
        ..at(parent, "c-1")
    }
}

/// Each fork stops before it takes over the second write, so only the first run's log
/// holds it.
#[tokio::test]
async fn forks_of_waiting_forks_still_match_the_first_runs_writes() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await;
    let sent = fx.call_log();

    let mut runs = vec![first.run.clone()];
    let mut seen = Vec::new();
    for n in [5, 6, 7] {
        let source = writing(&[1, n]);
        let forked = fork(&gateway, &edited(runs.last().unwrap(), &source)).await;
        seen.push((forked.end, changed_from(&gateway, &forked.run, "c-2")));
        runs.push(forked.run);
    }
    let source = writing(&[1, 2]);
    let reusing = fork(&gateway, &edited(runs.last().unwrap(), &source)).await;

    let asked = (
        End::Suspended(Waiting::Approval(call("c-2"))),
        Some((first.run, "c-2".to_owned(), json!({ "n": 2 }))),
    );
    assert_eq!(
        (
            seen,
            reusing.end,
            events(&gateway, &reusing.run),
            fx.call_log()
        ),
        (
            vec![asked.clone(), asked.clone(), asked],
            End::Completed(json!("end")),
            steps(&["started", "reused c-1", "reused c-2", "finished"]),
            sent,
        )
    );
}

#[tokio::test]
async fn resumed_fork_of_a_waiting_fork_reuses_the_first_runs_write() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await;
    let source = writing(&[1, 5]);
    let waiting = fork(&gateway, &edited(&first.run, &source)).await;
    let sent = fx.call_log().len();

    let source = r#"
        await tw.call("fake.write_once", { n: 1 });
        await tw.call("fake.read_thing");
        await tw.call("fake.write_once", { n: 2 });
        return "end";
    "#;
    let forked = fork(&gateway, &edited(&waiting.run, source)).await;
    approve(&gateway, &forked.run, "c-2");
    let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();

    assert_eq!(
        (forked.end, resumed.end, fx.call_log().split_off(sent)),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            End::Completed(json!("end")),
            steps(&["read_thing {}"]),
        )
    );
}

/// The user chose to send the second write again, and no fork got to it. However many there
/// were, the choice does not send it: the next one asks, and then sends it once.
#[tokio::test]
async fn rerun_no_fork_took_over_asks_and_is_sent_once() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await;
    let mut waiting = first.run.clone();
    for n in [5, 6, 7] {
        let source = writing(&[1, n]);
        let request = ForkRequest {
            rest: Some(Choice::Rerun),
            ..edited(&waiting, &source)
        };
        waiting = fork(&gateway, &request).await.run;
    }
    age(dir.path());
    let sent = fx.call_log().len();

    let source = r#"
        await tw.call("fake.write_once", { n: 1 });
        await tw.call("fake.write_once", { n: 2 });
        await tw.call("fake.read_thing");
        return "end";
    "#;
    let forked = fork(&gateway, &edited(&waiting, source)).await;
    let carried = carried_from(&gateway, &forked.run, "c-2");
    let before = fx.call_log().len();
    approve(&gateway, &forked.run, "c-2");
    let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();
    approve(&gateway, &forked.run, "c-3");
    let finished = sandbox().resume(&gateway, &forked.run).await.unwrap();
    let source = writing(&[1, 2]);
    let again = fork(&gateway, &edited(&forked.run, &source)).await;

    assert_eq!(
        (
            forked.end,
            carried,
            before,
            resumed.end,
            finished.end,
            events(&gateway, &again.run),
            fx.call_log().split_off(sent)
        ),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            Some((first.run, "c-2".to_owned())),
            sent,
            End::Suspended(Waiting::Approval(call("c-3"))),
            End::Completed(json!("end")),
            steps(&["started", "reused c-1", "reused c-2", "finished"]),
            steps(&[r#"write_once {"n": 2}"#, "read_thing {}"]),
        )
    );
}

/// A write a fork took over is matched from that fork's log only.
#[tokio::test]
async fn write_taken_over_by_a_fork_is_not_matched_twice() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let write = r#"await tw.call("fake.write_once", { n: 1 }, { step: "pay" });"#;
    let first = execute(&gateway, write).await;
    let forked = fork(&gateway, &at(&first.run, "pay")).await;

    let twice = [write, write].concat();
    let request = ForkRequest {
        source: Some(&twice),
        ..at(&forked.run, "pay")
    };
    let again = fork(&gateway, &request).await;

    assert_eq!(
        (events(&gateway, &again.run), fx.call_log().len()),
        (
            steps(&["started", "reused c-1", "denied c-2", "finished"]),
            1
        )
    );
}

/// Asserts that a fork of `parent` running `source` waits for approval of `id`, carried over
/// from call `from` of `first`, and has sent no write.
async fn assert_asks_carried(
    fx: &Fixture,
    gateway: &Gateway,
    parent: &RunId,
    source: &str,
    id: &str,
    (first, from): (&RunId, &str),
) -> RunId {
    let sent = fx.call_log();
    let forked = fork(gateway, &edited(parent, source)).await;
    assert_eq!(
        (
            forked.end,
            carried_from(gateway, &forked.run, id),
            fx.call_log()
        ),
        (
            End::Suspended(Waiting::Approval(call(id))),
            Some((first.clone(), from.to_owned())),
            sent,
        )
    );
    forked.run
}

/// Forks `parent` to send every later write again, running `source`, whose call `id` asks
/// and is approved. Returns the finished fork.
async fn rerun_approving(gateway: &Gateway, parent: &RunId, source: &str, id: &str) -> RunId {
    let request = ForkRequest {
        rest: Some(Choice::Rerun),
        ..edited(parent, source)
    };
    let forked = fork(gateway, &request).await;
    approve(gateway, &forked.run, id);
    let resumed = sandbox().resume(gateway, &forked.run).await.unwrap();
    assert_eq!(resumed.end, End::Completed(json!("end")));
    forked.run
}

async fn decline(gateway: &Gateway, run: &RunId, id: &str) -> Report {
    let shown = gateway.pending_approval(run, &call(id)).unwrap();
    gateway.decide(&shown, false).unwrap();
    sandbox().resume(gateway, run).await.unwrap()
}

/// An edit was sent in place of the write to send again.
#[tokio::test]
async fn rerun_an_edit_was_sent_in_place_of_asks() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await.run;
    let editing = rerun_approving(&gateway, &first, &writing(&[1, 5]), "c-2").await;
    let waiting = writing(&[1, 6]);
    let waiting = fork(&gateway, &edited(&editing, &waiting)).await.run;
    age(dir.path());

    for (parent, numbers, id) in [
        (&editing, vec![1, 2], "c-2"),
        (&waiting, vec![1, 2], "c-2"),
        (&editing, vec![1, 5, 2], "c-3"),
        (&editing, vec![2, 1, 5], "c-1"),
    ] {
        let source = writing(&numbers);
        assert_asks_carried(&fx, &gateway, parent, &source, id, (&first, "c-2")).await;
    }
}

/// The edit holds the attempt the write was to be sent again as, so the approved write needs
/// another.
#[tokio::test]
async fn approved_rerun_is_sent_after_an_edit_under_its_label() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let pay = |n: u32| {
        format!(
            r#"await tw.call("fake.write_once", {{ n: 1 }});
            await tw.call("fake.write_once", {{ n: {n} }}, {{ step: "pay" }}); return "end";"#
        )
    };
    let first = execute(&gateway, &pay(2)).await.run;
    let editing = rerun_approving(&gateway, &first, &pay(5), "c-2").await;
    let sent = fx.call_log().len();

    let from = (&first, "c-2");
    let forked = assert_asks_carried(&fx, &gateway, &editing, &pay(2), "c-2", from).await;
    approve(&gateway, &forked, "c-2");
    let resumed = sandbox().resume(&gateway, &forked).await.unwrap();

    assert_eq!(
        (resumed.end, fx.call_log().split_off(sent)),
        (
            End::Completed(json!("end")),
            steps(&[r#"write_once {"n": 2}"#])
        )
    );
}

/// A fork that was declined, or never answered, has not taken the write over.
#[tokio::test]
async fn rerun_the_last_fork_did_not_get_approved_asks_again() {
    for declined in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
        let first = execute(&gateway, &writing(&[1, 2, 3])).await.run;
        let source = writing(&[1, 3, 5]);
        let request = ForkRequest {
            rest: Some(Choice::Rerun),
            ..edited(&first, &source)
        };
        let second = fork(&gateway, &request).await;
        assert_eq!(second.end, End::Completed(json!("end")));
        age(dir.path());

        let (source, from) = (writing(&[1, 3, 2]), (&first, "c-2"));
        let third = assert_asks_carried(&fx, &gateway, &second.run, &source, "c-3", from).await;
        if declined {
            decline(&gateway, &third, "c-3").await;
        }
        let source = writing(&[1, 3, 5, 2]);
        assert_asks_carried(&fx, &gateway, &third, &source, "c-4", from).await;
    }
}

/// The user declined to send the write again next to a sibling's send; that send being older
/// than 7 days now does not bring the choice back.
#[tokio::test]
async fn rerun_declined_as_a_repeat_asks_again_after_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let source = writing(&[1, 2]);
    let first = execute(&gateway, &source).await.run;
    let request = ForkRequest {
        rest: Some(Choice::Rerun),
        ..edited(&first, &source)
    };
    let sibling = fork(&gateway, &request).await;
    assert_eq!(sibling.end, End::Completed(json!("end")));
    let second = fork(&gateway, &request).await.run;
    decline(&gateway, &second, "c-2").await;
    age(dir.path());

    assert_asks_carried(&fx, &gateway, &second, &source, "c-2", (&first, "c-2")).await;
}

/// The third write was sent under a label in the place of the second; neither is then sent
/// again on the choice made for them.
#[tokio::test]
async fn rerun_a_relabeled_write_was_sent_in_place_of_asks() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2, 3])).await.run;
    let labeled = |more: &str| {
        format!(
            r#"await tw.call("fake.write_once", {{ n: 1 }});
            await tw.call("fake.write_once", {{ n: 3 }}, {{ step: "z" }}); {more}
            return "end";"#
        )
    };
    let second = rerun_approving(&gateway, &first, &labeled(""), "c-2").await;
    age(dir.path());

    for (n, from) in [(2, "c-2"), (3, "c-3")] {
        let source = labeled(&format!(
            r#"await tw.call("fake.write_once", {{ n: {n} }});"#
        ));
        assert_asks_carried(&fx, &gateway, &second, &source, "c-3", (&first, from)).await;
    }
}

/// The same run cannot send the write it was just refused by giving it a label.
#[tokio::test]
async fn declined_rerun_asks_again_under_another_step() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await.run;
    let source = writing(&[1, 5]);
    let request = ForkRequest {
        rest: Some(Choice::Rerun),
        ..edited(&first, &source)
    };
    let waiting = fork(&gateway, &request).await.run;
    age(dir.path());

    let source = r#"
        await tw.call("fake.write_once", { n: 1 });
        try { await tw.call("fake.write_once", { n: 2 }); } catch {}
        await tw.call("fake.write_once", { n: 2 }, { step: "z" });
    "#;
    let from = (&first, "c-2");
    let forked = assert_asks_carried(&fx, &gateway, &waiting, source, "c-2", from).await;
    let sent = fx.call_log();
    let resumed = decline(&gateway, &forked, "c-2").await;

    assert_eq!(
        (resumed.end, fx.call_log()),
        (End::Suspended(Waiting::Approval(call("c-3"))), sent)
    );
}

/// One approval sends the write once, not every call that looks like it.
#[tokio::test]
async fn approved_rerun_is_not_sent_twice_under_one_label() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let one = r#"await tw.call("fake.write_once", { n: 1 });"#;
    let pay = r#"await tw.call("fake.write_once", { n: 2 }, { step: "pay" });"#;
    let first = execute(&gateway, &[one, pay].concat()).await.run;
    let request = ForkRequest {
        rest: Some(Choice::Rerun),
        ..edited(&first, one)
    };
    let second = fork(&gateway, &request).await.run;
    let sent = fx.call_log().len();

    let (source, from) = ([one, pay, pay].concat(), (&first, "c-2"));
    let forked = assert_asks_carried(&fx, &gateway, &second, &source, "c-2", from).await;
    approve(&gateway, &forked, "c-2");
    let resumed = sandbox().resume(&gateway, &forked).await.unwrap();

    assert!(matches!(resumed.end, End::Failed(_)), "{:?}", resumed.end);
    assert_eq!(
        (
            events(&gateway, &forked).split_off(6),
            fx.call_log().split_off(sent)
        ),
        (
            steps(&["intended c-2", "completed c-2", "denied c-3", "finished"]),
            steps(&[r#"write_once {"n": 2}"#]),
        )
    );
}

/// Two identical writes, one kept and one to send again: a fork of a fork reuses the one and
/// asks about the other.
#[tokio::test]
async fn identical_inherited_writes_keep_their_own_choices() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2, 2])).await.run;
    let (keep, rerun) = (steps(&["c-2"]), steps(&["c-3"]));
    let source = writing(&[1, 5]);
    let request = ForkRequest {
        rest: None,
        keep: &keep,
        rerun: &rerun,
        ..edited(&first, &source)
    };
    let waiting = fork(&gateway, &request).await.run;

    let (source, from) = (writing(&[1, 2, 2]), (&first, "c-3"));
    let forked = assert_asks_carried(&fx, &gateway, &waiting, &source, "c-3", from).await;

    assert_eq!(
        events(&gateway, &forked),
        steps(&[
            "started",
            "reused c-1",
            "reused c-2",
            "approval_requested c-3",
            "suspended",
        ])
    );
}

/// A retry loop cannot send an edit the user keeps declining, whatever they chose for the
/// write it changes. Every decision resumes the run, so the rule holds across resumes.
#[tokio::test]
async fn declined_edit_asks_every_time_it_is_issued_again() {
    for rest in [Choice::Keep, Choice::Rerun] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
        let first = execute(&gateway, &writing(&[1, 2])).await.run;
        let sent = fx.call_log();
        let source = r#"
            await tw.call("fake.write_once", { n: 1 });
            for (const options of [{}, {}, { step: "z" }]) {
                try { await tw.call("fake.write_once", { n: 5 }, options); break; } catch {}
            }
            return "end";
        "#;
        let request = ForkRequest {
            rest: Some(rest),
            ..edited(&first, source)
        };

        let forked = fork(&gateway, &request).await;
        let mut ends = vec![forked.end];
        let mut asked = Vec::new();
        for id in ["c-2", "c-3", "c-4"] {
            asked.push(changed_from(&gateway, &forked.run, id));
            ends.push(decline(&gateway, &forked.run, id).await.end);
        }

        let waiting = |id| End::Suspended(Waiting::Approval(call(id)));
        let from = Some((first, "c-2".to_owned(), json!({ "n": 2 })));
        assert_eq!(
            (ends, asked, fx.call_log()),
            (
                vec![
                    waiting("c-2"),
                    waiting("c-3"),
                    waiting("c-4"),
                    End::Completed(json!("end")),
                ],
                vec![from.clone(), from.clone(), from],
                sent,
            )
        );
    }
}

/// Reusing the original does not make the declined repeat of it a new write.
#[tokio::test]
async fn declined_relabeled_write_asks_again_once_the_original_is_reused() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await.run;
    age(dir.path());
    let sent = fx.call_log();

    let source = r#"
        await tw.call("fake.write_once", { n: 1 });
        try { await tw.call("fake.write_once", { n: 2 }, { step: "z" }); } catch {}
        await tw.call("fake.write_once", { n: 2 });
        await tw.call("fake.write_once", { n: 2 }, { step: "z" });
        return "end";
    "#;
    let forked = fork(&gateway, &edited(&first, source)).await;
    let resumed = decline(&gateway, &forked.run, "c-2").await;

    assert_eq!(
        (
            forked.end,
            resumed.end,
            events(&gateway, &forked.run).split_off(6),
            fx.call_log(),
        ),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            End::Suspended(Waiting::Approval(call("c-4"))),
            steps(&["reused c-3", "approval_requested c-4", "suspended"]),
            sent,
        )
    );
    let pending = gateway.pending_approval(&forked.run, &call("c-4")).unwrap();
    let repeats = pending.request().repeats.unwrap();
    assert_eq!((&repeats.run, &repeats.call), (&first, &call("c-2")));
}

/// Asking again does not lift the refusal of a label that was already sent.
#[tokio::test]
async fn approved_write_is_still_refused_twice_under_one_label() {
    for (label_first, last) in [(5, "c-3"), (2, "c-4")] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
        let first = execute(&gateway, &writing(&[1, 2])).await.run;
        age(dir.path());
        let sent = fx.call_log().len();

        let labeled = format!(
            r#"await tw.call("fake.write_once", {{ n: {label_first} }}, {{ step: "z" }});"#
        );
        // The relabeled write is only forgotten once its original is taken.
        let original = if label_first == 2 {
            r#"await tw.call("fake.write_once", { n: 2 });"#
        } else {
            ""
        };
        let one = r#"await tw.call("fake.write_once", { n: 1 });"#;
        let source = [one, &labeled, original, &labeled].concat();
        let forked = fork(&gateway, &edited(&first, &source)).await;
        approve(&gateway, &forked.run, "c-2");
        let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();

        assert!(matches!(resumed.end, End::Failed(_)), "{:?}", resumed.end);
        let mut logged = events(&gateway, &forked.run);
        assert_eq!(
            (
                logged.split_off(logged.len() - 2),
                fx.call_log().split_off(sent)
            ),
            (
                vec![format!("denied {last}"), "finished".to_owned()],
                vec![format!(r#"write_once {{"n": {label_first}}}"#)],
            )
        );
    }
}

/// Two writes, the second under another step while its original may still be sent again.
const RELABELED_THEN_ORIGINAL: &str = r#"
    await tw.call("fake.write_once", { n: 1 });
    try { await tw.call("fake.write_once", { n: 2 }, { step: "z" }); } catch {}
    await tw.call("fake.write_once", { n: 2 });
    return "end";
"#;

/// The choice to send a write again is no answer to a question the run asked since about the
/// same content, whatever the user answered. Every decision resumes the run.
#[tokio::test]
async fn chosen_rerun_asks_once_its_content_was_asked_about() {
    for (aged, named, approved) in [
        (false, true, false),
        (true, true, false),
        (false, false, false),
        (true, false, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
        let first = execute(&gateway, &writing(&[1, 2])).await.run;
        if aged {
            age(dir.path());
        }
        let sent = fx.call_log().len();
        let rerun = steps(&["c-2"]);
        let request = ForkRequest {
            rerun: if named { &rerun } else { &[] },
            rest: (!named).then_some(Choice::Rerun),
            ..edited(&first, RELABELED_THEN_ORIGINAL)
        };

        let forked = fork(&gateway, &request).await;
        let shown = gateway.pending_approval(&forked.run, &call("c-2")).unwrap();
        gateway.decide(&shown, approved).unwrap();
        let resumed = sandbox().resume(&gateway, &forked.run).await.unwrap();
        let carried = carried_from(&gateway, &forked.run, "c-3");
        let before = fx.call_log().len() - sent;
        assert_eq!(
            (forked.end, resumed.end, carried, before),
            (
                End::Suspended(Waiting::Approval(call("c-2"))),
                End::Suspended(Waiting::Approval(call("c-3"))),
                Some((first, "c-2".to_owned())),
                usize::from(approved),
            ),
            "aged {aged}, named {named}, approved {approved}"
        );

        approve(&gateway, &forked.run, "c-3");
        let finished = sandbox().resume(&gateway, &forked.run).await.unwrap();
        assert_eq!(
            (finished.end, fx.call_log().len() - sent),
            (End::Completed(json!("end")), before + 1)
        );
    }
}

/// Issued together, neither call waits for the other's question to be logged.
#[tokio::test]
async fn chosen_rerun_asks_next_to_a_relabeled_write_issued_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let first = execute(&gateway, &writing(&[1, 2])).await.run;
    let sent = fx.call_log();
    let source = r#"
        await tw.call("fake.write_once", { n: 1 });
        await Promise.all([{ step: "z" }, {}].map(
            (options) => tw.call("fake.write_once", { n: 2 }, options)));
    "#;
    let request = ForkRequest {
        rest: Some(Choice::Rerun),
        ..edited(&first, source)
    };

    let forked = fork(&gateway, &request).await;

    assert_eq!(
        (
            carried_from(&gateway, &forked.run, "c-3"),
            gateway.pending_approval(&forked.run, &call("c-2")).is_ok(),
            fx.call_log(),
        ),
        (Some((first, "c-2".to_owned())), true, sent)
    );
}

/// The first question was about a sibling's send, so no parent write is left to match the
/// next call with that content.
#[tokio::test]
async fn declined_repeat_asks_again_when_it_matches_no_parent_write() {
    for aged in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
        let first = execute(&gateway, &writing(&[1, 2])).await.run;
        let source = writing(&[1, 2]);
        let request = ForkRequest {
            rest: Some(Choice::Rerun),
            ..edited(&first, &source)
        };
        let sibling = fork(&gateway, &request).await.run;
        let sent = fx.call_log();
        let source = r#"
            await tw.call("fake.write_once", { n: 1 });
            try { await tw.call("fake.write_once", { n: 2 }); } catch {}
            await tw.call("fake.write_once", { n: 2 }, { step: "z" });
        "#;
        let request = ForkRequest {
            source: Some(source),
            ..request
        };

        let forked = fork(&gateway, &request).await;
        if aged {
            age(dir.path());
        }
        let resumed = decline(&gateway, &forked.run, "c-2").await;

        assert_eq!(
            (forked.end, resumed.end, fx.call_log()),
            (
                End::Suspended(Waiting::Approval(call("c-2"))),
                End::Suspended(Waiting::Approval(call("c-3"))),
                sent,
            ),
            "aged {aged}"
        );
        let pending = gateway.pending_approval(&forked.run, &call("c-3")).unwrap();
        let repeats = pending.request().repeats.unwrap();
        assert_eq!((&repeats.run, &repeats.call), (&sibling, &call("c-2")));
    }
}

/// The rule is not one of forks: a run asks again also when the reason for its first question
/// is gone.
#[tokio::test]
async fn declined_write_of_a_plain_run_asks_again() {
    let twice = r#"
        try { await tw.call("fake.write_once", { n: 2 }); } catch {}
        await tw.call("fake.write_once", { n: 2 }, { step: "z" });
    "#;
    for policy_allows in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let allowing = || fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
        let asking = || fx.gateway(&[("fake", 0.0)], &[]);
        // Asked about another run's send, or by policy.
        let run = if policy_allows {
            let gateway = allowing();
            execute(&gateway, &writing(&[2])).await;
            execute(&gateway, twice).await
        } else {
            execute(&asking(), twice).await
        };
        let sent = fx.call_log();
        age(dir.path());

        let gateway = allowing();
        let resumed = decline(&gateway, &run.run, "c-1").await;

        assert_eq!(
            (run.end, resumed.end, fx.call_log()),
            (
                End::Suspended(Waiting::Approval(call("c-1"))),
                End::Suspended(Waiting::Approval(call("c-2"))),
                sent,
            ),
            "policy allows {policy_allows}"
        );
    }
}

/// Being asked about does not make a label that was already sent a new question.
#[tokio::test]
async fn content_asked_about_is_still_refused_twice_under_one_label() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let write = r#"await tw.call("fake.write_once", { n: 2 }, { step: "z" });"#;
    let run = execute(&gateway, &[write, write].concat()).await.run;
    approve(&gateway, &run, "c-1");

    let resumed = sandbox().resume(&gateway, &run).await.unwrap();

    assert!(matches!(resumed.end, End::Failed(_)), "{:?}", resumed.end);
    assert_eq!(
        (
            events(&gateway, &run).pop(),
            events(&gateway, &run).contains(&"denied c-2".to_owned()),
            fx.call_log(),
        ),
        (
            Some("finished".to_owned()),
            true,
            vec![r#"write_once {"n": 2}"#.to_owned()],
        )
    );
}
