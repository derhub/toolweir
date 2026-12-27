#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::process::Command;

use common::{Fixture, approve, call, events, sandbox};
use serde_json::{Map, json};
use tw_gateway::{CallRequest, Delivered, Issue, Verdict};
use tw_model::{Mode, RunId, ServerName, Target, ToolName, Waiting};
use tw_sandbox::{End, GUEST_MODULE, Sandbox};

const CRASH_DIR: &str = "TW_TEST_CRASH_DIR";
/// `n` of each reply, in order. The second reply is followed by a log line the crashing
/// process dies on, before it issues the third call.
const THREE_WRITES: &str = r#"
    const n = async (n) => JSON.parse((await tw.call("fake.write_once", { n })).content[0].text).args.n;
    const seen = [await n(1), await n(2)];
    console.log("second write returned");
    return [...seen, await n(3)];
"#;

/// Not a test of its own: `resume_does_not_resend` runs it in a process that dies.
#[tokio::test]
#[ignore = "helper process"]
async fn crashing_process() {
    let dir = std::env::var(CRASH_DIR).unwrap();
    let gateway = Fixture::at(Path::new(&dir)).gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let dying = Sandbox::new(|_| std::process::abort()).unwrap();
    dying.execute(&gateway, THREE_WRITES).await.unwrap();
}

#[tokio::test]
async fn resume_does_not_resend() {
    let dir = tempfile::tempdir().unwrap();
    let crashed = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crashing_process", "--ignored"])
        .env(CRASH_DIR, dir.path())
        .output()
        .unwrap();
    assert!(!crashed.status.success(), "the helper process did not die");
    let fx = Fixture::at(dir.path());
    let before = fx.call_log();
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let run = gateway.store().list_runs().unwrap()[0].run.clone();

    let resumed = sandbox().resume(&gateway, &run).await.unwrap();

    assert_eq!(
        (before, resumed.end, fx.call_log()),
        (
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                r#"write_once {"n": 2}"#.to_owned(),
            ],
            End::Completed(json!([1, 2, 3])),
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                r#"write_once {"n": 2}"#.to_owned(),
                r#"write_once {"n": 3}"#.to_owned(),
            ],
        )
    );
}

#[tokio::test]
async fn suspend_drains_inflight() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.5)], &["fake.slow"]);
    let sandbox = sandbox();
    let script = r#"
        await Promise.all([tw.call("fake.slow"), tw.call("fake.write_once")]);
        return "both";
    "#;

    let suspended = sandbox.execute(&gateway, script).await.unwrap();
    let run = suspended.run;
    let log_at_suspend = events(&gateway, &run);
    approve(&gateway, &run, "c-2");
    let resumed = sandbox.resume(&gateway, &run).await.unwrap();

    assert_eq!(
        (suspended.end, log_at_suspend, resumed.end, fx.call_log()),
        (
            End::Suspended(Waiting::Approval(call("c-2"))),
            [
                "started",
                "intended c-1",
                "approval_requested c-2",
                "completed c-1",
                "suspended",
            ]
            .map(ToOwned::to_owned)
            .to_vec(),
            End::Completed(json!("both")),
            vec!["slow {}".to_owned(), "write_once {}".to_owned()],
        )
    );
}

#[tokio::test]
async fn declined_call_throws_a_catchable_error() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let sandbox = sandbox();
    let script = r#"
        try { await tw.call("fake.write_once"); } catch (e) { return [e.name, e.message]; }
    "#;
    let run = sandbox.execute(&gateway, script).await.unwrap().run;
    let pending = gateway.pending_approval(&run, &call("c-1")).unwrap();
    gateway.decide(&pending, false).unwrap();

    let resumed = sandbox.resume(&gateway, &run).await.unwrap();

    assert_eq!(
        (resumed.end, fx.call_log()),
        (
            End::Completed(json!([
                "ToolDenied",
                "nothing was sent: refused by approval:declined"
            ])),
            vec![],
        )
    );
}

#[tokio::test]
async fn unknown_write_suspends_until_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.die_after_read"]);
    let sandbox = sandbox();
    let script = r#"return [await tw.call("fake.die_after_read")];"#;

    let suspended = sandbox.execute(&gateway, script).await.unwrap();
    let paid = Verdict::Done(&json!("paid"));
    gateway.resolve(&suspended.run, &call("c-1"), paid).unwrap();
    let resumed = sandbox.resume(&gateway, &suspended.run).await.unwrap();

    assert_eq!(
        (suspended.end, resumed.end, fx.call_log()),
        (
            End::Suspended(Waiting::Resolution(call("c-1"))),
            End::Completed(json!(["paid"])),
            vec!["die_after_read {}".to_owned()],
        )
    );
}

#[tokio::test]
async fn same_labelled_step_is_blocked_the_same_live_and_on_replay() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let sandbox = sandbox();
    let script = r#"
        const seen = [];
        for (const n of [1, 1, 2]) {
            try {
                await tw.call("fake.write_once", { n }, { step: "pay" });
                seen.push("sent");
            } catch (e) { seen.push(`${e.name} ${e.message}`); }
        }
        await tw.call("fake.read_thing", { seen });
        return seen;
    "#;
    let seen = json!([
        "sent",
        "DuplicateBlocked nothing was sent: refused by step:duplicate",
        "DuplicateBlocked nothing was sent: refused by step:label_args_changed",
    ]);

    let run = sandbox.execute(&gateway, script).await.unwrap().run;
    let pending = gateway.pending_approval(&run, &call("c-4")).unwrap();
    let live = pending.request().args["seen"].clone();
    gateway.decide(&pending, true).unwrap();
    let resumed = sandbox.resume(&gateway, &run).await.unwrap();

    assert_eq!((live, resumed.end), (seen.clone(), End::Completed(seen)));
}

#[tokio::test]
async fn resources_and_prompts_are_read_once() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let sandbox = sandbox();
    let script = r#"
        const read = await tw.read("fake", "file:///notes");
        const prompt = await tw.prompt("fake", "greet", { who: "you" });
        await tw.call("fake.write_once");
        return [read.contents[0].text, prompt.messages[0].content.text];
    "#;

    let run = sandbox.execute(&gateway, script).await.unwrap().run;
    approve(&gateway, &run, "c-3");
    let resumed = sandbox.resume(&gateway, &run).await.unwrap();

    assert_eq!(
        (resumed.end, fx.call_log()),
        (
            End::Completed(json!(["contents of file:///notes", "greet"])),
            vec![
                "read file:///notes".to_owned(),
                r#"prompt greet {"who": "you"}"#.to_owned(),
                "write_once {}".to_owned(),
            ]
        )
    );
}

#[tokio::test]
async fn resume_divergence_stops() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.read_thing", "fake.write_once"]);
    // The log of a run whose script calls write_once holds a read_thing call instead.
    let run: RunId = {
        let handle = gateway
            .start_script(
                r#"return await tw.call("fake.write_once");"#,
                GUEST_MODULE,
                Mode::Live,
            )
            .unwrap();
        let request = CallRequest {
            target: Target::Tool {
                server: ServerName::parse("fake").unwrap(),
                tool: ToolName::parse("read_thing").unwrap(),
            },
            args: Map::new(),
            label: None,
        };
        let Issue::Pending(issued) = gateway.issue(&handle, request).unwrap() else {
            panic!("a new call has no recorded outcome");
        };
        let settled = gateway.settle(&handle, issued).await.unwrap();
        assert!(matches!(settled.delivered, Delivered::Ok { .. }));
        gateway.release(&handle).unwrap();
        handle.run
    };

    let resumed = sandbox().resume(&gateway, &run).await.unwrap();

    assert_eq!(
        (
            resumed.end,
            events(&gateway, &run).last().unwrap().as_str(),
            fx.call_log()
        ),
        (End::Diverged, "finished", vec!["read_thing {}".to_owned()])
    );
}
