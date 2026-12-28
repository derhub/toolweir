//! A fork of an unedited script asks before every write that no run above it sent, whatever
//! led the script there and whatever policy allows. A new write of an edited script is up to
//! policy.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use common::{Fixture, NeverAsked, approve, sandbox};
use serde_json::{Value, json};
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{RunId, SignalName, Waiting};
use tw_sandbox::End;

const ALLOWED: [&str; 2] = ["fake.write_once", "fake.make_thing"];

/// Every later write is kept.
fn at_cut(parent: &RunId) -> ForkRequest<'_> {
    ForkRequest {
        parent,
        at: "cut",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    }
}

fn send(gateway: &Gateway, run: &RunId, payload: &Value) {
    let name = SignalName::parse("go").unwrap();
    gateway.signal(run, &name, payload, None).unwrap();
}

async fn fork(gateway: &Gateway, request: &ForkRequest<'_>) -> (RunId, End) {
    let fork = sandbox().fork(gateway, request).await.unwrap();
    (fork.run, fork.end)
}

async fn resume(gateway: &Gateway, run: &RunId) -> End {
    sandbox().resume(gateway, run).await.unwrap().end
}

/// The write that `run` waits for approval of, and whether that is because no run above it
/// sent it.
fn asks(gateway: &Gateway, run: &RunId, end: &End) -> Option<(Value, bool)> {
    let End::Suspended(Waiting::Approval(call)) = end else {
        return None;
    };
    let pending = gateway.pending_approval(run, call).unwrap();
    let request = pending.request();
    Some((Value::Object(request.args.clone()), request.not_in_parent))
}

/// Runs `script` to its end on `first` and forks it on `second`: how a dry fork ended, and what
/// the live one asks about.
async fn run_and_fork(
    first: &Gateway,
    second: &Gateway,
    script: &str,
) -> (End, Option<(Value, bool)>) {
    let parent = sandbox().execute(first, script).await.unwrap();
    assert_eq!(parent.end, End::Completed(json!("done")));
    let dry = ForkRequest {
        dry_run: true,
        ..at_cut(&parent.run)
    };
    let (_, dry) = fork(second, &dry).await;
    let (run, end) = fork(second, &at_cut(&parent.run)).await;
    (dry, asks(second, &run, &end))
}

#[tokio::test]
async fn a_write_a_rate_limited_read_leads_to_is_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    // The limit is that of the last server: one write and one read.
    let servers = [("fake", 0.0), ("limited", 0.0)];
    let allowed = ["limited.write_once", "fake.make_thing"];
    let gateway = fx.gateway_with(&servers, &allowed, "max_calls_per_minute = 2\n");
    let script = r#"
        await tw.call("limited.write_once", {}, { step: "cut" });
        try { await tw.read("limited", "mem://a"); }
        catch { await tw.call("fake.make_thing", { n: 1 }); }
        return "done";
    "#;

    let forked = run_and_fork(&gateway, &gateway, script).await;

    assert_eq!(
        (forked, fx.call_log()),
        (
            (
                End::Completed(json!("done")),
                Some((json!({ "n": 1 }), true))
            ),
            vec!["write_once {}".to_owned(), "read mem://a".to_owned()]
        )
    );
}

#[tokio::test]
async fn a_write_a_changed_file_leads_to_is_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let (home, work) = (dir.path().join("home"), dir.path().join("work"));
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(&work).unwrap();
    let policy = format!("[fs.root.work]\npath = {work:?}\nwrite = \"allow\"\n");
    let gateway = Fixture::at(&home).gateway_of(&[], &policy, "", NeverAsked);
    std::fs::write(work.join("state"), "paid").unwrap();
    let script = r#"
        await tw.fs.write("work", "log", "started", { step: "cut" });
        if (await tw.fs.read("work", "state") !== "paid") await tw.fs.write("work", "pay", "10");
        return "done";
    "#;
    let parent = sandbox().execute(&gateway, script).await.unwrap();
    std::fs::write(work.join("state"), "open").unwrap();

    let dry = ForkRequest {
        dry_run: true,
        ..at_cut(&parent.run)
    };
    let (_, dry) = fork(&gateway, &dry).await;
    let (run, end) = fork(&gateway, &at_cut(&parent.run)).await;
    let done = End::Completed(json!("done"));
    assert_eq!((parent.end, dry), (done.clone(), done.clone()));
    assert_eq!(
        (asks(&gateway, &run, &end), work.join("pay").exists()),
        (Some((json!({ "contents": "10" }), true)), false)
    );

    approve(&gateway, &run, "c-3");
    let ended = resume(&gateway, &run).await;
    assert_eq!(
        (ended, std::fs::read_to_string(work.join("pay")).unwrap()),
        (done, "10".to_owned())
    );
}

#[tokio::test]
async fn a_write_a_missing_server_leads_to_is_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let first = fx.gateway(&[("fake", 0.0), ("other", 0.0)], &ALLOWED);
    let second = fx.gateway(&[("fake", 0.0)], &ALLOWED);
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        try { await tw.read("other", "mem://a"); }
        catch { await tw.call("fake.make_thing", { n: 1 }); }
        return "done";
    "#;

    let forked = run_and_fork(&first, &second, script).await;

    assert_eq!(
        (forked, fx.call_log()),
        (
            (
                End::Completed(json!("done")),
                Some((json!({ "n": 1 }), true))
            ),
            vec!["write_once {}".to_owned(), "read mem://a".to_owned()]
        )
    );
}

#[tokio::test]
async fn a_write_another_payload_leads_to_is_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALLOWED);
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        if (await tw.signal("go") === "pay") await tw.call("fake.make_thing", { n: 1 });
        return "done";
    "#;
    let parent = sandbox().execute(&gateway, script).await.unwrap().run;
    send(&gateway, &parent, &json!("skip"));
    let ended = resume(&gateway, &parent).await;

    let (run, _) = fork(&gateway, &at_cut(&parent)).await;
    send(&gateway, &run, &json!("pay"));
    let end = resume(&gateway, &run).await;

    assert_eq!(ended, End::Completed(json!("done")));
    assert_eq!(
        (asks(&gateway, &run, &end), fx.call_log()),
        (
            Some((json!({ "n": 1 }), true)),
            vec!["write_once {}".to_owned()]
        )
    );
}

/// Stops at the signal, before its last two writes.
const HALF_DONE: &str = r#"
    await tw.call("fake.write_once", {}, { step: "cut" });
    await tw.signal("go");
    for (const n of [1, 2]) await tw.call("fake.make_thing", { n });
    return "done";
"#;

/// The approval of one write is none for the next, which comes after a resume.
#[tokio::test]
async fn a_fork_that_goes_on_with_a_half_done_run_asks_about_each_write() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALLOWED);
    let first = sandbox().execute(&gateway, HALF_DONE).await.unwrap().run;
    // The run in between is of another script, the last one of the first run's again.
    let edited = ForkRequest {
        source: Some(
            r#"await tw.call("fake.write_once", {}, { step: "cut" }); await tw.signal("no");"#,
        ),
        ..at_cut(&first)
    };
    let (middle, _) = fork(&gateway, &edited).await;
    let request = ForkRequest {
        source: Some(HALF_DONE),
        ..at_cut(&middle)
    };
    let (run, _) = fork(&gateway, &request).await;
    send(&gateway, &run, &json!(1));

    let mut asked = Vec::new();
    let mut end = resume(&gateway, &run).await;
    while let End::Suspended(Waiting::Approval(call)) = &end {
        asked.push((asks(&gateway, &run, &end), fx.call_log().len()));
        approve(&gateway, &run, call.as_str());
        end = resume(&gateway, &run).await;
    }

    assert_eq!(
        (end, asked, fx.call_log()),
        (
            End::Completed(json!("done")),
            vec![
                (Some((json!({ "n": 1 }), true)), 1),
                (Some((json!({ "n": 2 }), true)), 2),
            ],
            vec![
                "write_once {}".to_owned(),
                r#"make_thing {"n": 1}"#.to_owned(),
                r#"make_thing {"n": 2}"#.to_owned(),
            ]
        )
    );
}

/// The other fork sent the write; an approval could not send it again.
#[tokio::test]
async fn a_write_another_fork_sent_is_refused_without_asking() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        await tw.signal("go");
        try { await tw.call("fake.make_thing", { n: 1 }); } catch (e) { return e.name; }
        return "sent";
    "#;
    let parent = sandbox().execute(&gateway, script).await.unwrap().run;
    let mut ends = Vec::new();
    for _ in 0..2 {
        let (run, _) = fork(&gateway, &at_cut(&parent)).await;
        send(&gateway, &run, &json!(1));
        let mut end = resume(&gateway, &run).await;
        let asked = asks(&gateway, &run, &end);
        if asked.is_some() {
            approve(&gateway, &run, "c-3");
            end = resume(&gateway, &run).await;
        }
        ends.push((asked, end));
    }

    assert_eq!(
        (ends, fx.call_log()),
        (
            vec![
                (
                    Some((json!({ "n": 1 }), true)),
                    End::Completed(json!("sent"))
                ),
                (None, End::Completed(json!("DuplicateBlocked"))),
            ],
            vec![
                "write_once {}".to_owned(),
                r#"make_thing {"n": 1}"#.to_owned()
            ]
        )
    );
}

/// The user wrote the new write, so policy alone decides.
#[tokio::test]
async fn a_new_write_of_an_edited_script_is_not_asked_about() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALLOWED);
    let script = r#"
        const pay = tw.call("fake.write_once", {}, { step: "cut" });
        await Promise.race([pay, tw.sleep(2000)]);
    "#;
    let parent = sandbox().execute(&gateway, script).await.unwrap();
    let edited = format!(r#"{script} await tw.call("fake.make_thing", {{ n: 1 }}); return 1;"#);
    let request = ForkRequest {
        source: Some(&edited),
        ..at_cut(&parent.run)
    };

    let (_, end) = fork(&gateway, &request).await;

    assert_eq!(
        (end, fx.call_log()),
        (
            End::Completed(json!(1)),
            vec![
                "write_once {}".to_owned(),
                r#"make_thing {"n": 1}"#.to_owned()
            ]
        )
    );
}
