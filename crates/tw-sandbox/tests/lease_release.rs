//! A refused command or a panic gives the run back: another holder can take it at once,
//! although this process is alive.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Fixture, call, sandbox};
use serde_json::{Value, json};
use tw_gateway::Verdict;
use tw_model::Waiting;
use tw_sandbox::{End, Sandbox, SandboxError};

#[tokio::test]
async fn refused_decision_and_resolution_release_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = || fx.gateway(&[("fake", 0.0)], &[]);
    let (first, second) = (gateway(), gateway());
    let sandbox = sandbox();
    let script = r#"await tw.call("fake.write_once"); return "sent";"#;
    let run = sandbox.execute(&first, script).await.unwrap().run;
    let shown = first.pending_approval(&run, &call("c-1")).unwrap();

    let resolved = first
        .resolve(&run, &call("c-1"), Verdict::Done(&Value::Null))
        .unwrap_err();
    let decided = second.decide(&shown, true).map_err(|err| err.to_string());
    let decided_twice = first.decide(&shown, true).unwrap_err();
    let resumed = sandbox.resume(&second, &run).await.map(|report| report.end);

    assert_eq!(
        (
            resolved.to_string(),
            decided,
            decided_twice.to_string(),
            resumed.unwrap()
        ),
        (
            format!("run {run} call c-1: no unknown record to move to done"),
            Ok(()),
            format!("run {run} call c-1 is not waiting for approval"),
            End::Completed(json!("sent"))
        )
    );
}

#[tokio::test]
async fn failed_takeover_releases_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = || fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let (first, second) = (gateway(), gateway());
    let sandbox = sandbox();
    let db = rusqlite::Connection::open(dir.path().join("tw.db")).unwrap();
    // Neither the end of the call nor its recovery can be recorded.
    db.execute_batch(
        "CREATE TRIGGER fail BEFORE INSERT ON events
         WHEN NEW.body LIKE '%\"completed\"%' OR NEW.body LIKE '%\"unknown\"%'
         BEGIN SELECT RAISE(ABORT, 'disk full'); END",
    )
    .unwrap();
    let script = r#"return await tw.call("fake.write_once");"#;
    sandbox.execute(&first, script).await.unwrap_err();
    let run = first.store().list_runs().unwrap()[0].run.clone();

    let resumed = sandbox.resume(&first, &run).await.unwrap_err();
    let recovered = first.recover().await.unwrap_err();
    db.execute_batch("DROP TRIGGER fail").unwrap();
    let taken = sandbox.resume(&second, &run).await.map(|report| report.end);

    assert_eq!(
        (resumed.to_string(), recovered.to_string(), taken.unwrap()),
        (
            "sqlite error: disk full".to_owned(),
            "sqlite error: disk full".to_owned(),
            End::Suspended(Waiting::Resolution(call("c-1")))
        )
    );
}

#[tokio::test]
async fn panic_names_the_run_and_releases_it() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = || fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let (first, second) = (gateway(), gateway());
    let script = r#"
        await tw.call("fake.write_once", { n: 1 });
        console.log("half way");
        await tw.call("fake.write_once", { n: 2 });
        return "ok";
    "#;
    let panicking = Sandbox::new(|_| panic!("no reader")).unwrap();

    let stopped = panicking.execute(&first, script).await.unwrap_err();
    let run = first.store().list_runs().unwrap()[0].run.clone();
    let resumed = sandbox().resume(&second, &run).await.unwrap().end;

    assert!(matches!(&stopped, SandboxError::Interrupted { run: named, .. } if *named == run));
    assert_eq!(
        (stopped.to_string(), resumed, fx.call_log()),
        (
            format!("run {run} was interrupted: the run stopped on an internal error in toolweir"),
            End::Completed(json!("ok")),
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                r#"write_once {"n": 2}"#.to_owned()
            ]
        )
    );
}
