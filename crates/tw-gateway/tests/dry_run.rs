#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::path::Path;

use common::{Fixture, NeverAsked, approve, call, events, sandbox};
use serde_json::json;
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{CallId, Class, RunId, Waiting};
use tw_sandbox::End;

fn ledger_rows(dir: &Path) -> i64 {
    rusqlite::Connection::open(dir.join("tw.db"))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM effects", [], |row| row.get(0))
        .unwrap()
}

/// `<class> <state>` of every call the store shows for `run`.
fn calls(dir: &Path, run: &RunId) -> Vec<String> {
    let conn = rusqlite::Connection::open(dir.join("tw.db")).unwrap();
    let mut stmt = conn
        .prepare("SELECT class || ' ' || state FROM calls WHERE run = ?1 ORDER BY call")
        .unwrap();
    let rows = stmt.query_map([run.as_str()], |row| row.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

fn state(gateway: &Gateway, run: &RunId) -> String {
    let runs = gateway.store().list_runs().unwrap();
    runs.into_iter().find(|row| row.run == *run).unwrap().state
}

#[tokio::test]
async fn dry_run_sends_no_write() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    // write_once is allowed; read_thing is unreviewed, so a live run would ask for it.
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);

    let report = sandbox()
        .dry_run(
            &gateway,
            r#"
                const read = await tw.read("fake", "mem://a");
                const first = await tw.call("fake.write_once", { n: 1 });
                await tw.call("fake.read_thing");
                return [read.contents[0].text, first];
            "#,
        )
        .await
        .unwrap();

    assert_eq!(
        (
            report.end,
            fx.call_log(),
            ledger_rows(dir.path()),
            calls(dir.path(), &report.run),
        ),
        (
            End::Completed(json!(["contents of mem://a", { "content": [] }])),
            vec!["read mem://a".to_owned()],
            0,
            vec![
                "read done".to_owned(),
                "write dry_run".to_owned(),
                "write dry_run".to_owned(),
            ],
        )
    );
}

#[tokio::test]
async fn dry_run_is_not_forkable() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let dry = sandbox()
        .dry_run(&gateway, r#"await tw.call("fake.write_once");"#)
        .await
        .unwrap();

    let request = ForkRequest {
        parent: &dry.run,
        at: "c-1",
        keep: &[],
        rerun: &[],
        rest: None,
        source: None,
        dry_run: true,
    };
    let refused = sandbox().fork(&gateway, &request).await.unwrap_err();

    assert_eq!(
        refused.to_string(),
        format!(
            "run {} cannot be forked: it is a dry run, which sent no write",
            dry.run
        )
    );
}

#[tokio::test]
async fn dry_run_of_a_fork_leaves_its_parent_alone() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let parent = sandbox()
        .execute(
            &gateway,
            r#"
                await tw.read("fake", "mem://a");
                await tw.call("fake.write_once", { n: 1 }, { step: "one" });
                await tw.call("fake.write_once", { n: 2 }, { step: "two" });
                await tw.call("fake.read_thing");
            "#,
        )
        .await
        .unwrap();
    let (sent, rows) = (fx.call_log(), ledger_rows(dir.path()));

    let rerun = ["two".to_owned()];
    let request = ForkRequest {
        parent: &parent.run,
        at: "one",
        keep: &[],
        rerun: &rerun,
        rest: Some(Choice::Keep),
        source: Some(
            r#"
                await tw.read("fake", "mem://a");
                await tw.call("fake.write_once", { n: 9 }, { step: "one" });
                await tw.call("fake.write_once", { n: 2 }, { step: "two" });
            "#,
        ),
        dry_run: true,
    };
    let dry = sandbox().fork(&gateway, &request).await.unwrap();

    assert_eq!(
        (
            dry.end,
            events(&gateway, &dry.run),
            calls(dir.path(), &dry.run),
            fx.call_log(),
            ledger_rows(dir.path()),
            state(&gateway, &parent.run),
            parent.end,
        ),
        (
            End::Completed(json!(null)),
            [
                "started",
                "reused c-1",
                "completed c-2",
                "completed c-3",
                "finished"
            ]
            .map(ToOwned::to_owned)
            .to_vec(),
            ["read done", "write dry_run", "write dry_run"]
                .map(ToOwned::to_owned)
                .to_vec(),
            sent,
            rows,
            "suspended".to_owned(),
            End::Suspended(Waiting::Approval(call("c-4"))),
        )
    );
}

/// `fake`, which says that `read_thing` only reads.
fn claiming(fx: &Fixture, policy: &str) -> Gateway {
    let server = format!(
        "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\n\
         env = {{ CALL_LOG = {:?}, READ_ONLY = \"read_thing\" }}\n",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py"),
        fx.path().join("call.log")
    );
    fx.gateway_of(&[], policy, &server, NeverAsked)
}

/// The call a run waits for. Of parallel calls it is the first that settled, so any of them.
fn waiting_call(end: End) -> CallId {
    match end {
        End::Suspended(Waiting::Approval(call)) => call,
        end => panic!("the run does not wait for an approval: {end:?}"),
    }
}

#[tokio::test]
async fn a_declined_read_counts_as_a_write_for_the_rest_of_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = claiming(&fx, "");
    let code = r#"
        const look = (n) => tw.call("fake.read_thing", { n });
        const both = await Promise.all([look(1), look(2)]);
        return [...both, await look(3)];
    "#;
    let asked = sandbox().dry_run(&gateway, code).await.unwrap();

    let pending = gateway
        .pending_approval(&asked.run, &waiting_call(asked.end))
        .unwrap();
    gateway.decide(&pending, false).unwrap();
    let done = sandbox().resume(&gateway, &asked.run).await.unwrap();

    let empty = json!({ "content": [] });
    assert_eq!(
        (done.end, fx.call_log(), calls(dir.path(), &asked.run)),
        (
            End::Completed(json!([empty, empty, empty])),
            vec![],
            vec!["write dry_run".to_owned(); 3],
        )
    );
}

#[tokio::test]
async fn one_answer_releases_all_waiting_calls_of_the_tool() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = claiming(&fx, "");
    let code = r#"
        const look = (n) => tw.call("fake.read_thing", { n });
        await Promise.all([look(1), look(2), look(3)]);
        await look(1);
        return "end";
    "#;
    let asked = sandbox().dry_run(&gateway, code).await.unwrap();
    let before = fx.call_log();

    approve(&gateway, &asked.run, waiting_call(asked.end).as_str());
    let done = sandbox().resume(&gateway, &asked.run).await.unwrap();

    let mut sent = fx.call_log();
    sent.sort();
    assert_eq!(
        (
            before,
            done.end,
            sent,
            calls(dir.path(), &asked.run),
            ledger_rows(dir.path()),
        ),
        (
            vec![],
            End::Completed(json!("end")),
            [1, 1, 2, 3]
                .map(|n| format!(r#"read_thing {{"n": {n}}}"#))
                .to_vec(),
            vec!["read done".to_owned(); 4],
            0,
        )
    );
}

#[tokio::test]
async fn a_live_run_does_not_believe_the_read_only_hint() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = claiming(&fx, "");

    let asked = sandbox()
        .execute(&gateway, r#"await tw.call("fake.read_thing");"#)
        .await
        .unwrap();

    let pending = gateway.pending_approval(&asked.run, &call("c-1")).unwrap();
    assert_eq!(
        (asked.end, pending.request().class, fx.call_log()),
        (
            End::Suspended(Waiting::Approval(call("c-1"))),
            Class::Write,
            vec![]
        )
    );
}

#[tokio::test]
async fn a_dry_run_does_not_ask_about_a_tool_that_policy_names() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    // Without a pinned schema the entry leaves the tool a write.
    let gateway = claiming(&fx, "[server.fake.tool.read_thing]\nclass = \"read\"\n");

    let done = sandbox()
        .dry_run(&gateway, r#"await tw.call("fake.read_thing");"#)
        .await
        .unwrap();

    assert_eq!(
        (done.end, fx.call_log(), calls(dir.path(), &done.run)),
        (
            End::Completed(json!(null)),
            vec![],
            vec!["write dry_run".to_owned()]
        )
    );
}
