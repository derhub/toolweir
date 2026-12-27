#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::path::Path;

use common::{Fixture, call, events, sandbox};
use serde_json::json;
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{RunId, Waiting};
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
