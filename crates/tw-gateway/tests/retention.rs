//! What still works on a run whose data the retention periods have removed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::{Fixture, NeverAsked, sandbox};
use serde_json::json;
use tw_gateway::{Choice, ForkRequest, Gateway, Purged, RollbackRequest};
use tw_model::{RunId, SchemaHash, WallMs};

const TWO_THINGS: &str = r#"for (const n of [1, 2]) await tw.call("fake.make_thing", { n });"#;

fn open(fx: &Fixture) -> Gateway {
    let entry = |tool: &str, more: &str| {
        let schema = SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
        format!(
            "[server.fake.tool.{tool}]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\n{more}\n"
        )
    };
    let undo = r#"compensate = { tool = "undo_thing", args = { id = "$result/id" } }"#;
    let policy = entry("make_thing", undo) + &entry("undo_thing", "");
    fx.gateway_of(&[("fake", 0.0)], &policy, "", NeverAsked)
}

/// Purges as if `days` had passed.
fn purge_after(fx: &Fixture, days: i64) -> Purged {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_millis()).unwrap();
    let later = WallMs::new(now + days * 24 * 60 * 60 * 1000);
    fx.store().purge(later).unwrap()
}

fn from_first(parent: &RunId) -> ForkRequest<'_> {
    ForkRequest {
        parent,
        at: "c-1",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    }
}

async fn refused_fork(gateway: &Gateway, parent: &RunId) -> String {
    let refused = sandbox().fork(gateway, &from_first(parent)).await;
    refused.unwrap_err().to_string()
}

fn without_events_message(run: &RunId) -> String {
    format!(
        "retention deleted the events of run {run}; it cannot be shown, resumed, forked, or \
         rolled back"
    )
}

#[tokio::test]
async fn a_run_without_payloads_is_not_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx);
    let run = sandbox().execute(&gateway, TWO_THINGS).await.unwrap().run;
    let sent = fx.call_log();

    let purged = purge_after(&fx, 31);
    let request = RollbackRequest {
        run: &run,
        retry: &[],
        skip: &[],
        compensated: &[],
    };
    let refused = gateway.rollback(&request).await.unwrap_err().to_string();

    assert_eq!(
        (purged.shredded, purged.events, refused, fx.call_log()),
        (
            1,
            0,
            format!(
                "run {run} cannot be rolled back: say what to do with \
                 c-2 (fake.make_thing): its arguments are no longer stored; \
                 c-1 (fake.make_thing): its arguments are no longer stored; \
                 use --retry, --skip, or --compensated"
            ),
            sent,
        )
    );
}

#[tokio::test]
async fn a_run_without_payloads_or_events_is_not_forked() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx);
    let run = sandbox().execute(&gateway, TWO_THINGS).await.unwrap().run;
    let sent = fx.call_log();

    purge_after(&fx, 31);
    let without_payloads = refused_fork(&gateway, &run).await;
    purge_after(&fx, 181);
    let without_events = refused_fork(&gateway, &run).await;

    assert_eq!(
        (without_payloads, without_events, fx.call_log()),
        (
            format!("retention deleted the payloads of run {run}"),
            without_events_message(&run),
            sent,
        )
    );
}

/// The purge removes a run and its forks together; a store where only the first is gone is
/// not trusted to say what that run sent.
#[tokio::test]
async fn a_fork_of_a_fork_needs_the_events_of_the_first_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = open(&fx);
    let first = sandbox().execute(&gateway, TWO_THINGS).await.unwrap().run;
    let second = sandbox().fork(&gateway, &from_first(&first)).await;
    let second = second.unwrap().run;
    let sent = fx.call_log();

    let db = rusqlite::Connection::open(dir.path().join("tw.db")).unwrap();
    let gone = db
        .execute("DELETE FROM events WHERE run = ?1", [first.as_str()])
        .unwrap();
    assert_ne!(gone, 0);
    let refused = refused_fork(&gateway, &second).await;

    assert_eq!(
        (refused, fx.call_log()),
        (without_events_message(&first), sent)
    );
}
