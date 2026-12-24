//! A call that is sent again reaches the script once, so a resumed run must show it in
//! the place of that one delivery, not of its first failed attempt.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::process::Command;

use common::{Fixture, call, sandbox};
use serde_json::json;
use tw_gateway::Gateway;
use tw_sandbox::{End, Sandbox};

const CRASH_DIR: &str = "TW_TEST_CRASH_DIR";
const CRASH_LIMIT: &str = "TW_TEST_CRASH_LIMIT";

/// `down` cannot be started and is tried twice; `up.slow` ends in between when the wait
/// for the second try is longer than 0.3 s.
fn gateway(dir: &Path, backoff_ms: u32, calls_per_minute: u32) -> Gateway {
    let down = format!(
        "[servers.down]\ntransport = \"stdio\"\ncommand = \"/nonexistent/server\"\nmax_retries = 1\nretry_backoff_ms = {backoff_ms}\nmax_calls_per_minute = {calls_per_minute}\n"
    );
    Fixture::at(dir).gateway_with(&[("up", 0.3)], &["up.slow", "up.read_thing"], &down)
}

/// Notes the order both calls end in; each end issues a call that names it.
const BOTH: &str = r#"
    const order = [];
    const ended = async (name) => {
        order.push(name);
        await tw.call("up.read_thing", { after: name });
    };
    await Promise.all([
        tw.read("down", "file:///notes").catch(() => ended("down")),
        tw.call("up.slow").then(() => ended("up")).then(() => console.log("up is done")),
    ]);
"#;

async fn live_and_resumed_order(calls_per_minute: u32) -> (serde_json::Value, End) {
    let dir = tempfile::tempdir().unwrap();
    let gateway = gateway(dir.path(), 1500, calls_per_minute);
    let sandbox = sandbox();
    let script = format!(r#"{BOTH} await tw.call("up.write_once", {{ order }}); return order;"#);

    let run = sandbox.execute(&gateway, &script).await.unwrap().run;
    let pending = gateway.pending_approval(&run, &call("c-5")).unwrap();
    let live = pending.request().args["order"].clone();
    gateway.decide(&pending, true).unwrap();
    let resumed = sandbox.resume(&gateway, &run).await.unwrap();
    (live, resumed.end)
}

#[tokio::test]
async fn retried_call_is_replayed_where_it_was_delivered() {
    let got = live_and_resumed_order(0).await;

    let order = json!(["up", "down"]);
    assert_eq!(got, (order.clone(), End::Completed(order)));
}

#[tokio::test]
async fn call_without_a_rate_slot_for_its_retry_is_replayed_where_it_was_delivered() {
    let (live, resumed) = live_and_resumed_order(1).await;

    assert_eq!(resumed, End::Completed(live));
}

/// Not a test of its own: runs in a process that dies while `down` waits to be retried.
#[tokio::test]
#[ignore = "helper process"]
async fn crashing_process() {
    let dir = std::env::var(CRASH_DIR).unwrap();
    let limit = std::env::var(CRASH_LIMIT).unwrap().parse().unwrap();
    let gateway = gateway(Path::new(&dir), 30_000, limit);
    let dying = Sandbox::new(|_| std::process::abort()).unwrap();
    let script = format!("{BOTH} return order;");
    dying.execute(&gateway, &script).await.unwrap();
}

async fn end_after_crash_before_retry(calls_per_minute: u32) -> End {
    let dir = tempfile::tempdir().unwrap();
    let crashed = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crashing_process", "--ignored"])
        .env(CRASH_DIR, dir.path())
        .env(CRASH_LIMIT, calls_per_minute.to_string())
        .output()
        .unwrap();
    assert!(!crashed.status.success(), "the helper process did not die");
    let gateway = gateway(dir.path(), 1, calls_per_minute);
    let run = gateway.store().list_runs().unwrap()[0].run.clone();

    sandbox().resume(&gateway, &run).await.unwrap().end
}

#[tokio::test]
async fn crash_before_a_retry_resumes_with_the_call_undelivered() {
    let end = end_after_crash_before_retry(0).await;

    assert_eq!(end, End::Completed(json!(["up", "down"])));
}

#[tokio::test]
async fn call_waiting_for_a_retry_may_be_refused_on_resume() {
    // The dead process used both slots of this minute.
    let end = end_after_crash_before_retry(2).await;

    assert_eq!(end, End::Completed(json!(["up", "down"])));
}
