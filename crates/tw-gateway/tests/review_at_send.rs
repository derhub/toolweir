//! A review counts when a write is sent, not when the write was decided. A write whose first
//! attempt sent nothing is sent again later, and by then the review may be gone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::{Fixture, NeverAsked, events, sandbox};
use serde_json::json;
use tw_gateway::Gateway;
use tw_model::{SchemaHash, ScriptName};
use tw_policy::Manifest;
use tw_sandbox::End;
use tw_secrets::{KeyStore, VaultError};
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(20);
const PAY: &str = r#"
    await tw.call("shop.write_once", { token: tw.secret("token") });
    return "wrote";
"#;

/// Holds every secret. A secret is bound between the decision about a call and its send; once
/// the outage began, reading one waits until the client noticed that its server has exited, so
/// the first attempt always finds the server gone.
struct NoticesOutage {
    outage: PathBuf,
}

impl KeyStore for NoticesOutage {
    fn get(&self, _: &str, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let runtime = tokio::runtime::Handle::current();
        let since = Instant::now();
        // The only task of this runtime is the session with the server.
        while std::fs::read_to_string(&self.outage).is_ok_and(|outage| outage == "now")
            && runtime.metrics().num_alive_tasks() > 0
        {
            assert!(since.elapsed() < WAIT, "the session outlives its server");
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(Some(Zeroizing::new(b"tok-12345678".to_vec())))
    }

    fn set(&self, _: &str, _: &str, _: &[u8]) -> Result<(), VaultError> {
        unreachable!("no secret is set")
    }
}

fn name(name: &str) -> ScriptName {
    ScriptName::parse(name).unwrap()
}

async fn review(gateway: &Gateway, name: &str, source: &str, more: &str) {
    let manifest =
        format!("name = \"{name}\"\ndescription = \"{name}\"\nfile = \"{name}.js\"\n{more}");
    let manifest = Manifest::parse(&manifest).unwrap();
    let review = gateway.draft_review(&manifest, source).await.unwrap();
    gateway.record_review(&review, source).unwrap();
}

/// What the user does after the first attempt of the write sent nothing.
#[derive(Clone, Copy)]
enum Meanwhile {
    Nothing,
    Withdrawn,
    Replaced,
    DependencyReviewed,
}

/// How the run of the reviewed script ends, and what the server received. The server is down
/// until the user is done, so every attempt before that sends nothing.
async fn end_after(meanwhile: Meanwhile) -> (End, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let outage = dir.path().join("outage");
    let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py");
    let shop = format!(
        "[servers.shop]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{fake:?}]\nenv = {{ CALL_LOG = {:?}, OUTAGE = {outage:?} }}\nmax_retries = 1000\nretry_backoff_ms = 1\n",
        dir.path().join("call.log")
    );
    let schema = SchemaHash::of_tool(
        Some("write_once"),
        &json!({"type": "object", "properties": {}}),
    );
    let policy = format!(
        "[server.shop.tool.write_once]\nclass = \"write\"\ndecision = \"approve\"\nschema = \"{schema}\"\nsecrets = [\"token\"]\n"
    );
    let keys = NoticesOutage {
        outage: outage.clone(),
    };
    let gateway = fx.gateway_keyed(&[], &policy, &shop, NeverAsked, keys);
    review(&gateway, "helper", "return 1;", "").await;
    let grant = "runs = [\"helper\"]\n[[grant]]\ntool = \"shop.write_once\"\nask = \"once\"\n";
    review(&gateway, "pay", PAY, grant).await;
    std::fs::write(&outage, "next").unwrap();

    let sandbox = sandbox();
    let run = sandbox.execute(
        &gateway,
        r#"return await tw.run("pay").catch((e) => e.message.split("\n")[0]);"#,
    );
    let user = async {
        let since = Instant::now();
        let failed_once = || {
            let runs = gateway.store().list_runs().unwrap();
            runs.iter().any(|run| {
                let events = events(&gateway, &run.run);
                events.contains(&"completed c-2".to_owned())
            })
        };
        while !failed_once() {
            assert!(since.elapsed() < WAIT, "the first attempt never ended");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::Withdrawn => assert!(gateway.withdraw_review(&name("pay")).unwrap()),
            Meanwhile::Replaced => review(&gateway, "pay", "return 2;", "").await,
            Meanwhile::DependencyReviewed => review(&gateway, "helper", "return 2;", "").await,
        }
        std::fs::remove_file(&outage).unwrap();
    };
    let (report, ()) = tokio::join!(run, user);
    (report.unwrap().end, fx.call_log())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_write_is_sent_again_only_while_the_review_that_allowed_it_stands() {
    let mut seen = Vec::new();
    for meanwhile in [
        Meanwhile::Nothing,
        Meanwhile::Withdrawn,
        Meanwhile::Replaced,
        Meanwhile::DependencyReviewed,
    ] {
        seen.push(end_after(meanwhile).await);
    }

    let sent = (
        End::Completed(json!("wrote")),
        vec![r#"write_once {"token": "tok-12345678"}"#.to_owned()],
    );
    let held_back = "NotSent: the review of pay no longer allows this call; nothing was sent";
    let held_back = (End::Completed(json!(held_back)), vec![]);
    assert_eq!(
        seen,
        [sent, held_back.clone(), held_back.clone(), held_back]
    );
}

/// Holds every secret, and withdraws the review of `pay` when one is read for the second time:
/// the first is for the scrubber, the second binds it to the call that is about to be sent.
struct WithdrawsBeforeTheSend {
    dir: PathBuf,
    reads: AtomicU32,
}

impl KeyStore for WithdrawsBeforeTheSend {
    fn get(&self, _: &str, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        if self.reads.fetch_add(1, Ordering::Relaxed) == 1 {
            let store = Fixture::at(&self.dir).store();
            assert!(store.withdraw_review(&name("pay")).unwrap());
        }
        Ok(Some(Zeroizing::new(b"tok-12345678".to_vec())))
    }

    fn set(&self, _: &str, _: &str, _: &[u8]) -> Result<(), VaultError> {
        unreachable!("no secret is set")
    }
}

#[tokio::test]
async fn a_send_the_review_stopped_is_no_failure_of_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let entry = |tool: &str, class: &str, decision: &str| {
        let schema = SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
        format!(
            "[server.fake.tool.{tool}]\nclass = \"{class}\"\ndecision = \"{decision}\"\nschema = \"{schema}\"\n"
        )
    };
    let policy = format!(
        "{}secrets = [\"token\"]\n{}",
        entry("write_once", "write", "approve"),
        entry("read_thing", "read", "allow")
    );
    let keys = WithdrawsBeforeTheSend {
        dir: dir.path().to_owned(),
        reads: AtomicU32::new(0),
    };
    let breaker = "circuit_breaker_threshold = 1\ncircuit_breaker_cooldown_ms = 600000\n";
    let gateway = fx.gateway_keyed(&[("fake", 0.0)], &policy, breaker, NeverAsked, keys);
    let pay = PAY.replace("shop.", "fake.");
    review(
        &gateway,
        "pay",
        &pay,
        "[[grant]]\ntool = \"fake.write_once\"\nask = \"once\"\n",
    )
    .await;
    let script = r#"
        const stopped = await tw.run("pay").catch((e) => e.message.split("\n")[0]);
        return [stopped, await tw.call("fake.read_thing").then(() => "answered")];
    "#;

    let end = sandbox().execute(&gateway, script).await.unwrap().end;

    let stopped = "NotSent: the review of pay no longer allows this call; nothing was sent";
    assert_eq!(
        (end, fx.call_log()),
        (
            End::Completed(json!([stopped, "answered"])),
            vec!["read_thing {}".to_owned()]
        )
    );
}
