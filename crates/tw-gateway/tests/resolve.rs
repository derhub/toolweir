#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tw_gateway::{
    ApprovalRequest, Approver, CallRequest, Delivered, Gateway, Recovered, ServersFile, Verdict,
};
use tw_model::{
    Body, CallId, DigestKey, EffectEvent, EffectKey, MasterKey, Mode, Resolution, Resolver, RunId,
    SchemaHash, SecretName, SendDigest, ServerName, Target, ToolName, UnknownCause, Waiting,
};
use tw_policy::Policy;
use tw_secrets::{Keyring, SecretsFile, Vault};
use tw_store::Store;
use tw_upstream::Upstream;

const FAKE_MCP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py");
const KEY_SLOT: &str = "upstream_key = { arg = \"/key\", window_hours = 24 }\n";
const PROBE: &str = "probe = { tool = \"find_key\", args = { key = \"$upstream_key\" }, done_if = \"$result/payment\" }\n";

struct NeverAsked;

impl Approver for NeverAsked {
    fn approve(&self, request: &ApprovalRequest<'_>) -> bool {
        panic!("asked about {}", request.target)
    }
}

/// Says yes, also to repeating what another run sent.
struct Agrees;

impl Approver for Agrees {
    fn approve(&self, _request: &ApprovalRequest<'_>) -> bool {
        true
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    /// In-memory mock keychain every gateway of the test opens; no real one is touched.
    keys: Arc<keyring_core::CredentialStore>,
    /// `servers.toml` keys and server env that a test may change between two starts.
    settings: RefCell<String>,
    account: RefCell<String>,
    secrets: SecretsFile,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            keys: keyring_core::mock::Store::new().unwrap(),
            settings: RefCell::default(),
            account: RefCell::new("one".to_owned()),
            secrets: SecretsFile::default(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// What a newly started process opens.
    fn gateway(&self, policy: &str) -> Gateway {
        self.gateway_asking(policy, NeverAsked)
    }

    fn vault(&self) -> Vault {
        Vault::new(
            Box::new(Keyring::new(self.keys.clone())),
            self.path("keys.lock"),
            self.secrets.clone(),
        )
    }

    fn gateway_asking(&self, policy: &str, approver: impl Approver + 'static) -> Gateway {
        let digest = || DigestKey::from_bytes([9; 32]);
        let master = MasterKey::from_bytes([8; 32]);
        Gateway::new(
            Store::open(&self.path("tw.db"), &master, &digest()).unwrap(),
            self.servers(),
            Policy::parse(policy).unwrap(),
            digest(),
            self.vault(),
            Box::new(approver),
            tw_gateway::OwnPaths::default(),
        )
        .unwrap()
    }

    fn servers(&self) -> ServersFile {
        let servers = format!(
            "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{FAKE_MCP:?}]\nenv = {{ CALL_LOG = {:?}, APPLIED = {:?}, SPAWNS = {:?}, DELAY = {:?}, ACCOUNT = {:?} }}\n{}",
            self.path("call.log"),
            self.path("applied"),
            self.path("spawns"),
            self.path("delay"),
            self.account.borrow(),
            self.settings.borrow(),
        );
        ServersFile::parse(&servers).unwrap()
    }

    /// Makes the log say that the lost write `run` sent `args`, and a key at `/key`, as only
    /// a `toolweir` without today's checks would have.
    fn pretend_sent(&self, run: &RunId, args: Value) {
        let digest_key = || DigestKey::from_bytes([9; 32]);
        let master = MasterKey::from_bytes([8; 32]);
        let mut store = Store::open(&self.path("tw.db"), &master, &digest_key()).unwrap();
        let events = store.read_run(run).unwrap();
        let mut intended = events
            .into_iter()
            .map(|event| event.body)
            .find(|body| matches!(body, Body::Effect(EffectEvent::Intended { .. })))
            .unwrap();
        let old = serde_json::to_string(&intended).unwrap();
        let Body::Effect(EffectEvent::Intended {
            args: logged,
            upstream_key: Some(sent),
            ..
        }) = &mut intended
        else {
            panic!("no key was sent");
        };
        *logged = store.put_blob(run, args.to_string().as_bytes()).unwrap();
        let mut bound = args.as_object().unwrap().clone();
        bound.insert("key".to_owned(), Value::from(sent.key.as_str()));
        let server = ServerName::parse("fake").unwrap();
        let upstream = Upstream::new(self.servers().servers);
        let server = upstream.identity(&server, &self.vault(), None).unwrap();
        sent.digest = Some(SendDigest::compute(&digest_key(), &server, &bound));
        let new = serde_json::to_string(&intended).unwrap();
        self.tamper(&format!(
            "UPDATE events SET body = '{new}' WHERE body = '{old}'"
        ));
    }

    /// Sends `tool` in a process that then exits, leaving its outcome unknown.
    async fn lose(&self, policy: &str, tool: &str, args: Value) -> RunId {
        Self::lose_in(&self.gateway(policy), tool, args).await
    }

    /// [`Self::lose`] of a write another run sent, which the user agrees to repeat.
    async fn lose_repeat(&self, policy: &str, tool: &str, args: Value) -> RunId {
        Self::lose_in(&self.gateway_asking(policy, Agrees), tool, args).await
    }

    async fn lose_in(gw: &Gateway, tool: &str, args: Value) -> RunId {
        let run = gw.start_run(None, &Value::Null).unwrap();
        let lost = gw.invoke(&run, request(tool, args)).await.unwrap();
        assert!(matches!(lost, Delivered::Unknown { .. }), "{lost:?}");
        gw.release(&run).unwrap();
        run.run
    }

    /// What every `toolweir` command does first, in a new process.
    async fn restart(&self, policy: &str) -> Vec<Recovered> {
        let gw = self.gateway(policy);
        let mut settled = gw.recover().await.unwrap();
        gw.settle_unknowns(None, |write| settled.push(write))
            .await
            .unwrap();
        settled
    }

    fn sends_of(&self, tool: &str) -> Vec<String> {
        let mut sends = lines(&self.path("call.log"));
        sends.retain(|line| line.starts_with(tool));
        sends
    }

    fn spawns(&self) -> usize {
        lines(&self.path("spawns")).len()
    }

    /// Runs `sql` on the store, as no `toolweir` would.
    fn tamper(&self, sql: &str) {
        let db = rusqlite::Connection::open(self.path("tw.db")).unwrap();
        assert_ne!(db.execute(sql, []).unwrap(), 0, "{sql}");
    }

    fn applied(&self) -> Vec<String> {
        lines(&self.path("applied"))
    }

    fn last_effect(&self, run: &RunId) -> EffectEvent {
        let events = self.gateway("").store().read_run(run).unwrap();
        let last = events.into_iter().rev().find_map(|event| match event.body {
            Body::Effect(effect) => Some(effect),
            _ => None,
        });
        last.unwrap()
    }

    fn is_unknown(&self, run: &RunId) -> bool {
        matches!(self.last_effect(run), EffectEvent::Unknown { .. })
    }
}

fn request(tool: &str, args: Value) -> CallRequest {
    let Value::Object(args) = args else {
        panic!("args must be an object");
    };
    CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse(tool).unwrap(),
        },
        args,
        label: None,
    }
}

fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

/// A reviewed `[server.fake.tool.<tool>]` table with `more` keys.
fn entry(tool: &str, class: &str, decision: &str, more: &str) -> String {
    let schema = SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
    format!(
        "[server.fake.tool.{tool}]\nclass = \"{class}\"\ndecision = \"{decision}\"\nschema = \"{schema}\"\n{more}"
    )
}

fn keyed(more: &str) -> String {
    entry(
        "keyed_write",
        "write",
        "allow",
        &format!("{KEY_SLOT}{more}"),
    )
}

fn c1() -> CallId {
    CallId::parse("c-1").unwrap()
}

fn settled(run: &RunId, result: Value) -> Vec<Recovered> {
    let outcome = Delivered::Ok { call: c1(), result };
    vec![Recovered {
        run: run.clone(),
        call: c1(),
        outcome,
    }]
}

#[tokio::test]
async fn a_stopping_process_takes_up_no_call_another_left() {
    let fixture = Fixture::new();
    let policy = entry("slow", "write", "allow", "");
    let died = fixture.gateway(&policy);
    let run = died.start_run(None, &Value::Null).unwrap();
    tokio::select! {
        ended = died.invoke(&run, request("slow", json!({}))) => panic!("{ended:?}"),
        () = async {
            while fixture.sends_of("slow").is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } => {}
    }
    died.release(&run).unwrap();

    let stopping = fixture.gateway(&policy).stopping_on(Arc::new(true.into()));
    let taken_up = stopping.recover().await.unwrap();
    let left = fixture.last_effect(&run.run);
    let recovered = fixture.restart(&policy).await;

    assert_eq!(taken_up, []);
    assert!(matches!(left, EffectEvent::Intended { .. }), "{left:?}");
    assert_eq!(recovered.len(), 1);
}

#[tokio::test]
async fn upstream_key_retry_inside_window() {
    let fx = Fixture::new();
    let run = fx.lose(&keyed(""), "keyed_write", json!({"n": 1})).await;

    let first_start = fx.restart(&keyed("")).await;
    let second_start = fx.restart(&keyed("")).await;

    let paid = json!({"content": [{"type": "text", "text": "paid"}], "isError": false});
    let sends = fx.sends_of("keyed_write");
    assert_eq!(
        (first_start, second_start, sends.len(), fx.applied().len()),
        (settled(&run, paid), vec![], 2, 1)
    );
    assert_eq!(sends[0], sends[1], "the retry carries the same key");
    assert!(
        matches!(
            fx.last_effect(&run),
            EffectEvent::Resolved {
                to: Resolution::Done(_),
                by: Resolver::UpstreamKeyRetry,
                ..
            }
        ),
        "{:?}",
        fx.last_effect(&run)
    );
}

#[tokio::test]
async fn a_retry_carries_the_arguments_of_the_first_send_to_the_digit() {
    let fx = Fixture::new();
    let args = json!({"id": 9_007_199_254_740_993_u64, "rate": 1.0});
    fx.lose(&keyed(""), "keyed_write", args).await;

    fx.restart(&keyed("")).await;

    let sends = fx.sends_of("keyed_write");
    let sent = r#""id": 9007199254740993, "#;
    assert_eq!(
        (sends.len(), &sends[0], sends[0].contains(sent)),
        (2, &sends[1], true)
    );
    assert!(sends[0].ends_with(r#""rate": 1.0}"#), "{}", sends[0]);
}

#[tokio::test]
async fn no_key_no_probe_stays_unknown() {
    let fx = Fixture::new();
    let policy = entry("die_after_read", "write", "allow", "");
    let run = fx.lose(&policy, "die_after_read", json!({})).await;

    let starts = [fx.restart(&policy).await, fx.restart(&policy).await];

    assert_eq!(
        (starts, fx.sends_of("die_after_read").len()),
        ([vec![], vec![]], 1)
    );
    assert!(fx.is_unknown(&run));
}

#[tokio::test]
async fn failed_retry_leaves_the_write_unknown_and_is_the_only_one() {
    for on_repeat in ["error", "die"] {
        let fx = Fixture::new();
        let args = json!({"on_repeat": on_repeat});
        let run = fx.lose(&keyed(""), "keyed_write", args).await;

        let starts = [fx.restart(&keyed("")).await, fx.restart(&keyed("")).await];

        let resent = Recovered {
            run: run.clone(),
            call: c1(),
            outcome: Delivered::Unknown {
                call: c1(),
                cause: UnknownCause::TransportLost,
            },
        };
        assert_eq!(
            (starts, fx.sends_of("keyed_write").len()),
            ([vec![resent], vec![]], 2),
            "{on_repeat}"
        );
        assert!(fx.is_unknown(&run), "{on_repeat}");
    }
}

#[tokio::test]
async fn write_is_not_retried_unless_policy_still_covers_its_key() {
    let slot = |slot: &str| entry("keyed_write", "write", "allow", slot);
    let refusing = [
        (
            "window over",
            slot("upstream_key = { arg = \"/key\", window_hours = 0 }\n"),
        ),
        (
            "key sent elsewhere",
            slot("upstream_key = { arg = \"/other\", window_hours = 24 }\n"),
        ),
        ("no key declared", slot("")),
        ("denied", entry("keyed_write", "write", "deny", KEY_SLOT)),
        (
            "approval never given",
            entry("keyed_write", "write", "approve", KEY_SLOT),
        ),
    ];
    for (why, policy) in refusing {
        let fx = Fixture::new();
        let run = fx.lose(&keyed(""), "keyed_write", json!({})).await;

        let start = fx.restart(&policy).await;

        assert_eq!(
            (start, fx.sends_of("keyed_write").len(), fx.spawns()),
            (vec![], 1, 1),
            "{why}"
        );
        assert!(fx.is_unknown(&run), "{why}");
    }
}

#[tokio::test]
async fn a_write_that_holds_the_redaction_marker_is_not_retried() {
    for (text, sends) in [("plain", 2), ("a [REDACTED] b", 1)] {
        let fx = Fixture::new();
        let run = fx.lose(&keyed(""), "keyed_write", json!({"n": 1})).await;
        fx.pretend_sent(&run, json!({ "text": text }));

        fx.restart(&keyed("")).await;

        assert_eq!(
            (fx.sends_of("keyed_write").len(), fx.is_unknown(&run)),
            (sends, sends == 1),
            "{text}"
        );
    }
}

#[tokio::test]
async fn write_sent_without_a_key_is_not_retried_with_one() {
    let fx = Fixture::new();
    let unkeyed = entry("keyed_write", "write", "allow", "");
    let run = fx.lose(&unkeyed, "keyed_write", json!({})).await;

    let start = fx.restart(&keyed("")).await;

    assert_eq!((start, fx.sends_of("keyed_write").len()), (vec![], 1));
    assert!(fx.is_unknown(&run));
}

#[tokio::test]
async fn caller_cannot_fill_the_key_slot() {
    let fx = Fixture::new();
    let gw = fx.gateway(&keyed(""));
    let run = gw.start_run(None, &Value::Null).unwrap();
    let request = CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse("keyed_write").unwrap(),
        },
        args: json!({"key": "mine"}).as_object().unwrap().clone(),
        label: None,
    };

    let denied = gw.invoke(&run, request).await.unwrap();

    let rule = tw_model::RuleId::parse("upstream_key:slot_unusable").unwrap();
    assert_eq!(
        (denied, fx.sends_of("keyed_write")),
        (Delivered::Denied { call: c1(), rule }, vec![])
    );
}

/// `keyed_write` with a window that is over, so only its probe can settle it.
fn probed(find_key: &str) -> String {
    let more = format!("upstream_key = {{ arg = \"/key\", window_hours = 0 }}\n{PROBE}");
    entry("keyed_write", "write", "allow", &more) + find_key
}

#[tokio::test]
async fn probe_that_finds_the_effect_settles_the_write() {
    let fx = Fixture::new();
    let policy = probed(&entry("find_key", "read", "allow", ""));
    let run = fx.lose(&policy, "keyed_write", json!({})).await;

    let start = fx.restart(&policy).await;

    let found = json!({
        "content": [{"type": "text", "text": r#"{"id":"pay-1"}"#}],
        "structuredContent": {"id": "pay-1"}
    });
    assert_eq!(
        (start, fx.sends_of("keyed_write").len()),
        (settled(&run, found), 1)
    );
    assert!(matches!(
        fx.last_effect(&run),
        EffectEvent::Resolved {
            to: Resolution::Done(_),
            by: Resolver::Probe,
            ..
        }
    ));
}

#[tokio::test]
async fn probe_that_finds_nothing_leaves_the_write_unknown_and_waits_before_the_next() {
    let fx = Fixture::new();
    let policy = probed(&entry("find_key", "read", "allow", ""));
    let run = fx.lose(&policy, "keyed_write", json!({})).await;
    std::fs::remove_file(fx.path("applied")).unwrap();

    let starts = [fx.restart(&policy).await, fx.restart(&policy).await];

    assert_eq!(
        (starts, fx.sends_of("find_key").len()),
        ([vec![], vec![]], 1)
    );
    assert!(fx.is_unknown(&run));
}

#[tokio::test]
async fn probe_not_pinned_as_an_allowed_read_is_never_sent() {
    for find_key in [
        String::new(),
        entry("find_key", "read", "approve", ""),
        entry("find_key", "write", "allow", ""),
    ] {
        let fx = Fixture::new();
        let policy = probed(&find_key);
        let run = fx.lose(&policy, "keyed_write", json!({})).await;

        let start = fx.restart(&policy).await;

        assert_eq!((start, fx.sends_of("find_key")), (vec![], vec![]));
        assert!(fx.is_unknown(&run));
    }
}

#[tokio::test]
async fn not_done_records_the_next_free_attempt() {
    let fx = Fixture::new();
    let policy = entry("die_after_read", "write", "allow", "");
    let run = fx.lose(&policy, "die_after_read", json!({})).await;

    fx.gateway(&policy)
        .resolve(&run, &c1(), Verdict::NotDone)
        .unwrap();

    assert_eq!(
        fx.last_effect(&run),
        EffectEvent::Resolved {
            call: c1(),
            to: Resolution::NotDone,
            by: Resolver::User,
            next_attempt: Some(1),
        }
    );
}

#[tokio::test]
async fn call_the_user_is_deciding_is_left_alone() {
    let fx = Fixture::new();
    let run = fx.lose(&keyed(""), "keyed_write", json!({})).await;

    let mut settled = Vec::new();
    fx.gateway(&keyed(""))
        .settle_unknowns(Some((&run, &c1())), |write| settled.push(write))
        .await
        .unwrap();

    assert_eq!((settled, fx.sends_of("keyed_write").len()), (vec![], 1));
}

#[tokio::test]
async fn approved_script_write_is_retried_and_its_result_replayed() {
    let fx = Fixture::new();
    let policy = entry("keyed_write", "write", "approve", KEY_SLOT);
    let request = || CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse("keyed_write").unwrap(),
        },
        args: serde_json::Map::new(),
        label: None,
    };
    let gw = fx.gateway(&policy);
    let run = gw.start_script("s", b"guest", Mode::Live).unwrap();
    let _ = gw.invoke(&run, request()).await.unwrap();
    gw.suspend(&run, Waiting::Approval(c1())).unwrap();
    gw.decide(&gw.pending_approval(&run.run, &c1()).unwrap(), true)
        .unwrap();
    let resumed = gw.resume_script(&run.run).await.unwrap().handle;
    let lost = gw.invoke(&resumed, request()).await.unwrap();
    gw.suspend(&resumed, Waiting::Resolution(c1())).unwrap();

    let start = fx.restart(&policy).await;
    let gw = fx.gateway(&policy);
    let resumed = gw.resume_script(&run.run).await.unwrap().handle;
    let (_, replayed) = resumed.next_recorded().unwrap();

    assert!(matches!(lost, Delivered::Unknown { .. }), "{lost:?}");
    assert_eq!(start.len(), 1);
    assert_eq!(
        (replayed.delivered, fx.sends_of("keyed_write").len()),
        (start[0].outcome.clone(), 2)
    );
}

#[tokio::test]
async fn not_done_call_is_sent_as_the_recorded_attempt_on_resume() {
    let fx = Fixture::new();
    let policy = entry("die_after_read", "write", "allow", "");
    let request = || CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse("die_after_read").unwrap(),
        },
        args: serde_json::Map::new(),
        label: None,
    };
    let gw = fx.gateway(&policy);
    let run = gw.start_script("s", b"guest", Mode::Live).unwrap();
    let _ = gw.invoke(&run, request()).await.unwrap();
    gw.suspend(&run, Waiting::Resolution(c1())).unwrap();
    gw.resolve(&run.run, &c1(), Verdict::NotDone).unwrap();

    let resumed = gw.resume_script(&run.run).await.unwrap().handle;
    let _ = gw.invoke(&resumed, request()).await.unwrap();

    let events = gw.store().read_run(&run.run).unwrap();
    let sent: Vec<_> = events
        .iter()
        .filter_map(|event| match &event.body {
            Body::Effect(EffectEvent::Intended { step, effect, .. }) => Some((step, *effect)),
            _ => None,
        })
        .collect();
    let attempt = |attempt| {
        let key = DigestKey::from_bytes([9; 32]);
        (
            sent[0].0,
            EffectKey::derive(&key, &run.lineage, sent[0].0, attempt),
        )
    };
    assert_eq!(sent, vec![attempt(0), attempt(1)]);
}

#[tokio::test]
async fn probe_does_not_take_an_equal_write_for_the_one_it_asks_about() {
    let fx = Fixture::new();
    let policy = probed(&entry("find_key", "read", "allow", ""));
    let run = fx.lose(&policy, "keyed_write", json!({})).await;
    std::fs::remove_file(fx.path("applied")).unwrap();
    let twin = fx.lose_repeat(&policy, "keyed_write", json!({})).await;

    let start = fx.restart(&policy).await;

    let settled: Vec<_> = start.into_iter().map(|write| write.run).collect();
    assert_eq!(settled, [twin]);
    assert!(fx.is_unknown(&run));
}

#[tokio::test]
async fn write_another_run_sent_since_is_not_retried() {
    let fx = Fixture::new();
    let run = fx.lose(&keyed(""), "keyed_write", json!({})).await;
    let later = fx.lose_repeat(&keyed(""), "keyed_write", json!({})).await;

    let start = fx.restart(&keyed("")).await;

    // The later write is resent: what was sent before it does not hold it back.
    let settled: Vec<_> = start.into_iter().map(|write| write.run).collect();
    assert_eq!(
        (settled, fx.sends_of("keyed_write").len(), fx.spawns()),
        (vec![later], 3, 3)
    );
    assert!(fx.is_unknown(&run));
}

#[tokio::test]
async fn write_another_run_sends_while_the_server_starts_is_not_retried() {
    let fx = Fixture::new();
    let run = fx.lose(&keyed(""), "keyed_write", json!({})).await;
    std::fs::write(fx.path("delay"), "2").unwrap();
    let settling = fx.gateway(&keyed(""));
    let mut settled = Vec::new();

    let (passed, _) = tokio::join!(
        settling.settle_unknowns(None, |write| settled.push(write)),
        async {
            while fx.spawns() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            std::fs::remove_file(fx.path("delay")).unwrap();
            fx.lose_repeat(&keyed(""), "keyed_write", json!({})).await
        }
    );

    passed.unwrap();
    assert_eq!((settled, fx.sends_of("keyed_write").len()), (vec![], 2));
    assert!(fx.is_unknown(&run));
}

/// Sends of `keyed_write` with a secret argument, and server starts, after `change` and
/// another start.
async fn sends_and_spawns_after(fx: Fixture, change: impl FnOnce(&Fixture)) -> (usize, usize) {
    let policy = keyed("secrets = [\"pay\"]\n");
    let args = json!({"token": {"$secret": "pay"}});
    let _ = fx.lose(&policy, "keyed_write", args).await;
    change(&fx);
    let _ = fx.restart(&policy).await;
    (fx.sends_of("keyed_write").len(), fx.spawns())
}

fn holding_secret() -> Fixture {
    let fx = Fixture::new();
    set_secret(&fx, "account-one-token");
    fx
}

fn set_secret(fx: &Fixture, value: &str) {
    let name = SecretName::parse("pay").unwrap();
    fx.vault().set_secret(&name, value).unwrap();
}

#[tokio::test]
async fn write_is_not_retried_with_another_server_config_or_secret_value() {
    let other_account = |fx: &Fixture| *fx.account.borrow_mut() = "two".to_owned();
    let other_secret = |fx: &Fixture| set_secret(fx, "account-two-token");
    let limits_only = |fx: &Fixture| *fx.settings.borrow_mut() = "max_retries = 3\n".to_owned();
    let not_recorded = |fx: &Fixture| {
        fx.tamper(
            "UPDATE events SET body = json_remove(body, '$.effect.intended.upstream_key.digest')",
        );
    };

    assert_eq!(
        [
            sends_and_spawns_after(holding_secret(), |_| {}).await,
            sends_and_spawns_after(holding_secret(), limits_only).await,
            sends_and_spawns_after(holding_secret(), other_account).await,
            sends_and_spawns_after(holding_secret(), other_secret).await,
            sends_and_spawns_after(holding_secret(), not_recorded).await,
        ],
        [(2, 2), (2, 2), (1, 1), (1, 1), (1, 1)]
    );
}

#[tokio::test]
async fn write_whose_secret_a_proxy_fills_in_is_not_retried() {
    let mut fx = Fixture::new();
    fx.secrets = SecretsFile::parse(
        "[varlock]\ndir = \".\"\nproxy_prefix = \"__VL_\"\n[secret.pay]\nvarlock = \"PAY\"\n",
    )
    .unwrap();

    assert_eq!(sends_and_spawns_after(fx, |_| {}).await, (1, 1));
}

#[tokio::test]
async fn window_that_ends_while_the_server_starts_stops_the_retry() {
    let fx = Fixture::new();
    let policy = entry(
        "keyed_write",
        "write",
        "allow",
        "upstream_key = { arg = \"/key\", window_hours = 1 }\n",
    );
    let run = fx.lose(&policy, "keyed_write", json!({})).await;
    // Two seconds of the hour are left; the server needs three to start.
    fx.tamper("UPDATE events SET at = at - 3598000");
    std::fs::write(fx.path("delay"), "3").unwrap();

    let start = fx.restart(&policy).await;

    assert_eq!(
        (start, fx.sends_of("keyed_write").len(), fx.spawns()),
        (vec![], 1, 2)
    );
    assert!(fx.is_unknown(&run));
}

/// Ways to settle `keyed_write`: a resend, a probe, and a probe whose tool answers late.
fn ways_to_settle() -> [String; 3] {
    let late = "upstream_key = { arg = \"/key\", window_hours = 0 }\n\
        probe = { tool = \"slow\", args = { key = \"$upstream_key\" }, done_if = \"$result/payment\" }\n";
    [
        keyed(""),
        probed(&entry("find_key", "read", "allow", "")),
        entry("keyed_write", "write", "allow", late) + &entry("slow", "read", "allow", ""),
    ]
}

/// Server starts after each of three `toolweir` starts that find three unknown writes on a
/// server that hangs.
async fn spawns_of_three_starts(fx: &Fixture, policy: &str, settings: &str) -> Vec<usize> {
    for n in 0..3 {
        let _ = fx.lose(policy, "keyed_write", json!({ "n": n })).await;
    }
    *fx.settings.borrow_mut() = format!("call_timeout_ms = 1000\n{settings}");
    if !policy.contains("\"slow\"") {
        std::fs::write(fx.path("delay"), "60").unwrap();
    }
    let mut spawns = Vec::new();
    for _ in 0..3 {
        assert_eq!(fx.restart(policy).await, vec![], "{policy}");
        spawns.push(fx.spawns());
    }
    spawns
}

#[tokio::test]
async fn hung_server_is_tried_once_per_start_and_opens_its_breaker() {
    for policy in ways_to_settle() {
        let fx = Fixture::new();

        let spawns = spawns_of_three_starts(&fx, &policy, "circuit_breaker_threshold = 2\n").await;

        assert_eq!(spawns, [4, 5, 5], "{policy}");
    }
}

#[tokio::test]
async fn hung_server_without_a_breaker_is_tried_again_after_five_minutes() {
    for policy in ways_to_settle() {
        let fx = Fixture::new();

        let mut spawns = spawns_of_three_starts(&fx, &policy, "").await;
        for age in [299_000, 1_000] {
            fx.tamper(&format!(
                "UPDATE breakers SET opened_at = opened_at - {age}"
            ));
            let _ = fx.restart(&policy).await;
            spawns.push(fx.spawns());
        }

        assert_eq!(spawns, [4, 4, 4, 4, 5], "{policy}");
    }
}

#[tokio::test]
async fn call_to_a_server_without_a_breaker_is_sent_after_settling_gave_up_on_it() {
    let fx = Fixture::new();
    let policy = probed(&entry("find_key", "read", "allow", ""));
    let _ = spawns_of_three_starts(&fx, &policy, "").await;
    fx.settings.borrow_mut().clear();
    std::fs::remove_file(fx.path("delay")).unwrap();

    let gw = fx.gateway(&policy);
    let run = gw.start_run(None, &Value::Null).unwrap();
    let sent = gw.invoke(&run, request("find_key", json!({}))).await;

    assert!(matches!(sent, Ok(Delivered::Ok { .. })), "{sent:?}");
}

#[tokio::test]
async fn write_the_ledger_refuses_to_log_again_is_not_retried() {
    let fx = Fixture::new();
    let run = fx.lose(&keyed(""), "keyed_write", json!({})).await;
    fx.tamper("UPDATE effects SET state = 'done'");

    let start = fx.restart(&keyed("")).await;

    assert_eq!((start, fx.sends_of("keyed_write").len()), (vec![], 1));
    assert!(fx.is_unknown(&run));
}

#[tokio::test]
async fn log_of_a_keyed_write_holds_no_secret_it_sent() {
    let fx = holding_secret();
    let policy = keyed("secrets = [\"pay\"]\n");
    let run = fx
        .lose(&policy, "keyed_write", json!({"token": {"$secret": "pay"}}))
        .await;

    let log = format!("{:?}", fx.gateway("").store().read_run(&run).unwrap());

    assert!(fx.sends_of("keyed_write")[0].contains("account-one-token"));
    assert!(log.contains("digest: Some(SendDigest("), "{log}");
    assert!(!log.contains("account-one-token"), "{log}");
}

#[tokio::test]
async fn failed_resend_is_told_even_when_a_later_write_cannot_be_settled() {
    let fx = Fixture::new();
    let mut runs = Vec::new();
    for n in [1, 2] {
        let args = json!({"on_repeat": "die", "n": n});
        runs.push(fx.lose(&keyed(""), "keyed_write", args).await);
    }
    // Writes are settled in run order.
    runs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    fx.tamper(&format!("DELETE FROM blobs WHERE run = '{}'", runs[1]));

    let mut told = Vec::new();
    let failed = fx
        .gateway(&keyed(""))
        .settle_unknowns(None, |write| told.push(write.run))
        .await;

    assert!(failed.is_err());
    assert_eq!(told, runs[..1]);
}
