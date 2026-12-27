#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use tw_gateway::{ApprovalRequest, Approver, CallRequest, Delivered, Gateway, ServersFile};
use tw_model::{
    Body, CallId, DigestKey, EarlierSend, EffectEvent, LineageId, MasterKey, Mode, RuleId, RunId,
    SchemaHash, ServerName, StepLabel, Target, ToolName, Waiting,
};
use tw_policy::Policy;
use tw_secrets::{KeyStore, SecretsFile, Vault, VaultError};
use tw_store::{EffectState, Store};
use zeroize::Zeroizing;

const FAKE_MCP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py");

struct Fixture {
    dir: tempfile::TempDir,
    db: PathBuf,
    call_log: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            db: dir.path().join("tw.db"),
            call_log: dir.path().join("call.log"),
            dir,
        }
    }

    fn fake_server(&self) -> String {
        format!(
            "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\nenv = {{ CALL_LOG = {:?} }}\n",
            FAKE_MCP,
            self.call_log.to_str().unwrap()
        )
    }

    fn gateway(&self, servers: &str, policy: &str, approver: impl Approver + 'static) -> Gateway {
        self.gateway_with(servers, policy, approver, OneSecret)
    }

    fn gateway_with(
        &self,
        servers: &str,
        policy: &str,
        approver: impl Approver + 'static,
        keys: impl KeyStore + 'static,
    ) -> Gateway {
        let vault = Vault::new(
            Box::new(keys),
            self.dir.path().join("keys.lock"),
            SecretsFile::default(),
        );
        Gateway::new(
            Store::open(
                &self.db,
                &MasterKey::from_bytes([8; 32]),
                &DigestKey::from_bytes([9; 32]),
            )
            .unwrap(),
            ServersFile::parse(servers).unwrap(),
            Policy::parse(policy).unwrap(),
            DigestKey::from_bytes([9; 32]),
            vault,
            Box::new(approver),
            tw_gateway::OwnPaths::default(),
        )
        .unwrap()
    }

    fn call_log(&self) -> Vec<String> {
        read_lines(&self.call_log)
    }

    fn effect_rows(&self) -> i64 {
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM effects", [], |row| row.get(0))
            .unwrap()
    }
}

/// A key store in memory, where every secret has the same value; no keychain is touched.
struct OneSecret;

impl KeyStore for OneSecret {
    fn get(&self, _: &str, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        Ok(Some(b"token-value".to_vec().into()))
    }

    fn set(&self, _: &str, _: &str, _: &[u8]) -> Result<(), VaultError> {
        unreachable!("nothing stores a key here")
    }
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

/// Policy that sends `write_once` without asking.
fn write_allowed() -> String {
    let schema = SchemaHash::of_tool(
        Some("write_once"),
        &json!({"type": "object", "properties": {}}),
    );
    format!(
        "[server.fake.tool.write_once]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
    )
}

/// Sends the one call of a script run and ends the run.
async fn sent_by_script(gw: &Gateway) -> EarlierSend {
    script_sends(gw, request("write_once", None)).await
}

async fn script_sends(gw: &Gateway, request: CallRequest) -> EarlierSend {
    let run = gw.start_script("s", b"guest", Mode::Live).unwrap();
    let sent = gw.invoke(&run, request).await.unwrap();
    assert!(matches!(sent, Delivered::Ok { .. }), "{sent:?}");
    let at = gw.store().read_run(&run.run).unwrap().last().unwrap().at;
    gw.finish(&run, Ok(&Value::Null)).unwrap();
    EarlierSend {
        run: run.run,
        call: c1(),
        at,
    }
}

fn c1() -> CallId {
    CallId::parse("c-1").unwrap()
}

/// Approves every call and counts the prompts.
#[derive(Clone, Default)]
struct Counting(Rc<Cell<usize>>);

impl Approver for Counting {
    fn approve(&self, _request: &ApprovalRequest<'_>) -> bool {
        self.0.set(self.0.get() + 1);
        true
    }
}

fn request(tool: &str, label: Option<&str>) -> CallRequest {
    let mut args = Map::new();
    args.insert("n".to_owned(), Value::from(1));
    CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse(tool).unwrap(),
        },
        args,
        label: label.map(|l| StepLabel::parse(l).unwrap()),
    }
}

fn intended_count(store: &Store, run: &RunId) -> usize {
    store
        .read_run(run)
        .unwrap()
        .iter()
        .filter(|e| matches!(e.body, Body::Effect(EffectEvent::Intended { .. })))
        .count()
}

#[tokio::test]
async fn lineage_duplicate_blocked() {
    let fx = Fixture::new();
    let gw = fx.gateway(&fx.fake_server(), "", Counting::default());
    let lineage = LineageId::parse("lin-1").unwrap();
    let first = gw.start_run(Some(lineage.clone()), &json!({})).unwrap();
    let Delivered::Ok {
        call: done_call, ..
    } = gw
        .invoke(&first, request("write_once", Some("charge:42")))
        .await
        .unwrap()
    else {
        panic!("first write did not complete");
    };

    let second = gw.start_run(Some(lineage), &json!({})).unwrap();
    let again = gw
        .invoke(&second, request("write_once", Some("charge:42")))
        .await
        .unwrap();

    let Delivered::DuplicateBlocked {
        holder: Some(holder),
    } = again
    else {
        panic!("second write was not blocked: {again:?}");
    };
    assert_eq!(
        (holder.run, holder.call, holder.state, fx.call_log()),
        (
            first.run,
            done_call,
            EffectState::Done,
            vec![r#"write_once {"n": 1}"#.to_owned()]
        )
    );
}

#[tokio::test]
async fn read_has_no_ledger_row() {
    let fx = Fixture::new();
    // The fixture lists every tool with its name as description and this schema.
    let schema = SchemaHash::of_tool(
        Some("read_thing"),
        &json!({"type": "object", "properties": {}}),
    );
    let policy = format!(
        "[server.fake.tool.read_thing]\nclass = \"read\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
    );
    let approver = Counting::default();
    let gw = fx.gateway(&fx.fake_server(), &policy, approver.clone());
    let lineage = LineageId::parse("lin-1").unwrap();

    let mut outcomes = Vec::new();
    for _ in 0..2 {
        let run = gw.start_run(Some(lineage.clone()), &json!({})).unwrap();
        let delivered = gw.invoke(&run, request("read_thing", None)).await.unwrap();
        outcomes.push(matches!(delivered, Delivered::Ok { .. }));
    }

    assert_eq!(
        (outcomes, fx.effect_rows(), fx.call_log(), approver.0.get()),
        (
            vec![true, true],
            0,
            vec![
                r#"read_thing {"n": 1}"#.to_owned(),
                r#"read_thing {"n": 1}"#.to_owned()
            ],
            0
        )
    );
}

#[tokio::test]
async fn breaker_open_denies_before_intent() {
    let fx = Fixture::new();
    // One call past the timeout is a failure, which opens a threshold-1 breaker.
    let servers = format!(
        "{}circuit_breaker_threshold = 1\ncall_timeout_ms = 300\n",
        fx.fake_server()
    );
    let approver = Counting::default();
    let gw = fx.gateway(&servers, "", approver.clone());
    let tripping = gw.start_run(None, &json!({})).unwrap();
    let first = gw.invoke(&tripping, request("slow", None)).await.unwrap();
    assert!(matches!(first, Delivered::Unknown { .. }), "{first:?}");
    let prompts_before = approver.0.get();

    let refused = gw.start_run(None, &json!({})).unwrap();
    let delivered = gw
        .invoke(&refused, request("write_once", None))
        .await
        .unwrap();

    let Delivered::Denied { rule, .. } = delivered else {
        panic!("call was not denied: {delivered:?}");
    };
    assert_eq!(
        (
            rule,
            intended_count(&gw.store(), &refused.run),
            approver.0.get() - prompts_before
        ),
        (RuleId::parse("limit:breaker").unwrap(), 0, 0)
    );
}

#[tokio::test]
async fn label_reused_with_other_args_is_refused_distinctly() {
    let fx = Fixture::new();
    let gw = fx.gateway(&fx.fake_server(), "", Counting::default());
    let lineage = LineageId::parse("lin-1").unwrap();
    let first = gw.start_run(Some(lineage.clone()), &json!({})).unwrap();
    let _ = gw
        .invoke(&first, request("write_once", Some("charge:42")))
        .await
        .unwrap();
    let mut changed = request("write_once", Some("charge:42"));
    changed.args.insert("n".to_owned(), Value::from(2));

    let second = gw.start_run(Some(lineage), &json!({})).unwrap();
    let got = gw.invoke(&second, changed).await.unwrap();

    let Delivered::LabelArgsChanged { holder } = got else {
        panic!("not refused as a changed label: {got:?}");
    };
    assert_eq!((holder.run, fx.call_log().len()), (first.run, 1));
}

#[tokio::test]
async fn cross_run_content_duplicate() {
    let fx = Fixture::new();
    let gw = fx.gateway(&fx.fake_server(), &write_allowed(), Counting::default());
    let earlier = sent_by_script(&gw).await;

    let run = gw.start_script("s", b"guest", Mode::Live).unwrap();
    let asked = gw.invoke(&run, request("write_once", None)).await.unwrap();
    let sends_when_asked = fx.call_log().len();
    gw.suspend(&run, Waiting::Approval(c1())).unwrap();
    let pending = gw.pending_approval(&run.run, &c1()).unwrap();
    let shown = pending.request().repeats.cloned();
    gw.decide(&pending, true).unwrap();
    let resumed = gw.resume_script(&run.run).await.unwrap().handle;
    let approved = gw
        .invoke(&resumed, request("write_once", None))
        .await
        .unwrap();

    assert_eq!(
        (asked, shown, sends_when_asked),
        (Delivered::AwaitingApproval { call: c1() }, Some(earlier), 1)
    );
    assert!(matches!(approved, Delivered::Ok { .. }), "{approved:?}");
    assert_eq!(fx.call_log().len(), 2);
}

#[tokio::test]
async fn content_sent_over_seven_days_ago_is_no_duplicate() {
    let fx = Fixture::new();
    let gw = fx.gateway(&fx.fake_server(), &write_allowed(), Counting::default());
    let _ = sent_by_script(&gw).await;
    let backdated = rusqlite::Connection::open(&fx.db)
        .unwrap()
        .execute("UPDATE effects SET at = at - 604800001", [])
        .unwrap();

    let _ = sent_by_script(&gw).await;

    assert_eq!((backdated, fx.call_log().len()), (1, 2));
}

#[tokio::test]
async fn repeated_tw_call_is_asked_about_once_with_the_earlier_run() {
    /// Declines, keeping what it was shown.
    struct Declining(Rc<RefCell<Vec<Option<EarlierSend>>>>);
    impl Approver for Declining {
        fn approve(&self, request: &ApprovalRequest<'_>) -> bool {
            self.0.borrow_mut().push(request.repeats.cloned());
            false
        }
    }
    let fx = Fixture::new();
    let gw = fx.gateway(&fx.fake_server(), &write_allowed(), Counting::default());
    let earlier = sent_by_script(&gw).await;
    let shown = Rc::default();
    let gw = fx.gateway(
        &fx.fake_server(),
        &write_allowed(),
        Declining(Rc::clone(&shown)),
    );

    let run = gw.start_run(None, &json!({})).unwrap();
    let declined = gw.invoke(&run, request("write_once", None)).await.unwrap();

    assert_eq!(
        (declined, shown.take(), fx.call_log().len()),
        (
            Delivered::Denied {
                call: c1(),
                rule: RuleId::parse("approval:declined").unwrap()
            },
            vec![Some(earlier)],
            1
        )
    );
}

#[tokio::test]
async fn one_prompt_covers_policy_approval_and_a_repeat() {
    let fx = Fixture::new();
    let gw = fx.gateway(&fx.fake_server(), &write_allowed(), Counting::default());
    let _ = sent_by_script(&gw).await;
    let approver = Counting::default();
    let gw = fx.gateway(&fx.fake_server(), "", approver.clone());

    let run = gw.start_run(None, &json!({})).unwrap();
    let sent = gw.invoke(&run, request("write_once", None)).await.unwrap();

    assert!(matches!(sent, Delivered::Ok { .. }), "{sent:?}");
    assert_eq!((approver.0.get(), fx.call_log().len()), (1, 2));
}

/// Sends `request` from a run of another process.
fn sent_meanwhile(fx: &Fixture, policy: &str, request: CallRequest) -> EarlierSend {
    let send = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let gw = fx.gateway(&fx.fake_server(), policy, Counting::default());
            script_sends(&gw, request).await
        })
    };
    std::thread::scope(|scope| scope.spawn(send).join().unwrap())
}

/// Agrees to the first question while another process sends the same, then answers `then`.
struct Overtaken {
    fx: Rc<Fixture>,
    then: bool,
    earlier: Rc<RefCell<Option<EarlierSend>>>,
    shown: Rc<RefCell<Vec<Option<EarlierSend>>>>,
}

impl Approver for Overtaken {
    fn approve(&self, asked: &ApprovalRequest<'_>) -> bool {
        self.shown.borrow_mut().push(asked.repeats.cloned());
        if self.earlier.borrow().is_some() {
            return self.then;
        }
        let sent = sent_meanwhile(&self.fx, &write_allowed(), request("write_once", None));
        *self.earlier.borrow_mut() = Some(sent);
        true
    }
}

#[tokio::test]
async fn tw_call_overtaken_by_another_run_asks_again_before_sending() {
    for (then, sends) in [(true, 2), (false, 1)] {
        let fx = Rc::new(Fixture::new());
        let (earlier, shown) = (Rc::default(), Rc::default());
        let approver = Overtaken {
            fx: Rc::clone(&fx),
            then,
            earlier: Rc::clone(&earlier),
            shown: Rc::clone(&shown),
        };
        let gw = fx.gateway(&fx.fake_server(), "", approver);
        let run = gw.start_run(None, &json!({})).unwrap();

        let delivered = gw.invoke(&run, request("write_once", None)).await.unwrap();

        let earlier = earlier.take();
        assert!(earlier.is_some());
        assert_eq!(
            (shown.take(), fx.call_log().len()),
            (vec![None, earlier], sends),
            "then {then}"
        );
        let declined = Delivered::Denied {
            call: c1(),
            rule: RuleId::parse("approval:declined").unwrap(),
        };
        assert_eq!(delivered == declined, !then, "{delivered:?}");
    }
}

/// Holds one secret. On the second lookup, which binds it for the send after `settle`
/// has looked for a repeat, another process sends the same.
struct OvertakenKeys {
    fx: Arc<Fixture>,
    lookups: AtomicUsize,
    earlier: Arc<Mutex<Option<EarlierSend>>>,
}

impl KeyStore for OvertakenKeys {
    fn get(&self, _: &str, _: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        if self.lookups.fetch_add(1, Ordering::SeqCst) == 1 {
            let sent = sent_meanwhile(&self.fx, &write_with_secret(), request_with_secret());
            *self.earlier.lock().unwrap() = Some(sent);
        }
        Ok(Some(b"token-value".to_vec().into()))
    }

    fn set(&self, _: &str, _: &str, _: &[u8]) -> Result<(), VaultError> {
        unreachable!("nothing stores a key here")
    }
}

fn write_with_secret() -> String {
    write_allowed() + "secrets = [\"pay\"]\n"
}

fn request_with_secret() -> CallRequest {
    let mut request = request("write_once", None);
    request
        .args
        .insert("token".to_owned(), json!({"$secret": "pay"}));
    request
}

#[tokio::test]
async fn script_write_overtaken_by_another_run_suspends_instead_of_sending() {
    let fx = Arc::new(Fixture::new());
    let earlier = Arc::default();
    let keys = OvertakenKeys {
        fx: Arc::clone(&fx),
        lookups: AtomicUsize::new(0),
        earlier: Arc::clone(&earlier),
    };
    let servers = fx.fake_server();
    let gw = fx.gateway_with(&servers, &write_with_secret(), Counting::default(), keys);
    let run = gw.start_script("s", b"guest", Mode::Live).unwrap();

    let asked = gw.invoke(&run, request_with_secret()).await.unwrap();
    gw.suspend(&run, Waiting::Approval(c1())).unwrap();
    let pending = gw.pending_approval(&run.run, &c1()).unwrap();

    let earlier = earlier.lock().unwrap().take();
    assert!(earlier.is_some());
    assert_eq!(
        (
            asked,
            pending.request().repeats.cloned(),
            fx.call_log().len()
        ),
        (Delivered::AwaitingApproval { call: c1() }, earlier, 1)
    );
}
