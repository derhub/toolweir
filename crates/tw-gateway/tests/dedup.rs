#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use serde_json::{Map, Value, json};
use tw_gateway::{ApprovalRequest, Approver, CallRequest, Delivered, Gateway, ServersFile};
use tw_model::{
    Body, DigestKey, EffectEvent, LineageId, MasterKey, RuleId, SchemaHash, ServerName, StepLabel,
    ToolName,
};
use tw_policy::Policy;
use tw_secrets::{Keyring, SecretsFile, Vault};
use tw_store::{EffectState, Store};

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

    fn gateway(&self, servers: &str, policy: &str, approver: Counting) -> Gateway {
        // The mock key store keeps every key in memory; no keychain is touched.
        let vault = Vault::new(
            Box::new(Keyring::new(keyring_core::mock::Store::new().unwrap())),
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

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect()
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
        server: ServerName::parse("fake").unwrap(),
        tool: ToolName::parse(tool).unwrap(),
        args,
        label: label.map(|l| StepLabel::parse(l).unwrap()),
    }
}

fn intended_count(store: &Store, run: &tw_model::RunId) -> usize {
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
    let mut gw = fx.gateway(&fx.fake_server(), "", Counting::default());
    let lineage = LineageId::parse("lin-1").unwrap();
    let mut first = gw.start_run(Some(lineage.clone()), &json!({})).unwrap();
    let Delivered::Ok {
        call: done_call, ..
    } = gw
        .invoke(&mut first, request("write_once", Some("charge:42")))
        .await
        .unwrap()
    else {
        panic!("first write did not complete");
    };

    let mut second = gw.start_run(Some(lineage), &json!({})).unwrap();
    let again = gw
        .invoke(&mut second, request("write_once", Some("charge:42")))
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
    let mut gw = fx.gateway(&fx.fake_server(), &policy, approver.clone());
    let lineage = LineageId::parse("lin-1").unwrap();

    let mut outcomes = Vec::new();
    for _ in 0..2 {
        let mut run = gw.start_run(Some(lineage.clone()), &json!({})).unwrap();
        let delivered = gw
            .invoke(&mut run, request("read_thing", None))
            .await
            .unwrap();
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
    let mut gw = fx.gateway(&servers, "", approver.clone());
    let mut tripping = gw.start_run(None, &json!({})).unwrap();
    let first = gw
        .invoke(&mut tripping, request("slow", None))
        .await
        .unwrap();
    assert!(matches!(first, Delivered::Unknown { .. }), "{first:?}");
    let prompts_before = approver.0.get();

    let mut refused = gw.start_run(None, &json!({})).unwrap();
    let delivered = gw
        .invoke(&mut refused, request("write_once", None))
        .await
        .unwrap();

    let Delivered::Denied { rule, .. } = delivered else {
        panic!("call was not denied: {delivered:?}");
    };
    assert_eq!(
        (
            rule,
            intended_count(gw.store(), &refused.run),
            approver.0.get() - prompts_before
        ),
        (RuleId::parse("limit:breaker").unwrap(), 0, 0)
    );
}

#[tokio::test]
async fn label_reused_with_other_args_is_refused_distinctly() {
    let fx = Fixture::new();
    let mut gw = fx.gateway(&fx.fake_server(), "", Counting::default());
    let lineage = LineageId::parse("lin-1").unwrap();
    let mut first = gw.start_run(Some(lineage.clone()), &json!({})).unwrap();
    let _ = gw
        .invoke(&mut first, request("write_once", Some("charge:42")))
        .await
        .unwrap();
    let mut changed = request("write_once", Some("charge:42"));
    changed.args.insert("n".to_owned(), Value::from(2));

    let mut second = gw.start_run(Some(lineage), &json!({})).unwrap();
    let got = gw.invoke(&mut second, changed).await.unwrap();

    let Delivered::LabelArgsChanged { holder } = got else {
        panic!("not refused as a changed label: {got:?}");
    };
    assert_eq!((holder.run, fx.call_log().len()), (first.run, 1));
}
