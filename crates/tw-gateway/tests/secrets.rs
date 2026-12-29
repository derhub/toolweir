#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use tw_gateway::{ApprovalRequest, Approver, CallRequest, Delivered, Gateway, ServersFile};
use tw_model::{
    Body, DigestKey, EffectEvent, MasterKey, Outcome, RuleId, RunId, SchemaHash, SecretName,
    ServerName, Target, ToolName,
};
use tw_policy::Policy;
use tw_secrets::{Keyring, SecretsFile, Vault};
use tw_store::{Blob, Store};

const FAKE_MCP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py");
const SECRET: &str = "tok-S3cr3t+/v4lue=99";
/// `SECRET` base64-encoded and percent-encoded, computed outside this code.
const SECRET_BASE64: &str = "dG9rLVMzY3IzdCsvdjRsdWU9OTk=";
const SECRET_URL: &str = "tok-S3cr3t%2B%2Fv4lue%3D99";

struct Fixture {
    dir: tempfile::TempDir,
    db: PathBuf,
    call_log: PathBuf,
    /// In-memory mock keychain shared by every vault of the test.
    keys: Arc<keyring_core::CredentialStore>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            db: dir.path().join("tw.db"),
            call_log: dir.path().join("call.log"),
            keys: keyring_core::mock::Store::new().unwrap(),
            dir,
        }
    }

    fn vault(&self) -> Vault {
        Vault::new(
            Box::new(Keyring::new(self.keys.clone())),
            self.dir.path().join("keys.lock"),
            SecretsFile::default(),
        )
    }

    fn gateway(&self, policy: &str) -> Gateway {
        let servers = format!(
            "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{FAKE_MCP:?}]\nenv = {{ CALL_LOG = {:?} }}\n",
            self.call_log.to_str().unwrap()
        );
        Gateway::new(
            Store::open(
                &self.db,
                &MasterKey::from_bytes([8; 32]),
                &DigestKey::from_bytes([9; 32]),
            )
            .unwrap(),
            ServersFile::parse(&servers).unwrap(),
            Policy::parse(policy).unwrap(),
            DigestKey::from_bytes([9; 32]),
            self.vault(),
            Box::new(Refuse),
            tw_gateway::OwnPaths::default(),
        )
        .unwrap()
    }

    fn call_log(&self) -> Vec<String> {
        std::fs::read_to_string(&self.call_log)
            .unwrap_or_default()
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    }

    fn sql_count(&self, sql: &str) -> i64 {
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    fn event_bodies(&self) -> Vec<String> {
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        let mut stmt = conn.prepare("SELECT body FROM events").unwrap();
        stmt.query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn blob_ids(&self, run: &RunId) -> Vec<i64> {
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        let mut stmt = conn.prepare("SELECT id FROM blobs WHERE run = ?1").unwrap();
        stmt.query_map([run.as_str()], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The database and WAL bytes, read while the gateway's connection is open.
    fn on_disk(&self) -> Vec<u8> {
        let mut bytes = std::fs::read(&self.db).unwrap();
        bytes.extend(std::fs::read(self.dir.path().join("tw.db-wal")).unwrap_or_default());
        bytes
    }
}

/// Every call in these tests is allowed by policy; a prompt would be a bug.
struct Refuse;

impl Approver for Refuse {
    fn approve(&self, _request: &ApprovalRequest<'_>) -> bool {
        false
    }
}

/// `echo_encoded` reviewed as an allowed Write that may carry `allowed`.
fn policy_allowing(allowed: &str) -> String {
    let schema = SchemaHash::of_tool(
        Some("echo_encoded"),
        &json!({"type": "object", "properties": {}}),
    );
    format!(
        "[server.fake.tool.echo_encoded]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\nsecrets = [\"{allowed}\"]\n"
    )
}

fn request_with_handle() -> CallRequest {
    let Value::Object(args) = json!({"token": {"$secret": "github"}, "n": 1}) else {
        panic!()
    };
    CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse("echo_encoded").unwrap(),
        },
        args,
        label: None,
    }
}

fn leaks(text: &str) -> bool {
    [SECRET, SECRET_BASE64, SECRET_URL]
        .iter()
        .any(|form| text.contains(form))
}

fn leaks_bytes(bytes: &[u8]) -> bool {
    [SECRET, SECRET_BASE64, SECRET_URL]
        .iter()
        .any(|form| bytes.windows(form.len()).any(|w| w == form.as_bytes()))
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
async fn secret_never_logged() {
    let fx = Fixture::new();
    fx.vault()
        .set_secret(&SecretName::parse("github").unwrap(), SECRET)
        .unwrap();
    let gw = fx.gateway(&policy_allowing("github"));
    let run = gw.start_run(None, &json!({})).unwrap();

    let delivered = gw.invoke(&run, request_with_handle()).await.unwrap();
    gw.finish(&run, Ok(&json!({"echo": SECRET}))).unwrap();

    let Delivered::Ok { result, .. } = &delivered else {
        panic!("call did not complete: {delivered:?}");
    };
    let blobs: Vec<String> = fx
        .blob_ids(&run.run)
        .into_iter()
        .map(
            |id| match gw.store().get_blob(&run.run, tw_model::BlobRef::new(id)) {
                Ok(Some(Blob::Data(bytes))) => String::from_utf8(bytes).unwrap(),
                other => panic!("blob {id} unreadable: {other:?}"),
            },
        )
        .collect();
    let delivered_text = result.to_string();
    assert_eq!(
        (
            fx.call_log(),
            leaks(&delivered_text),
            delivered_text.contains("[REDACTED]"),
            fx.event_bodies().iter().any(|body| leaks(body)),
            blobs.len(),
            blobs.iter().any(|blob| leaks(blob)),
            leaks_bytes(&fx.on_disk()),
        ),
        (
            vec![format!(r#"echo_encoded {{"n": 1, "token": "{SECRET}"}}"#)],
            false,
            true,
            false,
            4,
            false,
            false,
        )
    );
}

#[tokio::test]
async fn secret_not_allowed_denied_before_intent() {
    let fx = Fixture::new();
    fx.vault()
        .set_secret(&SecretName::parse("github").unwrap(), SECRET)
        .unwrap();
    let gw = fx.gateway(&policy_allowing("other"));
    let run = gw.start_run(None, &json!({})).unwrap();

    let delivered = gw.invoke(&run, request_with_handle()).await.unwrap();

    let Delivered::Denied { rule, .. } = delivered else {
        panic!("call was not denied: {delivered:?}");
    };
    assert_eq!(
        (
            rule,
            intended_count(&gw.store(), &run.run),
            fx.sql_count("SELECT COUNT(*) FROM effects"),
            fx.call_log()
        ),
        (
            RuleId::parse("secret:not_allowed").unwrap(),
            0,
            0,
            Vec::<String>::new()
        )
    );
}

#[tokio::test]
async fn unset_secret_is_not_sent() {
    let fx = Fixture::new();
    let gw = fx.gateway(&policy_allowing("github"));
    let run = gw.start_run(None, &json!({})).unwrap();

    let delivered = gw.invoke(&run, request_with_handle()).await.unwrap();

    let not_sent = gw
        .store()
        .read_run(&run.run)
        .unwrap()
        .iter()
        .filter(|e| {
            matches!(
                e.body,
                Body::Effect(EffectEvent::Completed {
                    outcome: Outcome::NotSent,
                    ..
                })
            )
        })
        .count();
    let Delivered::NotSent { reason, .. } = delivered else {
        panic!("call was not refused as not sent: {delivered:?}");
    };
    assert_eq!(
        (reason, not_sent, fx.call_log()),
        (
            "secret binding failed, nothing was sent: secret github is not set; run toolweir secret set github"
                .to_owned(),
            1,
            Vec::<String>::new()
        )
    );
}

#[tokio::test]
async fn secret_echoed_without_binding_is_scrubbed() {
    // The value arrives in plain text, so this process never binds it; a fresh gateway
    // must still know it from the vault.
    let fx = Fixture::new();
    fx.vault()
        .set_secret(&SecretName::parse("github").unwrap(), SECRET)
        .unwrap();
    let gw = fx.gateway(&policy_allowing("github"));
    let run = gw.start_run(None, &json!({})).unwrap();
    let mut request = request_with_handle();
    request.args.insert("token".to_owned(), Value::from(SECRET));

    let delivered = gw.invoke(&run, request).await.unwrap();

    let Delivered::Ok { result, .. } = &delivered else {
        panic!("call did not complete: {delivered:?}");
    };
    assert_eq!(
        (leaks(&result.to_string()), leaks_bytes(&fx.on_disk())),
        (false, false)
    );
}

#[tokio::test]
async fn unresolvable_secret_refuses_the_call_not_the_gateway() {
    let fx = Fixture::new();
    let sources = SecretsFile::parse(
        "[varlock]\nbin = \"/nonexistent/varlock\"\ndir = \"/\"\n[secret.github]\nvarlock = \"GITHUB_TOKEN\"\n",
    )
    .unwrap();
    let vault = Vault::new(
        Box::new(Keyring::new(fx.keys.clone())),
        fx.dir.path().join("keys.lock"),
        sources,
    );
    let gw = Gateway::new(
        Store::open(
            &fx.db,
            &MasterKey::from_bytes([8; 32]),
            &DigestKey::from_bytes([9; 32]),
        )
        .unwrap(),
        ServersFile::parse("").unwrap(),
        Policy::parse("").unwrap(),
        DigestKey::from_bytes([9; 32]),
        vault,
        Box::new(Refuse),
        tw_gateway::OwnPaths::default(),
    )
    .unwrap();
    let run = gw.start_run(None, &json!({})).unwrap();

    let err = gw.invoke(&run, request_with_handle()).await.unwrap_err();

    assert!(
        err.to_string().starts_with(
            "cannot load secret github for scrubbing: varlock: /nonexistent/varlock failed to start"
        ),
        "{err}"
    );
}

#[tokio::test]
async fn a_file_holding_a_secret_is_neither_read_nor_overwritten() {
    let fx = Fixture::new();
    let secret = SecretName::parse("github").unwrap();
    fx.vault().set_secret(&secret, SECRET).unwrap();
    let files = tempfile::tempdir().unwrap();
    let held = format!("token = {SECRET_BASE64}\n");
    std::fs::write(files.path().join("env"), &held).unwrap();
    let gw = fx.gateway(&format!(
        "{}[fs.root.work]\npath = {:?}\nwrite = \"allow\"\n",
        policy_allowing("github"),
        files.path().to_str().unwrap()
    ));
    let run = gw.start_run(None, &json!(null)).unwrap();
    let request = |path: &str, args: Value| CallRequest {
        target: Target::Fs {
            root: tw_model::RootName::parse("work").unwrap(),
            path: tw_model::FilePath::parse(path).unwrap(),
        },
        args: args.as_object().unwrap().clone(),
        label: None,
    };

    let mut rules = Vec::new();
    for request in [
        request("env", json!({})),
        request("env", json!({ "contents": "x" })),
        request("new", json!({ "contents": SECRET })),
    ] {
        match gw.invoke(&run, request).await.unwrap() {
            Delivered::Denied { rule, .. } => rules.push(rule.to_string()),
            other => panic!("{other:?}"),
        }
    }

    assert_eq!(
        (
            rules,
            std::fs::read_to_string(files.path().join("env")).unwrap(),
            files.path().join("new").exists(),
            leaks(&fx.event_bodies().concat()),
        ),
        (vec!["fs:secret".to_owned(); 3], held, false, false)
    );
}
