#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use serde_json::json;
use tw_gateway::{ApprovalRequest, Approver, Gateway, ServersFile};
use tw_model::{Body, CallId, DigestKey, EffectEvent, MasterKey, RunId, SchemaHash};
use tw_policy::Policy;
use tw_sandbox::Sandbox;
use tw_secrets::{Keyring, SecretsFile, Vault};
use tw_store::Store;

const FAKE_MCP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tw-gateway/tests/fixtures/fake_mcp.py"
);

pub struct Fixture {
    dir: PathBuf,
    call_log: PathBuf,
}

/// A script run suspends for approval; asking the terminal instead is a bug.
struct NeverAsked;

impl Approver for NeverAsked {
    fn approve(&self, _: &ApprovalRequest<'_>) -> bool {
        panic!("a script run asked the terminal");
    }
}

impl Fixture {
    pub fn at(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            call_log: dir.join("call.log"),
        }
    }

    /// `servers` are `(name, seconds its slow tool takes)`; `allowed` are
    /// `<server>.<tool>` sent without approval.
    pub fn gateway(&self, servers: &[(&str, f32)], allowed: &[&str]) -> Gateway {
        self.gateway_with(servers, allowed, "")
    }

    /// [`Self::gateway`] with `more_servers` appended to `servers.toml`.
    pub fn gateway_with(
        &self,
        servers: &[(&str, f32)],
        allowed: &[&str],
        more_servers: &str,
    ) -> Gateway {
        let servers: String = servers
            .iter()
            .map(|(name, slow)| {
                format!(
                    "[servers.{name}]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{FAKE_MCP:?}]\nenv = {{ CALL_LOG = {:?}, SLOW_SECONDS = \"{slow}\" }}\n",
                    self.call_log.to_str().unwrap()
                )
            })
            .collect();
        let policy: String = allowed
            .iter()
            .map(|target| {
                let (server, tool) = target.split_once('.').unwrap();
                let schema =
                    SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
                format!(
                    "[server.{server}.tool.{tool}]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
                )
            })
            .collect();
        // The mock key store keeps every key in memory; no keychain is touched.
        let vault = Vault::new(
            Box::new(Keyring::new(keyring_core::mock::Store::new().unwrap())),
            self.dir.join("keys.lock"),
            SecretsFile::default(),
        );
        let digest = || DigestKey::from_bytes([9; 32]);
        Gateway::new(
            Store::open(
                &self.dir.join("tw.db"),
                &MasterKey::from_bytes([8; 32]),
                &digest(),
            )
            .unwrap(),
            ServersFile::parse(&(servers + more_servers)).unwrap(),
            Policy::parse(&policy).unwrap(),
            digest(),
            vault,
            Box::new(NeverAsked),
        )
        .unwrap()
    }

    /// One line per call an upstream received: `<tool> <args>`.
    pub fn call_log(&self) -> Vec<String> {
        std::fs::read_to_string(&self.call_log)
            .unwrap_or_default()
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    }
}

pub fn sandbox() -> Sandbox {
    Sandbox::new(|_| {}).unwrap()
}

pub fn call(id: &str) -> CallId {
    CallId::parse(id).unwrap()
}

pub fn approve(gateway: &Gateway, run: &RunId, id: &str) {
    let pending = gateway.pending_approval(run, &call(id)).unwrap();
    gateway.decide(&pending, true).unwrap();
}

/// The run's log as `<event> <call>` lines.
pub fn events(gateway: &Gateway, run: &RunId) -> Vec<String> {
    let events = gateway.store().read_run(run).unwrap();
    events.iter().map(|event| describe(&event.body)).collect()
}

/// When the event [`events`] shows as `event` was committed, in Unix milliseconds.
pub fn committed_at(gateway: &Gateway, run: &RunId, event: &str) -> i64 {
    let events = gateway.store().read_run(run).unwrap();
    let found = events.iter().find(|e| describe(&e.body) == event).unwrap();
    found.at.get()
}

fn describe(body: &Body) -> String {
    let effect = match body {
        Body::RunStarted { .. } => return "started".to_owned(),
        Body::Suspended { .. } => return "suspended".to_owned(),
        Body::Resumed => return "resumed".to_owned(),
        Body::Finished { .. } => return "finished".to_owned(),
        Body::Effect(effect) => effect,
    };
    let kind = match effect {
        EffectEvent::Denied { .. } => "denied",
        EffectEvent::ApprovalRequested { .. } => "approval_requested",
        EffectEvent::ApprovalDecided { .. } => "approval_decided",
        EffectEvent::Intended { .. } => "intended",
        EffectEvent::Completed { .. } => "completed",
        EffectEvent::Reused { .. } => "reused",
        EffectEvent::Unknown { .. } => "unknown",
        EffectEvent::Resolved { .. } => "resolved",
    };
    format!("{kind} {}", effect.call())
}
