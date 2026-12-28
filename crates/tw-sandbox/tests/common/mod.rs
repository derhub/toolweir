#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use serde_json::json;
use tw_gateway::{ApprovalRequest, Approver, Gateway, OwnPaths, ServersFile};
use tw_model::{Body, CallId, DigestKey, EffectEvent, MasterKey, RunId, SchemaHash, WaitEvent};
use tw_policy::Policy;
use tw_sandbox::Sandbox;
use tw_secrets::{KeyStore, Keyring, SecretsFile, Vault};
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
pub struct NeverAsked;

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
        self.gateway_of(servers, &allow(allowed), more_servers, NeverAsked)
    }

    /// A gateway with the given `policy.toml` and `approver`.
    pub fn gateway_of(
        &self,
        servers: &[(&str, f32)],
        policy: &str,
        more_servers: &str,
        approver: impl Approver + 'static,
    ) -> Gateway {
        // The mock key store keeps every key in memory; no keychain is touched.
        let keys = Keyring::new(keyring_core::mock::Store::new().unwrap());
        self.gateway_keyed(servers, policy, more_servers, approver, keys)
    }

    /// [`Self::gateway_of`] with secrets from `keys`.
    pub fn gateway_keyed(
        &self,
        servers: &[(&str, f32)],
        policy: &str,
        more_servers: &str,
        approver: impl Approver + 'static,
        keys: impl KeyStore + 'static,
    ) -> Gateway {
        let servers: String = servers
            .iter()
            .map(|(name, slow)| {
                format!(
                    "[servers.{name}]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{FAKE_MCP:?}]\nenv = {{ CALL_LOG = {:?}, SLOW_SECONDS = \"{slow}\", UNDO = {:?} }}\n",
                    self.call_log.to_str().unwrap(),
                    self.dir.join("undo").to_str().unwrap(),
                )
            })
            .collect();
        let vault = Vault::new(
            Box::new(keys),
            self.dir.join("keys.lock"),
            SecretsFile::default(),
        );
        Gateway::new(
            self.store(),
            ServersFile::parse(&(servers + more_servers)).unwrap(),
            Policy::parse(policy).unwrap(),
            DigestKey::from_bytes([9; 32]),
            vault,
            Box::new(approver),
            OwnPaths {
                directories: vec![self.dir.clone()],
                files: vec![self.dir.with_extension("bin")],
                ..OwnPaths::default()
            },
        )
        .unwrap()
    }

    /// Another connection to the store every gateway of this fixture uses.
    pub fn store(&self) -> Store {
        Store::open(
            &self.dir.join("tw.db"),
            &MasterKey::from_bytes([8; 32]),
            &DigestKey::from_bytes([9; 32]),
        )
        .unwrap()
    }

    pub fn path(&self) -> &Path {
        &self.dir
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

/// `policy.toml` that sends the writes `allowed` without approval.
fn allow(allowed: &[&str]) -> String {
    allowed
            .iter()
            .map(|target| {
                let (server, tool) = target.split_once('.').unwrap();
                let schema =
                    SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
                format!(
                    "[server.{server}.tool.{tool}]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
                )
            })
            .collect()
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
        Body::ScriptRun(run) => return format!("script_run {}", run.call),
        Body::Effect(effect) => effect,
        Body::Wait(wait) => {
            let kind = match wait {
                WaitEvent::TimerSet { .. } => "timer_set",
                WaitEvent::TimerFired { .. } => "timer_fired",
                WaitEvent::SignalAwaited { .. } => "signal_awaited",
                WaitEvent::SignalReceived { .. } => "signal_received",
            };
            return format!("{kind} {}", wait.call());
        }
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
        EffectEvent::CompensationFor { .. } => "compensation_for",
    };
    format!("{kind} {}", effect.call())
}
