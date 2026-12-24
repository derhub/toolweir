//! `policy.toml`: one `[server.<server>.tool.<tool>]` table per reviewed tool, and
//! optional `read` and `prompt` decisions in `[server.<server>]`.
//! Unknown keys are refused, so a typo never silently drops a rule.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use thiserror::Error;
use tw_model::{Class, Decision, PolicyHash, SchemaHash, SecretName, ServerName, Target, ToolName};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("invalid policy file: {0}")]
    Parse(#[from] toml::de::Error),
}

/// A parsed policy file and the hash of its bytes, recorded in `RunStarted`.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub hash: PolicyHash,
    servers: BTreeMap<ServerName, ServerPolicy>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    server: BTreeMap<ServerName, ServerPolicy>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerPolicy {
    /// Decision for reading this server's resources.
    read: Option<Decision>,
    /// Decision for this server's prompts.
    prompt: Option<Decision>,
    #[serde(default)]
    tool: BTreeMap<ToolName, ToolPolicy>,
}

/// One reviewed tool. `class` and `decision` apply only while `schema` matches.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub class: Option<Class>,
    pub decision: Option<Decision>,
    pub schema: Option<SchemaHash>,
    /// Secrets a call to this tool may carry; honoured only while `schema` matches.
    #[serde(default)]
    pub secrets: Vec<SecretName>,
    pub upstream_key: Option<UpstreamKeySlot>,
    pub compensate: Option<CallTemplate>,
    pub probe: Option<Probe>,
    pub dry_run: Option<DryRunStub>,
}

/// Where the derived upstream key is sent, and how long the upstream dedups it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamKeySlot {
    /// JSON Pointer into the call's arguments.
    pub arg: String,
    pub window_hours: u32,
}

/// A call whose `args` values may be `$args/...` or `$result/...` JSON Pointers.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTemplate {
    pub tool: ToolName,
    #[serde(default)]
    pub args: toml::Table,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub tool: ToolName,
    #[serde(default)]
    pub args: toml::Table,
    /// JSON Pointer into the probe result; present means the write was done.
    pub done_if: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunStub {
    pub result: toml::Value,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let file: PolicyFile = toml::from_str(text)?;
        Ok(Self {
            hash: PolicyHash::of(text.as_bytes()),
            servers: file.server,
        })
    }

    pub fn entry(&self, target: &Target) -> Option<&ToolPolicy> {
        let Target::Tool { server, tool } = target else {
            return None;
        };
        self.servers.get(server)?.tool.get(tool)
    }

    /// The decision for a resource or prompt: allowed unless the server's table says
    /// otherwise, because installing the server is what grants its retrieval methods.
    pub(crate) fn retrieval(&self, target: &Target) -> Decision {
        let entry = self.servers.get(target.server());
        entry
            .and_then(|server| match target {
                Target::Resource { .. } => server.read,
                Target::Prompt { .. } => server.prompt,
                Target::Tool { .. } => Some(Decision::Approve),
            })
            .unwrap_or(Decision::Allow)
    }

    /// Every secret name any entry allows.
    pub fn secret_names(&self) -> BTreeSet<SecretName> {
        self.servers
            .values()
            .flat_map(|server| server.tool.values())
            .flat_map(|entry| entry.secrets.iter().cloned())
            .collect()
    }
}
