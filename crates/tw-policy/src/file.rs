//! `policy.toml`: one `[server.<server>.tool.<tool>]` table per reviewed tool, and
//! optional `read` and `prompt` decisions in `[server.<server>]`. One `[fs.root.<name>]`
//! table per directory `tw.fs` may use.
//! Unknown keys are refused, so a typo never silently drops a rule.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use tw_model::{
    Class, Decision, PolicyHash, RootName, SchemaHash, SecretName, ServerName, Target, ToolName,
};

use crate::review::Ask;
use crate::template::{misplaced_reference, secret_reference};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("invalid policy file: {0}")]
    Parse(#[from] toml::de::Error),
    #[error(
        "invalid policy file: probe of {server}.{tool} {needs}: only the key tells this write from an equal one"
    )]
    Probe {
        server: ServerName,
        tool: ToolName,
        needs: &'static str,
    },
    #[error("invalid policy file: {0}")]
    ToolName(String),
}

/// A parsed policy file and the hash of its bytes, recorded in `RunStarted`.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub hash: PolicyHash,
    servers: BTreeMap<ServerName, ServerPolicy>,
    roots: BTreeMap<RootName, RootPolicy>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    server: BTreeMap<ServerName, ServerPolicy>,
    #[serde(default)]
    fs: FsPolicy,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FsPolicy {
    #[serde(default)]
    root: BTreeMap<RootName, RootPolicy>,
}

/// A directory `tw.fs` may use. Listing it grants its files to be read; writing one asks
/// unless `write` says otherwise.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootPolicy {
    /// Absolute.
    #[serde(deserialize_with = "absolute_path")]
    pub path: PathBuf,
    #[serde(default = "allow")]
    pub read: Decision,
    #[serde(default = "approve")]
    pub write: Decision,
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

/// One reviewed tool. `class`, `decision` and `ask` apply only while `schema` matches.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub class: Option<Class>,
    pub decision: Option<Decision>,
    /// When a write a review grants is asked about; it wins over what the grant says.
    pub ask: Option<Ask>,
    pub schema: Option<SchemaHash>,
    /// Secrets a call to this tool may carry; honoured only while `schema` matches.
    #[serde(default)]
    pub secrets: Vec<SecretName>,
    pub upstream_key: Option<UpstreamKeySlot>,
    pub compensate: Option<CallTemplate>,
    pub probe: Option<Probe>,
    pub dry_run: Option<DryRunStub>,
}

/// Where the derived upstream key is sent, and how long the upstream dedups it. A write
/// whose outcome is unknown is resent once under its key, and only from the environment,
/// working directory and server config it was first sent with. Files the server reads,
/// such as a credentials file or a profile, are not compared: switching account in one
/// inside the window can send the write to an account that never saw the key.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamKeySlot {
    /// JSON Pointer to a member the call's arguments do not have, in an object they do.
    #[serde(deserialize_with = "slot_pointer")]
    pub arg: String,
    pub window_hours: u32,
}

/// A call whose `args` values may be `$args/...` or `$result/...` JSON Pointers. A reference
/// is a whole value; one inside other text, or one that would name a secret, is refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallTemplate {
    pub tool: ToolName,
    #[serde(default, deserialize_with = "template_args")]
    pub args: toml::Table,
}

/// A read that shows whether a write whose outcome is unknown was done. It is sent only
/// while the policy has `tool` pinned as an allowed read. Its `args` must hold
/// `"$upstream_key"`, which needs an `upstream_key` in the same entry.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    /// A tool of the same server.
    pub tool: ToolName,
    #[serde(default, deserialize_with = "template_args")]
    pub args: toml::Table,
    /// `$result/...` pointer into the probe's structured result. A value there means the
    /// write was done, unless it is empty: null, false, zero, `""`, `[]` or `{}`. An empty
    /// or missing value proves nothing.
    #[serde(deserialize_with = "result_pointer")]
    pub done_if: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunStub {
    pub result: toml::Value,
}

impl ToolPolicy {
    /// What the entry's probe lacks to find this write and no equal one.
    fn probe_needs(&self) -> Option<&'static str> {
        let probe = self.probe.as_ref()?;
        if self.upstream_key.is_none() {
            return Some("needs an upstream_key entry");
        }
        (!probe.asks_for_upstream_key()).then_some("must pass \"$upstream_key\" in its args")
    }
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let file: PolicyFile = toml::from_str(text)?;
        for (server, policy) in &file.server {
            for (tool, entry) in &policy.tool {
                if let Some(needs) = entry.probe_needs() {
                    return Err(PolicyError::Probe {
                        server: server.clone(),
                        tool: tool.clone(),
                        needs,
                    });
                }
            }
        }
        let policy = Self {
            hash: PolicyHash::of(text.as_bytes()),
            servers: file.server,
            roots: file.fs.root,
        };
        policy.check_tool_names(policy.servers.keys())?;
        Ok(policy)
    }

    /// Refuses a compensator or probe written as a tool of one of `servers`: it is called on
    /// the server of its entry, where no tool has that name.
    pub fn check_tool_names<'a>(
        &self,
        servers: impl IntoIterator<Item = &'a ServerName>,
    ) -> Result<(), PolicyError> {
        let servers: Vec<_> = servers.into_iter().collect();
        for (server, policy) in &self.servers {
            let listed: Vec<_> = policy.tool.keys().collect();
            for (tool, entry) in &policy.tool {
                let compensate = entry.compensate.as_ref().map(|call| &call.tool);
                let probe = entry.probe.as_ref().map(|probe| &probe.tool);
                let named = [("compensate.tool", compensate), ("probe.tool", probe)];
                for (key, name) in named {
                    let Some(name) = name else { continue };
                    if let Some(why) = misnamed(name, server, &servers, &listed) {
                        return Err(PolicyError::ToolName(format!(
                            "{key} {:?} of {server}.{tool} {why}",
                            name.as_str()
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn entry(&self, target: &Target) -> Option<&ToolPolicy> {
        let Target::Tool { server, tool } = target else {
            return None;
        };
        self.servers.get(server)?.tool.get(tool)
    }

    /// `None` when the user granted no root of that name.
    pub fn root(&self, name: &RootName) -> Option<&RootPolicy> {
        self.roots.get(name)
    }

    /// The decision for a resource or prompt: allowed unless the server's table says
    /// otherwise, because installing the server is what grants its retrieval methods.
    pub(crate) fn retrieval(&self, target: &Target) -> Decision {
        let entry = target.server().and_then(|server| self.servers.get(server));
        entry
            .and_then(|server| match target {
                Target::Resource { .. } => server.read,
                Target::Prompt { .. } => server.prompt,
                Target::Tool { .. } | Target::Fs { .. } => Some(Decision::Approve),
            })
            .unwrap_or(Decision::Allow)
    }

    /// The entry of a tool whose current `schema` is the one the entry pins.
    pub fn reviewed(&self, target: &Target, schema: &SchemaHash) -> Option<&ToolPolicy> {
        self.entry(target).filter(|entry| {
            *schema != SchemaHash::UNLISTED && entry.schema.as_ref() == Some(schema)
        })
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

/// What is wrong with `name`, a tool to call on `server`, when it starts with the name of one
/// of `servers`. Nothing is when one of the `listed` tools of `server` starts with it too: the
/// server itself then names its tools so.
pub(crate) fn misnamed(
    name: &ToolName,
    server: &ServerName,
    servers: &[&ServerName],
    listed: &[&ToolName],
) -> Option<String> {
    let (prefix, rest) = name.as_str().split_once('.')?;
    let has_prefix = |tool: &&ToolName| {
        let parts = tool.as_str().split_once('.');
        parts.is_some_and(|(first, _)| first == prefix)
    };
    if !servers.iter().any(|server| server.as_str() == prefix) || listed.iter().any(has_prefix) {
        return None;
    }
    Some(if prefix == server.as_str() {
        format!("must be written without the server name, as {rest:?}")
    } else {
        format!("must be a tool of {server}, not of {prefix}")
    })
}

const fn allow() -> Decision {
    Decision::Allow
}

const fn approve() -> Decision {
    Decision::Approve
}

fn absolute_path<'de, D: Deserializer<'de>>(input: D) -> Result<PathBuf, D::Error> {
    let path = PathBuf::deserialize(input)?;
    if path.is_absolute() {
        return Ok(path);
    }
    Err(D::Error::custom(format!(
        "fs root path {path:?} must be absolute; ~ and variables are not expanded"
    )))
}

fn slot_pointer<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let raw = String::deserialize(input)?;
    if raw.starts_with('/') {
        return Ok(raw);
    }
    Err(D::Error::custom(format!(
        "upstream_key arg {raw:?} must be a JSON Pointer such as \"/idempotency_key\""
    )))
}

fn template_args<'de, D: Deserializer<'de>>(input: D) -> Result<toml::Table, D::Error> {
    let args = toml::Table::deserialize(input)?;
    if let Some(text) = misplaced_reference(&args) {
        return Err(D::Error::custom(format!(
            "args text {text:?} would be sent as written; a reference such as \"$args/title\" must be a whole value"
        )));
    }
    if let Some(text) = secret_reference(&args) {
        return Err(D::Error::custom(format!(
            "args text {text:?} would name a secret; write the name of the secret itself"
        )));
    }
    Ok(args)
}

fn result_pointer<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let raw = String::deserialize(input)?;
    if raw.starts_with("$result/") {
        return Ok(raw);
    }
    Err(D::Error::custom(format!(
        "probe done_if {raw:?} must start with \"$result/\""
    )))
}
