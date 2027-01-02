//! What the user reviewed: a script with the calls it may make without asking and how to
//! reverse them, or a skill, which is text for an agent. A review is bound to the exact text
//! and to the reviews of every script it runs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use tw_model::{ReviewHash, SchemaHash, ScriptHash, ScriptName, ServerName, Target, ToolName};

use crate::classify::Annotations;
use crate::file::{CallTemplate, misnamed};

/// Longest description, which `search` returns to agents.
const MAX_DESCRIPTION: usize = 2_000;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("invalid review manifest: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid review manifest: {0}")]
    Invalid(&'static str),
    #[error("invalid review manifest: {0}")]
    ToolName(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewKind {
    #[default]
    Script,
    Skill,
}

/// When a granted call is asked about. Unset, a write asks every time unless something is known
/// to undo it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ask {
    /// The review was the only question.
    Once,
    EveryTime,
}

/// What the user asks to have reviewed, as written in a TOML file.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: ScriptName,
    #[serde(default)]
    pub kind: ReviewKind,
    pub description: String,
    /// The script or skill text, relative to the manifest.
    pub file: PathBuf,
    #[serde(default, rename = "grant")]
    pub grants: Vec<RequestedGrant>,
    /// The reviewed scripts it may start with `tw.run`.
    #[serde(default)]
    pub runs: BTreeSet<ScriptName>,
}

/// A tool as `<server>.<tool>`, and the call that reverses what it did.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedGrant {
    #[serde(deserialize_with = "tool_target")]
    pub tool: (ServerName, ToolName),
    pub ask: Option<Ask>,
    pub compensate: Option<CallTemplate>,
}

/// One review as it is stored and hashed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub name: ScriptName,
    pub kind: ReviewKind,
    pub description: String,
    /// The text of the script or skill.
    pub script: ScriptHash,
    pub grants: Vec<Grant>,
    /// The scripts it may start, each under exactly this review.
    pub runs: BTreeMap<ScriptName, ReviewHash>,
}

/// A tool the script may call as [`Ask`] says, as the tool was when the user agreed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub server: ServerName,
    pub tool: ToolName,
    pub schema: SchemaHash,
    /// Whether the server called the tool destructive.
    pub destructive: bool,
    /// Left out when not set, so a review recorded before this key existed keeps its hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<Ask>,
    pub compensate: Option<CallTemplate>,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let manifest: Self = toml::from_str(text)?;
        manifest.check()?;
        Ok(manifest)
    }

    /// What the types do not rule out in a manifest.
    pub fn check(&self) -> Result<(), ManifestError> {
        let grants_nothing = self.grants.is_empty() && self.runs.is_empty();
        if self.kind == ReviewKind::Skill && !grants_nothing {
            return Err(ManifestError::Invalid(
                "a skill is text and takes neither grant nor runs",
            ));
        }
        if !(1..=MAX_DESCRIPTION).contains(&self.description.len()) {
            return Err(ManifestError::Invalid(
                "description must be 1 to 2000 bytes",
            ));
        }
        let tools: BTreeSet<_> = self.grants.iter().map(|grant| &grant.tool).collect();
        if tools.len() != self.grants.len() {
            return Err(ManifestError::Invalid("a tool is granted more than once"));
        }
        if self.runs.contains(&self.name) {
            return Err(ManifestError::Invalid("a script cannot run itself"));
        }
        self.check_compensators()
    }

    /// Refuses a compensator written with a server name; it is a tool of the granted tool's
    /// server.
    fn check_compensators(&self) -> Result<(), ManifestError> {
        let servers: Vec<_> = self.grants.iter().map(|grant| &grant.tool.0).collect();
        for grant in &self.grants {
            let Some(name) = grant.compensate.as_ref().map(|call| &call.tool) else {
                continue;
            };
            let (server, tool) = &grant.tool;
            let of_server = self.grants.iter().filter(|other| other.tool.0 == *server);
            let listed: Vec<_> = of_server.map(|other| &other.tool.1).collect();
            if let Some(why) = misnamed(name, server, &servers, &listed) {
                return Err(ManifestError::ToolName(format!(
                    "compensate.tool {:?} of {server}.{tool} {why}",
                    name.as_str()
                )));
            }
        }
        Ok(())
    }
}

impl Review {
    /// The grant for `target` while the tool is still listed with this schema. `None` also
    /// once the server calls the tool destructive and the user was not told so.
    pub fn grant(
        &self,
        target: &Target,
        schema: &SchemaHash,
        annotations: &Annotations,
    ) -> Option<&Grant> {
        self.granted(target, schema)
            .filter(|grant| grant.destructive || annotations.destructive_hint != Some(true))
    }

    /// How to reverse a call of `target` sent while the tool had this schema.
    pub fn compensator(&self, target: &Target, schema: &SchemaHash) -> Option<&CallTemplate> {
        self.granted(target, schema)?.compensate.as_ref()
    }

    fn granted(&self, target: &Target, schema: &SchemaHash) -> Option<&Grant> {
        let Target::Tool { server, tool } = target else {
            return None;
        };
        self.grants.iter().find(|grant| {
            grant.server == *server
                && grant.tool == *tool
                && grant.schema == *schema
                && *schema != SchemaHash::UNLISTED
        })
    }
}

fn tool_target<'de, D: Deserializer<'de>>(input: D) -> Result<(ServerName, ToolName), D::Error> {
    let raw = String::deserialize(input)?;
    let Some((server, tool)) = raw.split_once('.') else {
        return Err(D::Error::custom(format!(
            "granted tool {raw:?} must be <server>.<tool>"
        )));
    };
    let server = ServerName::parse(server).map_err(D::Error::custom)?;
    let tool = ToolName::parse(tool).map_err(D::Error::custom)?;
    Ok((server, tool))
}
