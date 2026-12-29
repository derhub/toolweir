//! Validated identifiers and scalar newtypes shared by every crate of the core.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when an identifier fails validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdentifierError {
    #[error("{kind} {value:?} must match ^[a-z][a-z0-9_]{{0,63}}$")]
    Invalid { kind: &'static str, value: String },
    #[error("{kind} {value:?} must match ^[A-Za-z0-9_-]{{1,64}}$")]
    InvalidToken { kind: &'static str, value: String },
    #[error("{kind} {value:?} must be 1 to 128 bytes without control characters")]
    InvalidText { kind: &'static str, value: String },
    #[error("{kind} {value:?} must be 1 to 2048 bytes without control characters")]
    InvalidUri { kind: &'static str, value: String },
}

fn validate_identifier(kind: &'static str, raw: &str) -> Result<String, IdentifierError> {
    let mut chars = raw.chars();
    let valid_first = matches!(chars.next(), Some('a'..='z'));
    let valid_rest = chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'));
    if valid_first && valid_rest && raw.len() <= 64 {
        return Ok(raw.to_owned());
    }
    Err(IdentifierError::Invalid {
        kind,
        value: raw.to_owned(),
    })
}

fn validate_token(kind: &'static str, raw: &str) -> Result<String, IdentifierError> {
    let valid = (1..=64).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        return Ok(raw.to_owned());
    }
    Err(IdentifierError::InvalidToken {
        kind,
        value: raw.to_owned(),
    })
}

fn validate_text(kind: &'static str, raw: &str) -> Result<String, IdentifierError> {
    let valid = (1..=128).contains(&raw.len()) && !raw.chars().any(char::is_control);
    if valid {
        return Ok(raw.to_owned());
    }
    Err(IdentifierError::InvalidText {
        kind,
        value: raw.to_owned(),
    })
}

fn validate_uri(kind: &'static str, raw: &str) -> Result<String, IdentifierError> {
    let valid = (1..=2048).contains(&raw.len()) && !raw.chars().any(char::is_control);
    if valid {
        return Ok(raw.to_owned());
    }
    Err(IdentifierError::InvalidUri {
        kind,
        value: raw.to_owned(),
    })
}

/// A string newtype whose every value passed `$validate` with `$kind`.
macro_rules! validated_string {
    ($(#[$meta:meta])* $name:ident, $kind:literal, $validate:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn parse(raw: impl AsRef<str>) -> Result<Self, IdentifierError> {
                $validate($kind, raw.as_ref()).map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdentifierError;

            fn try_from(raw: String) -> Result<Self, Self::Error> {
                Self::parse(raw)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

validated_string!(
    /// Upstream MCP server name (safe for JS property names and config keys).
    ServerName,
    "server name",
    validate_identifier
);
validated_string!(
    /// One workflow run; minted by the gateway, opaque to everything else.
    RunId,
    "run id",
    validate_token
);
validated_string!(
    /// One effect issued by a run, unique within that run.
    CallId,
    "call id",
    validate_token
);
validated_string!(
    /// A run and every fork descended from it; the scope of effect-key dedup.
    LineageId,
    "lineage id",
    validate_token
);
validated_string!(
    /// Tool name as the upstream lists it.
    ToolName,
    "tool name",
    validate_text
);
validated_string!(
    /// Prompt name as the upstream lists it.
    PromptName,
    "prompt name",
    validate_text
);
validated_string!(
    /// Resource URI, passed to the upstream as written.
    ResourceUri,
    "resource uri",
    validate_uri
);
validated_string!(
    /// Name policy gives a directory that `tw.fs` may use.
    RootName,
    "fs root name",
    validate_identifier
);
validated_string!(
    /// Path of a file as the script wrote it. It may still lead out of its root; that is
    /// found when it is resolved.
    FilePath,
    "file path",
    validate_uri
);
validated_string!(
    /// Caller-chosen step label (`tw.call(t, a, { step })`).
    StepLabel,
    "step label",
    validate_text
);
validated_string!(
    /// Name of a vault secret; `tw.secret(name)` and policy `secrets` lists use it.
    SecretName,
    "secret name",
    validate_identifier
);
validated_string!(
    /// What `tw.signal(name)` waits for and `toolweir signal` sends.
    SignalName,
    "signal name",
    validate_token
);
validated_string!(
    /// One signal sent to a run, unique within that run; the same id sent again is the same
    /// signal.
    SignalId,
    "signal id",
    validate_token
);
validated_string!(
    /// Name a script or skill was reviewed under; `tw.run(name)` runs a script by it.
    ScriptName,
    "script name",
    validate_token
);
validated_string!(
    /// The rule that refused a call, such as `policy:deny` or `limit:rate`.
    RuleId,
    "rule id",
    validate_text
);

/// What an effect is addressed to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Tool {
        server: ServerName,
        tool: ToolName,
    },
    Resource {
        server: ServerName,
        uri: ResourceUri,
    },
    Prompt {
        server: ServerName,
        prompt: PromptName,
    },
    /// A file under a root policy grants. A write is told from a read by its arguments.
    Fs {
        root: RootName,
        path: FilePath,
    },
}

impl Target {
    /// The upstream server the effect is sent to; `None` for a file.
    pub fn server(&self) -> Option<&ServerName> {
        match self {
            Self::Tool { server, .. }
            | Self::Resource { server, .. }
            | Self::Prompt { server, .. } => Some(server),
            Self::Fs { .. } => None,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tool { server, tool } => write!(f, "{server}.{tool}"),
            Self::Resource { server, uri } => write!(f, "{server} resource {uri}"),
            Self::Prompt { server, prompt } => write!(f, "{server} prompt {prompt}"),
            Self::Fs { root, path } => write!(f, "file {root}/{path}"),
        }
    }
}

/// Position of an event in its run; dense from 1, assigned by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Seq(u64);

impl Seq {
    pub const FIRST: Self = Self(1);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Wall-clock milliseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WallMs(i64);

impl WallMs {
    pub const fn new(millis: i64) -> Self {
        Self(millis)
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

/// Handle to a payload blob held by the store for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BlobRef(i64);

impl BlobRef {
    pub const fn new(id: i64) -> Self {
        Self(id)
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}
