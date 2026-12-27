//! `servers.toml`: one `[servers.<name>]` table per upstream. The stdio subset of the
//! legacy `UpstreamServerConfig`; unknown keys are refused, so a typo never silently
//! drops a limit.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tw_model::ServerName;

use crate::transport::child_env;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid servers file: {0}")]
    Parse(#[from] toml::de::Error),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServersFile {
    #[serde(default)]
    pub servers: BTreeMap<ServerName, ServerConfig>,
}

impl ServersFile {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Stdio,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub transport: Transport,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Extra sends after a `NotSent` (or a Read's `Unknown`); never after a write that
    /// may have reached the server.
    #[serde(default)]
    pub max_retries: u32,
    #[serde(default = "default_retry_backoff_ms")]
    pub retry_backoff_ms: u64,
    /// Consecutive failed calls that open the breaker; 0 disables it. Breaker and rate
    /// state live in one process (persisted in S3).
    #[serde(default)]
    pub circuit_breaker_threshold: u32,
    #[serde(default = "default_circuit_breaker_cooldown_ms")]
    pub circuit_breaker_cooldown_ms: u64,
    /// Sends per sliding minute; 0 disables the limit.
    #[serde(default)]
    pub max_calls_per_minute: u32,
    /// Bounds connect and each `tools/call`; a call past it is `Unknown(Timeout)`.
    #[serde(default = "default_call_timeout_ms")]
    pub call_timeout_ms: u64,
}

impl ServerConfig {
    pub fn call_timeout(&self) -> Duration {
        Duration::from_millis(self.call_timeout_ms)
    }

    /// What selects the program and the account a request reaches: the command, and the
    /// environment and working directory a server started now gets from this process.
    /// Limits and timeouts do not, so changing them leaves it as it was. Files the server
    /// reads are not covered. `None` when the working directory cannot be read. Holds
    /// credentials.
    pub fn identity(&self) -> Option<Value> {
        let Self {
            transport,
            command,
            args,
            env: _,
            max_retries: _,
            retry_backoff_ms: _,
            circuit_breaker_threshold: _,
            circuit_breaker_cooldown_ms: _,
            max_calls_per_minute: _,
            call_timeout_ms: _,
        } = self;
        let transport = match transport {
            Transport::Stdio => "stdio",
        };
        // As bytes: neither a path nor a value has to be UTF-8.
        let env: Vec<_> = child_env(self)
            .iter()
            .map(|(name, value)| {
                [name.as_encoded_bytes(), value.as_encoded_bytes()].map(Value::from)
            })
            .collect();
        let dir = std::env::current_dir().ok()?;
        Some(json!({
            "transport": transport,
            "command": command,
            "args": args,
            "env": env,
            "dir": dir.as_os_str().as_encoded_bytes(),
        }))
    }

    /// Configured values that may be credentials; scrubbed from connect errors.
    pub(crate) fn sensitive_values(&self) -> impl Iterator<Item = &str> {
        self.env.values().map(String::as_str)
    }
}

fn default_retry_backoff_ms() -> u64 {
    200
}

fn default_circuit_breaker_cooldown_ms() -> u64 {
    30_000
}

fn default_call_timeout_ms() -> u64 {
    30_000
}
