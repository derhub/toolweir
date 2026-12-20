pub mod scrubber;
pub mod varlock;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{AppPaths, ServerName};
pub use scrubber::SecretScrubber;
pub use varlock::{
    ResolvedSecrets, interpolate_placeholders, interpolate_template, load_secrets,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse config TOML {path}: {source}")]
    ParseToml {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("failed to execute varlock binary {bin:?}: {source}")]
    VarlockExec { bin: String, source: std::io::Error },
    #[error("varlock load failed (exit {status:?}): {stderr}")]
    VarlockFailed { status: Option<i32>, stderr: String },
    #[error("invalid JSON from varlock load: {source}")]
    VarlockJson { source: serde_json::Error },
    #[error("unexpected JSON shape from varlock load (expected object)")]
    VarlockShape,
    #[error("missing secret ${{{var}}} referenced in {context}")]
    MissingSecret { var: String, context: String },
    #[error("malformed ${{VAR}} placeholder in {context}")]
    MalformedPlaceholder { context: String },
    #[error("varlock mode = \"proxy\" requires varlock.proxy_url to be configured")]
    MissingProxyUrl,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxLimits {
    #[serde(default = "default_loop_iterations")]
    pub max_loop_iterations: u64,
    #[serde(default = "default_recursion_limit")]
    pub max_recursion_limit: usize,
    #[serde(default = "default_stack_size")]
    pub max_stack_size: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_log_bytes")]
    pub max_log_bytes: usize,
}

fn default_loop_iterations() -> u64 {
    100_000
}
fn default_recursion_limit() -> usize {
    128
}
fn default_stack_size() -> usize {
    1024
}
fn default_timeout_ms() -> u64 {
    30_000
}
fn default_max_log_bytes() -> usize {
    65_536
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_loop_iterations: default_loop_iterations(),
            max_recursion_limit: default_recursion_limit(),
            max_stack_size: default_stack_size(),
            timeout_ms: default_timeout_ms(),
            max_log_bytes: default_max_log_bytes(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VarlockMode {
    #[default]
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VarlockConfig {
    #[serde(default = "default_varlock_bin")]
    pub bin: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: VarlockMode,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default = "default_placeholder_prefix")]
    pub placeholder_prefix: String,
}

fn default_varlock_bin() -> String {
    "varlock".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_placeholder_prefix() -> String {
    "__VARLOCK_SECRET_".to_owned()
}

impl Default for VarlockConfig {
    fn default() -> Self {
        Self {
            bin: default_varlock_bin(),
            enabled: true,
            mode: VarlockMode::Direct,
            proxy_url: None,
            placeholder_prefix: default_placeholder_prefix(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "transport", rename_all = "lowercase")]
pub enum UpstreamTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    Http {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamServerConfig {
    #[serde(flatten)]
    pub transport: UpstreamTransport,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolweirConfig {
    #[serde(default)]
    pub sandbox: SandboxLimits,
    #[serde(default)]
    pub varlock: VarlockConfig,
    #[serde(default)]
    pub servers: BTreeMap<ServerName, UpstreamServerConfig>,
}

/// Loads `config.toml` (or defaults if missing), resolves `${VAR}` placeholders via Varlock + env,
/// and builds a `SecretScrubber` covering all sensitive and substituted secret values.
pub fn load_resolved_config(
    paths: &AppPaths,
    env_override: Option<&BTreeMap<String, String>>,
) -> Result<(ToolweirConfig, SecretScrubber), ConfigError> {
    let cfg_path = paths.config_file();
    let raw_cfg = if cfg_path.exists() {
        let text = std::fs::read_to_string(&cfg_path).map_err(|source| ConfigError::ReadFile {
            path: cfg_path.clone(),
            source,
        })?;
        toml::from_str::<ToolweirConfig>(&text).map_err(|source| ConfigError::ParseToml {
            path: cfg_path,
            source,
        })?
    } else {
        ToolweirConfig::default()
    };

    if raw_cfg.varlock.mode == VarlockMode::Proxy {
        return resolve_config_proxy_placeholders(raw_cfg);
    }

    let work_dir = if paths.config_dir.exists() {
        paths.config_dir.as_path()
    } else {
        std::path::Path::new(".")
    };

    let secrets = load_secrets(
        &raw_cfg.varlock.bin,
        work_dir,
        raw_cfg.varlock.enabled,
        env_override,
    )?;

    resolve_config_secrets(raw_cfg, &secrets)
}

pub fn resolve_config_proxy_placeholders(
    mut cfg: ToolweirConfig,
) -> Result<(ToolweirConfig, SecretScrubber), ConfigError> {
    let proxy_url = cfg
        .varlock
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ConfigError::MissingProxyUrl)?
        .to_owned();
    let prefix = cfg.varlock.placeholder_prefix.clone();
    let mut placeholders = Vec::new();

    for (server_name, server_cfg) in &mut cfg.servers {
        match &mut server_cfg.transport {
            UpstreamTransport::Stdio { command, args, env } => {
                let (resolved_cmd, subs) = interpolate_placeholders(
                    command,
                    &prefix,
                    &format!("servers.{server_name}.command"),
                )?;
                *command = resolved_cmd;
                placeholders.extend(subs);

                for (idx, arg) in args.iter_mut().enumerate() {
                    let (resolved_arg, subs) = interpolate_placeholders(
                        arg,
                        &prefix,
                        &format!("servers.{server_name}.args[{idx}]"),
                    )?;
                    *arg = resolved_arg;
                    placeholders.extend(subs);
                }

                for (k, v) in env.iter_mut() {
                    let (resolved_val, subs) = interpolate_placeholders(
                        v,
                        &prefix,
                        &format!("servers.{server_name}.env.{k}"),
                    )?;
                    *v = resolved_val;
                    placeholders.extend(subs);
                }

                env.entry("HTTP_PROXY".to_owned())
                    .or_insert_with(|| proxy_url.clone());
                env.entry("HTTPS_PROXY".to_owned())
                    .or_insert_with(|| proxy_url.clone());
            }
            UpstreamTransport::Http { url, headers } => {
                let (resolved_url, subs) = interpolate_placeholders(
                    url,
                    &prefix,
                    &format!("servers.{server_name}.url"),
                )?;
                *url = resolved_url;
                placeholders.extend(subs);

                for (k, v) in headers.iter_mut() {
                    let (resolved_val, subs) = interpolate_placeholders(
                        v,
                        &prefix,
                        &format!("servers.{server_name}.headers.{k}"),
                    )?;
                    *v = resolved_val;
                    placeholders.extend(subs);
                }
            }
        }
    }

    let scrubber = SecretScrubber::new(placeholders);
    Ok((cfg, scrubber))
}

pub fn resolve_config_secrets(
    mut cfg: ToolweirConfig,
    secrets: &ResolvedSecrets,
) -> Result<(ToolweirConfig, SecretScrubber), ConfigError> {
    let mut secret_values: Vec<String> = secrets
        .sensitive_keys
        .iter()
        .filter_map(|k| secrets.values.get(k).cloned())
        .collect();

    for (server_name, server_cfg) in &mut cfg.servers {
        match &mut server_cfg.transport {
            UpstreamTransport::Stdio { command, args, env } => {
                let (resolved_cmd, subs) = interpolate_template(
                    command,
                    &secrets.values,
                    &format!("servers.{server_name}.command"),
                )?;
                *command = resolved_cmd;
                secret_values.extend(subs);

                for (idx, arg) in args.iter_mut().enumerate() {
                    let (resolved_arg, subs) = interpolate_template(
                        arg,
                        &secrets.values,
                        &format!("servers.{server_name}.args[{idx}]"),
                    )?;
                    *arg = resolved_arg;
                    secret_values.extend(subs);
                }

                for (k, v) in env.iter_mut() {
                    let (resolved_val, subs) = interpolate_template(
                        v,
                        &secrets.values,
                        &format!("servers.{server_name}.env.{k}"),
                    )?;
                    *v = resolved_val;
                    secret_values.extend(subs);
                }
            }
            UpstreamTransport::Http { url, headers } => {
                let (resolved_url, subs) = interpolate_template(
                    url,
                    &secrets.values,
                    &format!("servers.{server_name}.url"),
                )?;
                *url = resolved_url;
                secret_values.extend(subs);

                for (k, v) in headers.iter_mut() {
                    let (resolved_val, subs) = interpolate_template(
                        v,
                        &secrets.values,
                        &format!("servers.{server_name}.headers.{k}"),
                    )?;
                    *v = resolved_val;
                    secret_values.extend(subs);
                }
            }
        }
    }

    let scrubber = SecretScrubber::new(secret_values);
    Ok((cfg, scrubber))
}
