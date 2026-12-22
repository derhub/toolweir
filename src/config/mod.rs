pub mod scrubber;
pub mod trust;
pub mod varlock;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{AppPaths, ServerName};
pub use scrubber::SecretScrubber;
pub use varlock::{ResolvedSecrets, interpolate_placeholders, interpolate_template, load_secrets};

/// Environment variable carrying the HTTP bearer token. Child processes Toolweir
/// spawns for other programs (stdio upstreams, varlock) never inherit it.
pub const HTTP_TOKEN_ENV: &str = "TOOLWEIR_HTTP_TOKEN";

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
    #[error("unknown profile {0:?} (not defined under [profiles.*] in config.toml)")]
    UnknownProfile(String),
    #[error(transparent)]
    Trust(#[from] trust::TrustError),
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
    #[serde(default = "default_upstream_timeout_ms")]
    pub upstream_timeout_ms: u64,
    #[serde(default = "default_max_concurrent_calls")]
    pub max_concurrent_calls: usize,
    #[serde(default = "default_max_log_bytes")]
    pub max_log_bytes: usize,
    #[serde(default = "default_max_result_bytes")]
    pub max_result_bytes: usize,
    #[serde(default)]
    pub verify_script_integrity: bool,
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
fn default_upstream_timeout_ms() -> u64 {
    15_000
}
fn default_max_concurrent_calls() -> usize {
    8
}
fn default_max_log_bytes() -> usize {
    65_536
}
fn default_max_result_bytes() -> usize {
    65_536
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_loop_iterations: default_loop_iterations(),
            max_recursion_limit: default_recursion_limit(),
            max_stack_size: default_stack_size(),
            timeout_ms: default_timeout_ms(),
            upstream_timeout_ms: default_upstream_timeout_ms(),
            max_concurrent_calls: default_max_concurrent_calls(),
            max_log_bytes: default_max_log_bytes(),
            max_result_bytes: default_max_result_bytes(),
            verify_script_integrity: false,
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

/// `[sandbox]` as written in a profile or project overlay: only the fields it sets
/// replace the base values.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SandboxOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_loop_iterations: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_recursion_limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stack_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_calls: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_log_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_result_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_script_integrity: Option<bool>,
}

impl SandboxOverride {
    pub fn apply_to(&self, base: &mut SandboxLimits) {
        let o = self;
        base.max_loop_iterations = o.max_loop_iterations.unwrap_or(base.max_loop_iterations);
        base.max_recursion_limit = o.max_recursion_limit.unwrap_or(base.max_recursion_limit);
        base.max_stack_size = o.max_stack_size.unwrap_or(base.max_stack_size);
        base.timeout_ms = o.timeout_ms.unwrap_or(base.timeout_ms);
        base.upstream_timeout_ms = o.upstream_timeout_ms.unwrap_or(base.upstream_timeout_ms);
        base.max_concurrent_calls = o.max_concurrent_calls.unwrap_or(base.max_concurrent_calls);
        base.max_log_bytes = o.max_log_bytes.unwrap_or(base.max_log_bytes);
        base.max_result_bytes = o.max_result_bytes.unwrap_or(base.max_result_bytes);
        base.verify_script_integrity = o
            .verify_script_integrity
            .unwrap_or(base.verify_script_integrity);
    }
}

/// `[varlock]` as written in a project overlay: only the fields it sets replace the
/// base values.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VarlockOverride {
    #[serde(default)]
    pub bin: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<VarlockMode>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub placeholder_prefix: Option<String>,
}

impl VarlockOverride {
    fn apply_to(self, base: &mut VarlockConfig) {
        if let Some(bin) = self.bin {
            base.bin = bin;
        }
        if let Some(enabled) = self.enabled {
            base.enabled = enabled;
        }
        if let Some(mode) = self.mode {
            base.mode = mode;
        }
        if let Some(proxy_url) = self.proxy_url {
            base.proxy_url = Some(proxy_url);
        }
        if let Some(prefix) = self.placeholder_prefix {
            base.placeholder_prefix = prefix;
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetryPolicy {
    #[serde(default)]
    pub max_retries: u32,
    #[serde(default = "default_retry_backoff_ms")]
    pub retry_backoff_ms: u64,
}

fn default_retry_backoff_ms() -> u64 {
    200
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 0,
            retry_backoff_ms: default_retry_backoff_ms(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    #[serde(default)]
    pub circuit_breaker_threshold: u32,
    #[serde(default = "default_circuit_breaker_cooldown_ms")]
    pub circuit_breaker_cooldown_ms: u64,
}

fn default_circuit_breaker_cooldown_ms() -> u64 {
    30_000
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            circuit_breaker_threshold: 0,
            circuit_breaker_cooldown_ms: default_circuit_breaker_cooldown_ms(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolFilter {
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub confirm_tools: Vec<String>,
}

impl ToolFilter {
    pub fn is_allowed(&self, tool_name: &str) -> bool {
        if self
            .deny_tools
            .iter()
            .any(|pat| glob_matches(pat, tool_name))
        {
            return false;
        }
        if self.allow_tools.is_empty() {
            return true;
        }
        self.allow_tools
            .iter()
            .any(|pat| glob_matches(pat, tool_name))
    }

    pub fn requires_confirmation(&self, tool_name: &str) -> bool {
        self.confirm_tools
            .iter()
            .any(|pat| glob_matches(pat, tool_name))
    }
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut remainder = text;
    if let Some(first) = parts.first()
        && !first.is_empty()
    {
        let Some(rest) = remainder.strip_prefix(first) else {
            return false;
        };
        remainder = rest;
    }
    if let Some(last) = parts.last()
        && !last.is_empty()
    {
        let Some(rest) = remainder.strip_suffix(last) else {
            return false;
        };
        remainder = rest;
    }
    for mid in &parts[1..parts.len() - 1] {
        if mid.is_empty() {
            continue;
        }
        let Some(idx) = remainder.find(mid) else {
            return false;
        };
        remainder = &remainder[idx + mid.len()..];
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthConfig {
    pub authorization_url: String,
    pub token_url: String,
    pub client_id: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub redirect_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamServerConfig {
    #[serde(flatten)]
    pub transport: UpstreamTransport,
    #[serde(flatten, default)]
    pub retry: RetryPolicy,
    #[serde(flatten, default)]
    pub circuit_breaker: CircuitBreakerConfig,
    #[serde(flatten, default)]
    pub tool_filter: ToolFilter,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub lazy: bool,
    #[serde(default)]
    pub oauth: Option<OAuthConfig>,
    #[serde(default)]
    pub max_calls_per_minute: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileConfig {
    #[serde(default)]
    pub servers: Vec<ServerName>,
    #[serde(default)]
    pub exclude_servers: Vec<ServerName>,
    #[serde(default)]
    pub sandbox: Option<SandboxOverride>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolweirConfig {
    #[serde(default)]
    pub sandbox: SandboxLimits,
    #[serde(default)]
    pub varlock: VarlockConfig,
    #[serde(default)]
    pub servers: BTreeMap<ServerName, UpstreamServerConfig>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// A project `.toolweir.toml`. Unlike `config.toml`, its `[sandbox]` and `[varlock]`
/// tables override only the fields they set.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct ProjectOverlay {
    #[serde(default)]
    pub sandbox: SandboxOverride,
    #[serde(default)]
    pub varlock: VarlockOverride,
    #[serde(default)]
    pub servers: BTreeMap<ServerName, UpstreamServerConfig>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// Parses overlay text already read by [`trust::read_project`].
pub fn parse_overlay(overlay: &trust::ProjectFile) -> Result<ProjectOverlay, ConfigError> {
    toml::from_str(&overlay.text).map_err(|source| ConfigError::ParseToml {
        path: overlay.path.clone(),
        source,
    })
}

/// Loads `config.toml` (or defaults if missing), merges the project `.toolweir.toml`
/// when present, and applies any active `--profile`. Placeholders stay unresolved.
/// Project files that were never approved with `toolweir allow`, or changed since,
/// fail the whole load.
pub fn load_raw_config(paths: &AppPaths) -> Result<ToolweirConfig, ConfigError> {
    let cfg_path = paths.config_file();
    let mut cfg = if cfg_path.exists() {
        read_toml_config(&cfg_path)?
    } else {
        ToolweirConfig::default()
    };

    let project = trust::load_approved_project(paths)?;
    if let Some(overlay) = project.as_ref().and_then(|p| p.overlay.as_ref()) {
        merge_project_config(&mut cfg, parse_overlay(overlay)?);
    }

    if let Some(profile_name) = paths.profile.as_deref() {
        apply_profile(&mut cfg, profile_name)?;
    }
    Ok(cfg)
}

/// Loads the config as [`load_raw_config`] does, resolves `${VAR}` placeholders via
/// Varlock + env, and builds a `SecretScrubber` covering all sensitive, substituted,
/// and OAuth token values.
pub fn load_resolved_config(
    paths: &AppPaths,
    env_override: Option<&BTreeMap<String, String>>,
) -> Result<(ToolweirConfig, SecretScrubber), ConfigError> {
    let raw_cfg = load_raw_config(paths)?;

    let oauth_tokens = crate::auth::collect_stored_token_secrets(paths);

    if raw_cfg.varlock.mode == VarlockMode::Proxy {
        let (cfg, scrubber) = resolve_config_proxy_placeholders(raw_cfg)?;
        return Ok((cfg, scrubber.with_extra(oauth_tokens)));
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

    let (cfg, scrubber) = resolve_config_secrets(raw_cfg, &secrets)?;
    Ok((cfg, scrubber.with_extra(oauth_tokens)))
}

fn read_toml_config(path: &std::path::Path) -> Result<ToolweirConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str::<ToolweirConfig>(&text).map_err(|source| ConfigError::ParseToml {
        path: path.to_path_buf(),
        source,
    })
}

fn merge_project_config(base: &mut ToolweirConfig, overlay: ProjectOverlay) {
    overlay.sandbox.apply_to(&mut base.sandbox);
    overlay.varlock.apply_to(&mut base.varlock);
    base.servers.extend(overlay.servers);
    base.profiles.extend(overlay.profiles);
}

fn apply_profile(cfg: &mut ToolweirConfig, profile_name: &str) -> Result<(), ConfigError> {
    let profile = cfg
        .profiles
        .get(profile_name)
        .cloned()
        .ok_or_else(|| ConfigError::UnknownProfile(profile_name.to_owned()))?;

    if !profile.servers.is_empty() {
        cfg.servers
            .retain(|name, _| profile.servers.iter().any(|allowed| allowed == name));
    }
    if !profile.exclude_servers.is_empty() {
        cfg.servers
            .retain(|name, _| !profile.exclude_servers.iter().any(|ex| ex == name));
    }
    if let Some(sandbox_override) = &profile.sandbox {
        sandbox_override.apply_to(&mut cfg.sandbox);
    }
    Ok(())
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
        resolve_server_transport(
            server_name,
            &mut server_cfg.transport,
            &mut placeholders,
            |raw, ctx| interpolate_placeholders(raw, &prefix, ctx),
        )?;
        if let UpstreamTransport::Stdio { env, .. } = &mut server_cfg.transport {
            env.entry("HTTP_PROXY".to_owned())
                .or_insert_with(|| proxy_url.clone());
            env.entry("HTTPS_PROXY".to_owned())
                .or_insert_with(|| proxy_url.clone());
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
        resolve_server_transport(
            server_name,
            &mut server_cfg.transport,
            &mut secret_values,
            |raw, ctx| interpolate_template(raw, &secrets.values, ctx),
        )?;
    }

    let scrubber = SecretScrubber::new(secret_values);
    Ok((cfg, scrubber))
}

fn resolve_server_transport<F>(
    server_name: &ServerName,
    transport: &mut UpstreamTransport,
    collected: &mut Vec<String>,
    mut resolve: F,
) -> Result<(), ConfigError>
where
    F: FnMut(&str, &str) -> Result<(String, Vec<String>), ConfigError>,
{
    match transport {
        UpstreamTransport::Stdio { command, args, env } => {
            let (resolved_cmd, subs) = resolve(command, &format!("servers.{server_name}.command"))?;
            *command = resolved_cmd;
            collected.extend(subs);

            for (idx, arg) in args.iter_mut().enumerate() {
                let (resolved_arg, subs) =
                    resolve(arg, &format!("servers.{server_name}.args[{idx}]"))?;
                *arg = resolved_arg;
                collected.extend(subs);
            }

            for (k, v) in env.iter_mut() {
                let (resolved_val, subs) = resolve(v, &format!("servers.{server_name}.env.{k}"))?;
                *v = resolved_val;
                collected.extend(subs);
            }
        }
        UpstreamTransport::Http { url, headers } => {
            let (resolved_url, subs) = resolve(url, &format!("servers.{server_name}.url"))?;
            *url = resolved_url;
            collected.extend(subs);

            for (k, v) in headers.iter_mut() {
                let (resolved_val, subs) =
                    resolve(v, &format!("servers.{server_name}.headers.{k}"))?;
                *v = resolved_val;
                collected.extend(subs);
            }
        }
    }
    Ok(())
}
