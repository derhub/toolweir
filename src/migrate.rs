use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use crate::config::{
    CircuitBreakerConfig, RetryPolicy, ToolFilter, ToolweirConfig, UpstreamServerConfig,
    UpstreamTransport,
};
use crate::store::atomic_write;
use crate::types::{AppPaths, ServerName};

#[derive(Debug, Error)]
pub enum MigrateError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid MCP JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unrecognized MCP config shape: expected top-level 'mcpServers' or 'mcp' object")]
    UnsupportedShape,
    #[error("failed to serialize TOML: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("failed to parse existing config.toml: {0}")]
    ExistingConfig(#[from] toml::de::Error),
    #[error("cannot add servers to {path} without rewriting it: {source}")]
    Append {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("failed to write file: {0}")]
    Write(#[from] crate::store::AssetError),
}

#[derive(Debug, Clone)]
pub struct MigrationPlan {
    pub servers: BTreeMap<ServerName, UpstreamServerConfig>,
    pub env_schema_keys: BTreeSet<String>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplySummary {
    pub added_servers: Vec<ServerName>,
    pub skipped_existing: Vec<ServerName>,
    pub added_env_keys: Vec<String>,
}

/// Parses Claude Code / Cursor (`mcpServers`) or OpenCode (`mcp`) JSON into a secret-free
/// `MigrationPlan`, replacing recognised secrets with `${VAR_NAME}` placeholders.
/// A token with no known prefix, flag, key name or URL position is not detected.
pub fn parse_mcp_client_config(raw: &str) -> Result<MigrationPlan, MigrateError> {
    let root: Value = serde_json::from_str(raw)?;
    let obj = root.as_object().ok_or(MigrateError::UnsupportedShape)?;

    let mut servers = BTreeMap::new();
    let mut env_schema_keys = BTreeSet::new();
    let mut skipped = Vec::new();

    if let Some(mcp_servers) = obj.get("mcpServers").and_then(Value::as_object) {
        for (raw_name, spec) in mcp_servers {
            convert_claude_entry(
                raw_name,
                spec,
                &mut servers,
                &mut env_schema_keys,
                &mut skipped,
            );
        }
        return Ok(MigrationPlan {
            servers,
            env_schema_keys,
            skipped,
        });
    }

    if let Some(opencode_mcp) = obj.get("mcp").and_then(Value::as_object) {
        for (raw_name, spec) in opencode_mcp {
            convert_opencode_entry(
                raw_name,
                spec,
                &mut servers,
                &mut env_schema_keys,
                &mut skipped,
            );
        }
        return Ok(MigrationPlan {
            servers,
            env_schema_keys,
            skipped,
        });
    }

    Err(MigrateError::UnsupportedShape)
}

/// Applies `plan` non-destructively to `config.toml` and `.env.schema`. An existing
/// `config.toml` is only appended to, so its comments and unknown keys stay.
pub fn apply_migration(
    paths: &AppPaths,
    plan: &MigrationPlan,
) -> Result<ApplySummary, MigrateError> {
    let cfg_path = paths.config_file();
    let existing = if cfg_path.exists() {
        Some(
            fs::read_to_string(&cfg_path).map_err(|source| MigrateError::Read {
                path: cfg_path.clone(),
                source,
            })?,
        )
    } else {
        None
    };
    let cfg = match &existing {
        Some(raw) => toml::from_str::<ToolweirConfig>(raw)?,
        None => ToolweirConfig::default(),
    };

    let mut added = BTreeMap::new();
    let mut skipped_existing = Vec::new();
    for (name, server_cfg) in &plan.servers {
        if cfg.servers.contains_key(name) {
            skipped_existing.push(name.clone());
            continue;
        }
        added.insert(name.clone(), server_cfg.clone());
    }
    let added_servers = added.keys().cloned().collect();

    match existing {
        None => {
            let mut cfg = cfg;
            cfg.servers.extend(added);
            atomic_write(&cfg_path, toml::to_string_pretty(&cfg)?.as_bytes())?;
        }
        Some(raw) if !added.is_empty() => append_servers(&cfg_path, raw, added)?,
        Some(_) => {}
    }

    let added_env_keys = merge_env_schema(paths, &plan.env_schema_keys)?;
    Ok(ApplySummary {
        added_servers,
        skipped_existing,
        added_env_keys,
    })
}

fn append_servers(
    cfg_path: &Path,
    mut raw: String,
    servers: BTreeMap<ServerName, UpstreamServerConfig>,
) -> Result<(), MigrateError> {
    #[derive(Serialize)]
    struct Servers {
        servers: BTreeMap<ServerName, UpstreamServerConfig>,
    }

    if !raw.is_empty() {
        if !raw.ends_with('\n') {
            raw.push('\n');
        }
        raw.push('\n');
    }
    raw.push_str(&toml::to_string_pretty(&Servers { servers })?);
    // An inline `servers = {...}` table cannot be extended by appending.
    toml::from_str::<ToolweirConfig>(&raw).map_err(|source| MigrateError::Append {
        path: cfg_path.to_path_buf(),
        source,
    })?;
    atomic_write(cfg_path, raw.as_bytes())?;
    Ok(())
}

fn merge_env_schema(
    paths: &AppPaths,
    keys: &BTreeSet<String>,
) -> Result<Vec<String>, MigrateError> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let schema_path = paths.env_schema_file();
    let existing = if schema_path.exists() {
        fs::read_to_string(&schema_path).map_err(|source| MigrateError::Read {
            path: schema_path.clone(),
            source,
        })?
    } else {
        "# toolweir Varlock secret schema\n".to_owned()
    };

    let existing_keys: BTreeSet<String> = existing
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            trimmed.split_once('=').map(|(k, _)| k.trim().to_owned())
        })
        .collect();

    let mut added = Vec::new();
    let mut out = existing;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for key in keys {
        if existing_keys.contains(key) {
            continue;
        }
        out.push_str(&format!("# @sensitive\n{key}=\n"));
        added.push(key.clone());
    }

    if !added.is_empty() {
        atomic_write(&schema_path, out.as_bytes())?;
    }
    Ok(added)
}

fn convert_claude_entry(
    raw_name: &str,
    spec: &Value,
    servers: &mut BTreeMap<ServerName, UpstreamServerConfig>,
    env_keys: &mut BTreeSet<String>,
    skipped: &mut Vec<String>,
) {
    let Some(name) = sanitize_server_name(raw_name) else {
        skipped.push(format!("{raw_name}: invalid server name"));
        return;
    };
    if name.as_str() == "toolweir" {
        skipped.push(format!("{raw_name}: skipped self-reference"));
        return;
    }
    if servers.contains_key(&name) {
        skipped.push(format!(
            "{raw_name}: another server already uses the name '{name}'"
        ));
        return;
    }
    let Some(obj) = spec.as_object() else {
        skipped.push(format!("{raw_name}: expected object"));
        return;
    };

    if let Some(url) = obj.get("url").and_then(Value::as_str) {
        let headers = extract_sanitized_headers(name.as_str(), obj.get("headers"), env_keys);
        let url = scrub_value(name.as_str(), "URL", url, env_keys);
        servers.insert(
            name,
            default_server_cfg(UpstreamTransport::Http { url, headers }),
        );
        return;
    }

    let Some(command) = obj.get("command").and_then(Value::as_str) else {
        skipped.push(format!("{raw_name}: missing 'command' or 'url'"));
        return;
    };
    let command = scrub_arg(name.as_str(), command, env_keys);
    let args = scrub_args(
        name.as_str(),
        &extract_string_array(obj.get("args")),
        env_keys,
    );
    let env = extract_sanitized_env(name.as_str(), obj.get("env"), env_keys);
    servers.insert(
        name,
        default_server_cfg(UpstreamTransport::Stdio { command, args, env }),
    );
}

fn convert_opencode_entry(
    raw_name: &str,
    spec: &Value,
    servers: &mut BTreeMap<ServerName, UpstreamServerConfig>,
    env_keys: &mut BTreeSet<String>,
    skipped: &mut Vec<String>,
) {
    let Some(name) = sanitize_server_name(raw_name) else {
        skipped.push(format!("{raw_name}: invalid server name"));
        return;
    };
    if name.as_str() == "toolweir" {
        skipped.push(format!("{raw_name}: skipped self-reference"));
        return;
    }
    if servers.contains_key(&name) {
        skipped.push(format!(
            "{raw_name}: another server already uses the name '{name}'"
        ));
        return;
    }
    let Some(obj) = spec.as_object() else {
        skipped.push(format!("{raw_name}: expected object"));
        return;
    };

    let kind = obj.get("type").and_then(Value::as_str).unwrap_or("local");
    if kind == "remote" || obj.contains_key("url") {
        let Some(url) = obj.get("url").and_then(Value::as_str) else {
            skipped.push(format!("{raw_name}: remote server missing 'url'"));
            return;
        };
        let headers = extract_sanitized_headers(name.as_str(), obj.get("headers"), env_keys);
        let url = scrub_value(name.as_str(), "URL", url, env_keys);
        servers.insert(
            name,
            default_server_cfg(UpstreamTransport::Http { url, headers }),
        );
        return;
    }

    let cmd_parts = extract_string_array(obj.get("command"));
    let Some((command, args)) = cmd_parts.split_first() else {
        skipped.push(format!("{raw_name}: local server missing 'command' array"));
        return;
    };
    let command = scrub_arg(name.as_str(), command, env_keys);
    let args = scrub_args(name.as_str(), args, env_keys);
    let env = extract_sanitized_env(
        name.as_str(),
        obj.get("environment").or_else(|| obj.get("env")),
        env_keys,
    );
    servers.insert(
        name,
        default_server_cfg(UpstreamTransport::Stdio { command, args, env }),
    );
}

fn default_server_cfg(transport: UpstreamTransport) -> UpstreamServerConfig {
    UpstreamServerConfig {
        transport,
        retry: RetryPolicy::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        tool_filter: ToolFilter::default(),
        required: false,
        lazy: false,
        oauth: None,
        max_calls_per_minute: 0,
    }
}

fn sanitize_server_name(raw: &str) -> Option<ServerName> {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' {
            out.push(lower);
        } else if lower == '-' || lower == '.' || lower == ' ' {
            out.push('_');
        }
    }
    while out.starts_with('_') {
        out.remove(0);
    }
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert_str(0, "mcp_");
    }
    out.truncate(64);
    ServerName::parse(out).ok()
}

fn extract_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_sanitized_env(
    server: &str,
    val: Option<&Value>,
    env_keys: &mut BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(map) = val.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in map {
        let Some(raw) = v.as_str() else {
            continue;
        };
        let secret_key = is_sensitive_key(k)
            && (!raw.contains("${") || (has_literal(raw) && !raw.contains("://")));
        let value = if secret_key {
            new_placeholder(server, k, env_keys)
        } else {
            scrub_value(server, k, raw, env_keys)
        };
        out.insert(k.clone(), value);
    }
    out
}

fn extract_sanitized_headers(
    server: &str,
    val: Option<&Value>,
    env_keys: &mut BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(map) = val.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in map {
        let Some(raw) = v.as_str() else {
            continue;
        };
        if raw.contains("${") && !has_literal(raw) {
            out.insert(k.clone(), raw.to_owned());
            continue;
        }
        let placeholder = new_placeholder(server, k, env_keys);
        if k.eq_ignore_ascii_case("authorization") && raw.starts_with("Bearer ") {
            out.insert(k.clone(), format!("Bearer {placeholder}"));
        } else {
            out.insert(k.clone(), placeholder);
        }
    }
    out
}

const TOKEN_PREFIXES: [&str; 18] = [
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "xapp-",
    "AKIA",
    "AIza",
    "npm_",
    "hf_",
];

/// Adds an unused `{SERVER}_{HINT}` key (`HINT` alone when it already starts with the
/// server name) to `env_keys` and returns its placeholder.
fn new_placeholder(server: &str, hint: &str, env_keys: &mut BTreeSet<String>) -> String {
    let hint = to_env_var_name(hint, server);
    let scope = format!("{}_", server.to_ascii_uppercase());
    let base = if hint.starts_with(&scope) {
        hint
    } else {
        format!("{scope}{hint}")
    };
    let mut var_name = base.clone();
    let mut n = 1;
    while env_keys.contains(&var_name) {
        n += 1;
        var_name = format!("{base}_{n}");
    }
    env_keys.insert(var_name.clone());
    format!("${{{var_name}}}")
}

/// Replaces the whole of `raw` with a placeholder when it embeds a secret.
fn scrub_value(server: &str, hint: &str, raw: &str, env_keys: &mut BTreeSet<String>) -> String {
    if has_secret(raw) {
        new_placeholder(server, hint, env_keys)
    } else {
        raw.to_owned()
    }
}

/// Like `scrub_value`, keeping a `--flag=`, `KEY=` or `Header: ` prefix in place.
fn scrub_arg(server: &str, arg: &str, env_keys: &mut BTreeSet<String>) -> String {
    let Some((prefix, name, value)) = split_assignment(arg) else {
        return scrub_value(server, "ARG", arg, env_keys);
    };
    let named = is_sensitive_name(name);
    if !(named && has_literal(value) || has_secret(value)) {
        return arg.to_owned();
    }
    let (scheme, secret) = ["Bearer ", "Basic ", "token "]
        .iter()
        .find_map(|s| value.strip_prefix(s).map(|rest| (*s, rest)))
        .unwrap_or(("", value));
    if (named || prefix.starts_with('-')) && !secret.contains(char::is_whitespace) {
        format!(
            "{prefix}{scheme}{}",
            new_placeholder(server, name, env_keys)
        )
    } else {
        new_placeholder(server, "ARG", env_keys)
    }
}

fn scrub_args(server: &str, args: &[String], env_keys: &mut BTreeSet<String>) -> Vec<String> {
    let mut secret_flag = None;
    args.iter()
        .map(|arg| match secret_flag.take() {
            Some(flag) if !arg.starts_with('-') && has_literal(arg) => {
                new_placeholder(server, flag, env_keys)
            }
            _ => {
                if arg.starts_with('-') && !arg.contains(['=', ' ']) && is_sensitive_name(arg) {
                    secret_flag = Some(arg.as_str());
                }
                scrub_arg(server, arg, env_keys)
            }
        })
        .collect()
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Splits `NAME=value` or `Name: value` into the prefix, the name and the value.
fn split_assignment(text: &str) -> Option<(&str, &str, &str)> {
    let (name, rest) = text.split_at(text.find(|c| !is_name_char(c))?);
    let value = rest.strip_prefix('=').or_else(|| rest.strip_prefix(": "))?;
    (!name.is_empty()).then(|| (&text[..text.len() - value.len()], name, value))
}

/// `text` without its `${VAR}` placeholders.
fn literal_part(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let name_len = after.find('}').filter(|&end| {
            end > 0
                && after[..end]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        match name_len {
            Some(end) => {
                out.push_str(&rest[..start]);
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[..start + 2]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// True when `value` holds more than placeholders and an auth scheme word.
fn has_literal(value: &str) -> bool {
    !matches!(
        literal_part(value).trim(),
        "" | "Bearer" | "Basic" | "token"
    )
}

fn has_secret(text: &str) -> bool {
    let literal = literal_part(text);
    url_has_credentials(&literal)
        || has_sensitive_assignment(&literal)
        || has_known_token(&literal)
        || literal
            .strip_prefix("Bearer ")
            .is_some_and(|token| !token.trim().is_empty())
}

fn url_has_credentials(text: &str) -> bool {
    text.match_indices("://").any(|(at, sep)| {
        let scheme = text[..at]
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '+'))
            .next()
            .unwrap_or_default();
        let rest = text[at + sep.len()..]
            .split(char::is_whitespace)
            .next()
            .unwrap_or_default();
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        match authority.rsplit_once('@') {
            Some((userinfo, _)) => match userinfo.split_once(':') {
                Some((_, password)) => !password.is_empty(),
                // A bare HTTP userinfo is a token; elsewhere it is a username.
                None => scheme.contains("http") && !userinfo.is_empty(),
            },
            // An unencoded `/`, `?` or `#` in a password ends the authority early.
            None => {
                rest.contains('@')
                    && authority
                        .split_once(':')
                        .is_some_and(|(_, port)| port.bytes().any(|b| !b.is_ascii_digit()))
            }
        }
    })
}

/// Finds `password=x`, `?token=x`, `"secret": "x"` and `Api-Key: x` anywhere in `text`.
fn has_sensitive_assignment(text: &str) -> bool {
    text.match_indices(['=', ':']).any(|(at, sep)| {
        let tail = &text[at + 1..];
        if sep == ":" && !tail.starts_with([' ', '"', '\'']) {
            return false;
        }
        let name = text[..at]
            .trim_end_matches(['"', '\''])
            .rsplit(|c| !is_name_char(c))
            .next()
            .unwrap_or_default();
        let value = tail.trim_start_matches([' ', '"', '\'']);
        is_sensitive_name(name) && !value.starts_with([';', '&', ',']) && has_literal(value)
    })
}

fn has_known_token(text: &str) -> bool {
    text.split(|c| !is_name_char(c)).any(|word| {
        word.starts_with("eyJ") && word.matches('.').count() == 2
            || TOKEN_PREFIXES.iter().any(|prefix| {
                word.strip_prefix(prefix).is_some_and(|rest| {
                    rest.len() >= 12 && rest.contains(|c: char| c.is_ascii_digit())
                })
            })
    })
}

/// A flag or parameter name whose value is a secret, not a pointer to one.
fn is_sensitive_name(name: &str) -> bool {
    let upper = name
        .trim_start_matches('-')
        .to_ascii_uppercase()
        .replace('-', "_");
    let points_elsewhere = ["FILE", "PATH", "DIR", "TYPE", "URL", "ENDPOINT"]
        .iter()
        .any(|suffix| upper.ends_with(suffix));
    !points_elsewhere && (is_sensitive_key(&upper) || upper.contains("PWD") || upper == "SIG")
}

fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "KEY",
        "PASSWORD",
        "PASS",
        "AUTH",
        "CREDENTIAL",
        "BEARER",
        "COOKIE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn to_env_var_name(key: &str, fallback_prefix: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        format!("{}_SECRET", fallback_prefix.to_ascii_uppercase())
    } else {
        trimmed.to_owned()
    }
}
