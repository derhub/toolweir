use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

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
/// `MigrationPlan`, replacing literal tokens with `${VAR_NAME}` placeholders.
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

/// Applies `plan` non-destructively to `config.toml` and `.env.schema`.
pub fn apply_migration(
    paths: &AppPaths,
    plan: &MigrationPlan,
) -> Result<ApplySummary, MigrateError> {
    let cfg_path = paths.config_file();
    let mut cfg = if cfg_path.exists() {
        let raw = fs::read_to_string(&cfg_path).map_err(|source| MigrateError::Read {
            path: cfg_path.clone(),
            source,
        })?;
        toml::from_str::<ToolweirConfig>(&raw)?
    } else {
        ToolweirConfig::default()
    };

    let mut added_servers = Vec::new();
    let mut skipped_existing = Vec::new();
    for (name, server_cfg) in &plan.servers {
        if cfg.servers.contains_key(name) {
            skipped_existing.push(name.clone());
            continue;
        }
        cfg.servers.insert(name.clone(), server_cfg.clone());
        added_servers.push(name.clone());
    }

    if !added_servers.is_empty() || !cfg_path.exists() {
        let rendered = toml::to_string_pretty(&cfg)?;
        atomic_write(&cfg_path, rendered.as_bytes())?;
    }

    let added_env_keys = merge_env_schema(paths, &plan.env_schema_keys)?;
    Ok(ApplySummary {
        added_servers,
        skipped_existing,
        added_env_keys,
    })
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
    let Some(obj) = spec.as_object() else {
        skipped.push(format!("{raw_name}: expected object"));
        return;
    };

    if let Some(url) = obj.get("url").and_then(Value::as_str) {
        let headers = extract_sanitized_headers(name.as_str(), obj.get("headers"), env_keys);
        servers.insert(
            name,
            default_server_cfg(UpstreamTransport::Http {
                url: url.to_owned(),
                headers,
            }),
        );
        return;
    }

    let Some(command) = obj.get("command").and_then(Value::as_str) else {
        skipped.push(format!("{raw_name}: missing 'command' or 'url'"));
        return;
    };
    let args = extract_string_array(obj.get("args"));
    let env = extract_sanitized_env(name.as_str(), obj.get("env"), env_keys);
    servers.insert(
        name,
        default_server_cfg(UpstreamTransport::Stdio {
            command: command.to_owned(),
            args,
            env,
        }),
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
        servers.insert(
            name,
            default_server_cfg(UpstreamTransport::Http {
                url: url.to_owned(),
                headers,
            }),
        );
        return;
    }

    let cmd_parts = extract_string_array(obj.get("command"));
    let Some((command, args)) = cmd_parts.split_first() else {
        skipped.push(format!("{raw_name}: local server missing 'command' array"));
        return;
    };
    let env = extract_sanitized_env(
        name.as_str(),
        obj.get("environment").or_else(|| obj.get("env")),
        env_keys,
    );
    servers.insert(
        name,
        default_server_cfg(UpstreamTransport::Stdio {
            command: command.clone(),
            args: args.to_vec(),
            env,
        }),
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
        if raw.contains("${") {
            out.insert(k.clone(), raw.to_owned());
            continue;
        }
        if is_sensitive_key(k) {
            let var_name = to_env_var_name(k, server);
            env_keys.insert(var_name.clone());
            out.insert(k.clone(), format!("${{{var_name}}}"));
        } else {
            out.insert(k.clone(), raw.to_owned());
        }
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
        if raw.contains("${") {
            out.insert(k.clone(), raw.to_owned());
            continue;
        }
        let var_name = format!(
            "{}_{}",
            server.to_ascii_uppercase(),
            to_env_var_name(k, server)
        );
        env_keys.insert(var_name.clone());
        if k.eq_ignore_ascii_case("authorization") && raw.starts_with("Bearer ") {
            out.insert(k.clone(), format!("Bearer ${{{var_name}}}"));
        } else {
            out.insert(k.clone(), format!("${{{var_name}}}"));
        }
    }
    out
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
