use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use super::ConfigError;

/// Resolved environment and secret values loaded from Varlock and/or process env.
#[derive(Debug, Clone, Default)]
pub struct ResolvedSecrets {
    pub values: BTreeMap<String, String>,
    pub sensitive_keys: BTreeSet<String>,
}

/// Loads secrets via `varlock load --format json` (when enabled and available) with process env fallback.
pub fn load_secrets(
    varlock_bin: &str,
    work_dir: &Path,
    varlock_enabled: bool,
    env_override: Option<&BTreeMap<String, String>>,
) -> Result<ResolvedSecrets, ConfigError> {
    let mut resolved = ResolvedSecrets::default();

    // Base layer: process environment (supports `varlock run -- toolweir serve`).
    match env_override {
        Some(map) => {
            for (k, v) in map {
                resolved.values.insert(k.clone(), v.clone());
            }
        }
        None => {
            for (k, v) in std::env::vars() {
                resolved.values.insert(k, v);
            }
        }
    }

    if !varlock_enabled {
        return Ok(resolved);
    }

    let output = match Command::new(varlock_bin)
        .args(["load", "--format", "json"])
        .current_dir(work_dir)
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(
                bin = varlock_bin,
                "varlock binary not found; using process environment"
            );
            return Ok(resolved);
        }
        Err(err) => {
            return Err(ConfigError::VarlockExec {
                bin: varlock_bin.to_owned(),
                source: err,
            });
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(ConfigError::VarlockFailed {
            status: output.status.code(),
            stderr,
        });
    }

    let json: Value =
        serde_json::from_slice(&output.stdout).map_err(|source| ConfigError::VarlockJson {
            source,
        })?;

    parse_varlock_json(&json, &mut resolved)?;
    Ok(resolved)
}

fn parse_varlock_json(json: &Value, out: &mut ResolvedSecrets) -> Result<(), ConfigError> {
    let obj = json.as_object().ok_or(ConfigError::VarlockShape)?;

    // Support both flat `{ "KEY": "value" }` and Varlock structured `{ "env": { "KEY": { "value": "...", "sensitive": true } } }`
    // or `{ "KEY": { "value": "...", "sensitive": true } }`.
    let entries = obj
        .get("env")
        .and_then(Value::as_object)
        .or_else(|| obj.get("config").and_then(Value::as_object))
        .unwrap_or(obj);

    for (key, val) in entries {
        match val {
            Value::String(s) => {
                out.values.insert(key.clone(), s.clone());
                out.sensitive_keys.insert(key.clone());
            }
            Value::Object(item) => {
                if let Some(s) = item.get("value").and_then(Value::as_str) {
                    out.values.insert(key.clone(), s.to_owned());
                    let is_sensitive = item
                        .get("sensitive")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    if is_sensitive {
                        out.sensitive_keys.insert(key.clone());
                    }
                }
            }
            Value::Number(n) => {
                out.values.insert(key.clone(), n.to_string());
            }
            Value::Bool(b) => {
                out.values.insert(key.clone(), b.to_string());
            }
            Value::Null | Value::Array(_) => {}
        }
    }

    Ok(())
}

/// Replaces `${VAR_NAME}` placeholders using `secrets`, returning the resolved string and every substituted value.
pub fn interpolate_template(
    input: &str,
    secrets: &BTreeMap<String, String>,
    context: &str,
) -> Result<(String, Vec<String>), ConfigError> {
    let mut out = String::with_capacity(input.len());
    let mut substituted = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let start = i + 2;
            let Some(rel_end) = input[start..].find('}') else {
                return Err(ConfigError::MalformedPlaceholder {
                    context: context.to_owned(),
                });
            };
            let var_name = &input[start..start + rel_end];
            if var_name.is_empty()
                || !var_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(ConfigError::MalformedPlaceholder {
                    context: context.to_owned(),
                });
            }
            let value = secrets
                .get(var_name)
                .ok_or_else(|| ConfigError::MissingSecret {
                    var: var_name.to_owned(),
                    context: context.to_owned(),
                })?;
            out.push_str(value);
            substituted.push(value.clone());
            i = start + rel_end + 1;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    Ok((out, substituted))
}

/// Replaces `${VAR_NAME}` placeholders with deterministic proxy placeholder tokens
/// (`{prefix}{VAR_NAME}__`) without reading plaintext secrets into process memory.
pub fn interpolate_placeholders(
    input: &str,
    prefix: &str,
    context: &str,
) -> Result<(String, Vec<String>), ConfigError> {
    let mut out = String::with_capacity(input.len());
    let mut placeholders = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let start = i + 2;
            let Some(rel_end) = input[start..].find('}') else {
                return Err(ConfigError::MalformedPlaceholder {
                    context: context.to_owned(),
                });
            };
            let var_name = &input[start..start + rel_end];
            if var_name.is_empty()
                || !var_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(ConfigError::MalformedPlaceholder {
                    context: context.to_owned(),
                });
            }
            let token = format!("{prefix}{var_name}__");
            out.push_str(&token);
            placeholders.push(token);
            i = start + rel_end + 1;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    Ok((out, placeholders))
}
