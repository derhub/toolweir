//! Varlock as a source of secret values, adapted from the legacy `src/config/varlock.rs`.
//! A secret mapped to a varlock variable resolves from `varlock load --format json`, or
//! in proxy mode to the placeholder `<prefix><VAR>__`, which the varlock proxy swaps
//! for the value on the wire, so tw never holds the plaintext.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde::Deserialize;
use serde_json::Value;
use tw_model::HTTP_TOKEN_ENVS;
use zeroize::Zeroizing;

use crate::vault::{Resolved, SecretValue, VaultError};

/// The `[varlock]` table of `secrets.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarlockSource {
    #[serde(default = "default_bin")]
    pub bin: String,
    /// Working directory `varlock load` runs in (where its `.env.schema` lives).
    pub dir: PathBuf,
    /// Proxy mode: bind the placeholder `<prefix><VAR>__` instead of the value.
    pub proxy_prefix: Option<String>,
}

fn default_bin() -> String {
    "varlock".to_owned()
}

impl VarlockSource {
    pub(crate) fn resolve(&self, var: &str) -> Result<Resolved, VaultError> {
        if let Some(prefix) = &self.proxy_prefix {
            return Ok(Resolved::Placeholder(format!("{prefix}{var}__")));
        }
        self.value_in(&self.load()?, var)
    }

    pub(crate) fn is_proxy(&self) -> bool {
        self.proxy_prefix.is_some()
    }

    /// `var` from a [`Self::load`] output.
    pub(crate) fn value_in(&self, json: &Value, var: &str) -> Result<Resolved, VaultError> {
        let value = find_value(json, var).ok_or_else(|| VaultError::VarlockMissing {
            var: var.to_owned(),
        })?;
        Ok(Resolved::Value(SecretValue::new(value)))
    }

    /// One run of `varlock load --format json`, without the bearer tokens of the HTTP
    /// servers in its environment.
    pub(crate) fn load(&self) -> Result<Value, VaultError> {
        let mut command = Command::new(&self.bin);
        for name in HTTP_TOKEN_ENVS {
            command.env_remove(name);
        }
        // stderr is dropped: it may echo values, and it is no part of the answer.
        let output = command
            .args(["load", "--format", "json"])
            .current_dir(&self.dir)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|err| VaultError::Varlock(format!("{} failed to start: {err}", self.bin)))?;
        let stdout = Zeroizing::new(output.stdout);
        if !output.status.success() {
            return Err(VaultError::Varlock(format!(
                "{} load exited with {}",
                self.bin, output.status
            )));
        }
        serde_json::from_slice(&stdout)
            .map_err(|_| VaultError::Varlock(format!("{} load printed invalid JSON", self.bin)))
    }
}

/// Accepts flat `{ "KEY": "value" }` and Varlock's structured
/// `{ "env": { "KEY": { "value": "..." } } }` (or under `config`).
fn find_value(json: &Value, var: &str) -> Option<String> {
    let object = json.as_object()?;
    let entries = object
        .get("env")
        .and_then(Value::as_object)
        .or_else(|| object.get("config").and_then(Value::as_object))
        .unwrap_or(object);
    match entries.get(var)? {
        Value::String(s) => Some(s.clone()),
        Value::Object(item) => item.get("value").and_then(Value::as_str).map(str::to_owned),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null | Value::Array(_) => None,
    }
}

/// Varlock variable names: ASCII letters, digits, and `_`.
pub(crate) fn valid_var(var: &str) -> bool {
    !var.is_empty() && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn find_value_reads_flat_and_structured_shapes() {
        let flat = json!({"TOKEN": "a1"});
        let structured = json!({"env": {"TOKEN": {"value": "b2", "sensitive": true}}});

        assert_eq!(
            (
                find_value(&flat, "TOKEN"),
                find_value(&structured, "TOKEN"),
                find_value(&flat, "OTHER")
            ),
            (Some("a1".to_owned()), Some("b2".to_owned()), None)
        );
    }

    #[test]
    fn proxy_mode_binds_placeholder_without_running_varlock() {
        let source = VarlockSource {
            bin: "/nonexistent/varlock".to_owned(),
            dir: PathBuf::from("/nonexistent"),
            proxy_prefix: Some("__VL_".to_owned()),
        };

        let got = source.resolve("GITHUB_TOKEN").unwrap();

        assert_eq!(got, Resolved::Placeholder("__VL_GITHUB_TOKEN__".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn load_mode_reads_the_variable_from_varlock_output() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("varlock");
        std::fs::write(
            &bin,
            "#!/bin/sh\necho '{\"env\":{\"GITHUB_TOKEN\":{\"value\":\"ghp-from-varlock\"}}}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let source = VarlockSource {
            bin: bin.to_str().unwrap().to_owned(),
            dir: dir.path().to_path_buf(),
            proxy_prefix: None,
        };

        let got = source.resolve("GITHUB_TOKEN").unwrap();

        assert_eq!(
            got,
            Resolved::Value(SecretValue::new("ghp-from-varlock".to_owned()))
        );
    }
}
