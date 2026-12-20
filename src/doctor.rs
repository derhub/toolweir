use std::collections::BTreeMap;
use std::process::Command;

use serde::Serialize;

use crate::config::{SecretScrubber, ToolweirConfig, VarlockMode, load_resolved_config};
use crate::store::{Store, load_active_scripts, load_active_skills};
use crate::types::AppPaths;
use crate::upstream::UpstreamConnector;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    pub fn format_human(&self) -> String {
        let mut lines = Vec::with_capacity(self.checks.len() + 1);
        for check in &self.checks {
            let tag = match check.status {
                CheckStatus::Ok => "OK  ",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            lines.push(format!("[{tag}] {}: {}", check.name, check.detail));
        }
        lines.push(if self.ok {
            "Summary: healthy".to_owned()
        } else {
            "Summary: one or more checks failed".to_owned()
        });
        lines.join("\n")
    }
}

/// Runs diagnostic checks covering config/secrets, Varlock setup, SQLite + assets,
/// and live upstream MCP server reachability. Never emits resolved secret values.
pub async fn run_doctor(
    paths: &AppPaths,
    connector: &dyn UpstreamConnector,
    env_override: Option<&BTreeMap<String, String>>,
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Config & secret resolution.
    let loaded: Option<(ToolweirConfig, SecretScrubber)> =
        match load_resolved_config(paths, env_override) {
            Ok((cfg, scrubber)) => {
                let source = if paths.config_file().exists() {
                    paths.config_file().display().to_string()
                } else {
                    "defaults (no config.toml)".to_owned()
                };
                checks.push(CheckResult {
                    name: "config".to_owned(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "loaded {source} ({} upstream server(s), {} scrubbed secret(s))",
                        cfg.servers.len(),
                        scrubber.len()
                    ),
                });
                Some((cfg, scrubber))
            }
            Err(err) => {
                checks.push(CheckResult {
                    name: "config".to_owned(),
                    status: CheckStatus::Fail,
                    detail: err.to_string(),
                });
                None
            }
        };

    // 2. Varlock / proxy check.
    if let Some((cfg, _)) = &loaded {
        checks.push(check_varlock(cfg));
    }

    // 3. SQLite FTS5 & active assets.
    checks.push(check_database_and_assets(paths));

    // 4. Upstream MCP server reachability.
    if let Some((cfg, scrubber)) = &loaded {
        checks.push(check_upstreams(cfg, scrubber, connector).await);
    }

    let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport { ok, checks }
}

fn check_varlock(cfg: &ToolweirConfig) -> CheckResult {
    match cfg.varlock.mode {
        VarlockMode::Proxy => {
            let proxy = cfg.varlock.proxy_url.as_deref().unwrap_or("<missing>");
            CheckResult {
                name: "varlock".to_owned(),
                status: CheckStatus::Ok,
                detail: format!("proxy mode configured ({proxy})"),
            }
        }
        VarlockMode::Direct => {
            if !cfg.varlock.enabled {
                return CheckResult {
                    name: "varlock".to_owned(),
                    status: CheckStatus::Ok,
                    detail: "disabled in config (using process environment)".to_owned(),
                };
            }
            match Command::new(&cfg.varlock.bin).arg("--version").output() {
                Ok(out) if out.status.success() => CheckResult {
                    name: "varlock".to_owned(),
                    status: CheckStatus::Ok,
                    detail: format!("binary {:?} available", cfg.varlock.bin),
                },
                Ok(_) | Err(_) => CheckResult {
                    name: "varlock".to_owned(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "binary {:?} not found on PATH; falling back to process environment",
                        cfg.varlock.bin
                    ),
                },
            }
        }
    }
}

fn check_database_and_assets(paths: &AppPaths) -> CheckResult {
    let store = match Store::open(&paths.db_file()) {
        Ok(s) => s,
        Err(err) => {
            return CheckResult {
                name: "store".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("failed to open SQLite database: {err}"),
            };
        }
    };

    let scripts = match load_active_scripts(paths) {
        Ok(s) => s,
        Err(err) => {
            return CheckResult {
                name: "store".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("failed to load active scripts: {err}"),
            };
        }
    };

    let skills = match load_active_skills(paths) {
        Ok(s) => s,
        Err(err) => {
            return CheckResult {
                name: "store".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("failed to load active skills: {err}"),
            };
        }
    };

    if let Err(err) = store.search("healthcheck", 1) {
        return CheckResult {
            name: "store".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("FTS5 query failed: {err}"),
        };
    }

    CheckResult {
        name: "store".to_owned(),
        status: CheckStatus::Ok,
        detail: format!(
            "SQLite FTS5 ready ({} active script(s), {} active skill(s))",
            scripts.len(),
            skills.len()
        ),
    }
}

async fn check_upstreams(
    cfg: &ToolweirConfig,
    scrubber: &SecretScrubber,
    connector: &dyn UpstreamConnector,
) -> CheckResult {
    if cfg.servers.is_empty() {
        return CheckResult {
            name: "upstreams".to_owned(),
            status: CheckStatus::Ok,
            detail: "no upstream servers configured".to_owned(),
        };
    }

    let proxy_url = (cfg.varlock.mode == VarlockMode::Proxy)
        .then_some(cfg.varlock.proxy_url.as_deref())
        .flatten();

    match connector.connect(&cfg.servers, proxy_url).await {
        Ok(pool) => match pool.list_tools().await {
            Ok(tools) => CheckResult {
                name: "upstreams".to_owned(),
                status: CheckStatus::Ok,
                detail: format!(
                    "connected to {} server(s), indexed {} tool(s)",
                    cfg.servers.len(),
                    tools.len()
                ),
            },
            Err(err) => CheckResult {
                name: "upstreams".to_owned(),
                status: CheckStatus::Fail,
                detail: scrubber.scrub_str(&err.to_string()),
            },
        },
        Err(err) => CheckResult {
            name: "upstreams".to_owned(),
            status: CheckStatus::Fail,
            detail: scrubber.scrub_str(&err.to_string()),
        },
    }
}
