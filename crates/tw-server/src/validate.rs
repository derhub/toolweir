//! `toolweir validate`: whether the files toolweir reads are well formed. It opens neither
//! the keychain nor the store, and reaches no server.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};
use serde::Serialize;
use tw_gateway::ServersFile;
use tw_policy::{Policy, ReviewKind};
use tw_sandbox::Sandbox;
use tw_secrets::SecretsFile;

use crate::cli::{Paths, escape_control, read_optional};
use crate::{script, scripts};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Ok,
    Note,
    Fail,
}

#[derive(Serialize)]
struct Check {
    name: String,
    status: Status,
    detail: String,
}

/// What was checked, in order.
#[derive(Default)]
pub(crate) struct Report(Vec<Check>);

impl Report {
    /// Adds a check that passed with the detail in `result`, or failed with its error.
    pub(crate) fn add(&mut self, name: impl Into<String>, result: Result<String>) {
        let (status, detail) = match result {
            Ok(detail) => (Status::Ok, detail),
            Err(err) => (Status::Fail, format!("{err:#}")),
        };
        self.push(name.into(), status, detail);
    }

    /// [`Self::add`] for a check whose value is needed later.
    pub(crate) fn keep<T>(
        &mut self,
        name: &str,
        result: Result<T>,
        detail: fn(&T) -> String,
    ) -> Option<T> {
        match result {
            Ok(value) => {
                self.add(name, Ok(detail(&value)));
                Some(value)
            }
            Err(err) => {
                self.add(name, Err(err));
                None
            }
        }
    }

    pub(crate) fn note(&mut self, name: &str, detail: &str) {
        self.push(name.to_owned(), Status::Note, detail.to_owned());
    }

    fn push(&mut self, name: String, status: Status, detail: String) {
        self.0.push(Check {
            name,
            status,
            detail,
        });
    }

    pub(crate) fn print(&self, as_json: bool) -> Result<ExitCode> {
        let is_ok = self.0.iter().all(|check| check.status != Status::Fail);
        if as_json {
            let report = serde_json::json!({ "ok": is_ok, "checks": self.0 });
            println!("{report:#}");
        } else {
            for check in &self.0 {
                let status = match check.status {
                    Status::Ok => "ok  ",
                    Status::Note => "note",
                    Status::Fail => "fail",
                };
                let line = format!("{status}  {}: {}", check.name, check.detail);
                println!("{}", escape_control(&line));
            }
        }
        Ok(if is_ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }
}

/// The three configuration files.
pub(crate) struct Config {
    pub(crate) servers: ServersFile,
    pub(crate) policy: Policy,
    pub(crate) secrets: SecretsFile,
}

/// Checks each file on its own; the configuration only when all are well formed. A missing
/// file counts as an empty one.
pub(crate) fn check_config(paths: &Paths, report: &mut Report) -> Option<Config> {
    let read = |name: &str| read_optional(&paths.config.join(name));
    let servers = read("servers.toml").and_then(|text| Ok(ServersFile::parse(&text)?));
    let policy = read("policy.toml").and_then(|text| Ok(Policy::parse(&text)?));
    let secrets = read("secrets.toml").and_then(|text| Ok(SecretsFile::parse(&text)?));
    let policy = policy.and_then(|policy| {
        if let Ok(servers) = &servers {
            policy.check_tool_names(servers.servers.keys())?;
        }
        Ok(policy)
    });
    let servers = report.keep("servers.toml", servers, |servers| {
        counted(servers.servers.len(), "server")
    });
    let policy = report.keep("policy.toml", policy, |_| "read".to_owned());
    let secrets = report.keep("secrets.toml", secrets, |_| "read".to_owned());
    Some(Config {
        servers: servers?,
        policy: policy?,
        secrets: secrets?,
    })
}

pub(crate) fn counted(count: usize, what: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {what}{plural}")
}

pub(crate) async fn validate(
    paths: &Paths,
    manifests: &[PathBuf],
    as_json: bool,
) -> Result<ExitCode> {
    let mut report = Report::default();
    check_config(paths, &mut report);
    if !manifests.is_empty() {
        let sandbox = script::sandbox()?;
        for path in manifests {
            let checked = check_manifest(&sandbox, path).await;
            report.add(path.display().to_string(), checked);
        }
    }
    report.print(as_json)
}

async fn check_manifest(sandbox: &Sandbox, path: &Path) -> Result<String> {
    let (manifest, source) = scripts::read(path)?;
    if manifest.kind == ReviewKind::Skill {
        return Ok(format!("skill {}", manifest.name));
    }
    if let Some(error) = sandbox.syntax_error(&source).await? {
        bail!(error);
    }
    Ok(format!("script {}", manifest.name))
}
