use std::fs;
use std::path::Path;

use boa_engine::{Context, Script, Source};
use serde::Serialize;

use crate::config::ToolweirConfig;
use crate::promotion::{ProposalKind, StagedProposal};
use crate::store::{ScriptManifest, parse_skill_markdown};
use crate::types::AppPaths;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationIssue {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationReport {
    pub ok: bool,
    pub checked_config: bool,
    pub checked_scripts: usize,
    pub checked_skills: usize,
    pub checked_staged: usize,
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn format_human(&self) -> String {
        let mut lines = vec![format!(
            "Checked: config={}, scripts={}, skills={}, staged={}",
            if self.checked_config { "yes" } else { "none" },
            self.checked_scripts,
            self.checked_skills,
            self.checked_staged
        )];
        if self.issues.is_empty() {
            lines.push("Result: all files valid".to_owned());
            return lines.join("\n");
        }
        for issue in &self.issues {
            lines.push(format!("[FAIL] {}: {}", issue.path, issue.message));
        }
        lines.push(format!("Result: {} issue(s) found", self.issues.len()));
        lines.join("\n")
    }
}

/// Statically validates `config.toml`, all active `scripts/` (manifest + JS syntax),
/// all active `skills/` frontmatter, and all `staging/` proposals.
pub fn validate_workspace(paths: &AppPaths) -> ValidationReport {
    let mut issues = Vec::new();
    let checked_config = validate_config_file(&paths.config_file(), &mut issues);
    let checked_scripts = validate_scripts_dir(&paths.scripts_dir(), &mut issues);
    let checked_skills = validate_skills_dir(&paths.skills_dir(), &mut issues);
    let checked_staged = validate_staging_dir(&paths.staging_dir(), &mut issues);

    ValidationReport {
        ok: issues.is_empty(),
        checked_config,
        checked_scripts,
        checked_skills,
        checked_staged,
        issues,
    }
}

pub fn check_js_syntax(code: &str) -> Result<(), String> {
    let wrapped = format!(
        "(async (args) => {{\n{code}\nif (typeof run === 'function') {{ return await run(args); }}\n}})"
    );
    let mut ctx = Context::default();
    Script::parse(Source::from_bytes(wrapped.as_bytes()), None, &mut ctx)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn validate_config_file(path: &Path, issues: &mut Vec<ValidationIssue>) -> bool {
    if !path.exists() {
        return false;
    }
    match fs::read_to_string(path) {
        Ok(raw) => {
            if let Err(err) = toml::from_str::<ToolweirConfig>(&raw) {
                issues.push(ValidationIssue {
                    path: path.display().to_string(),
                    message: format!("invalid TOML: {err}"),
                });
            }
        }
        Err(err) => issues.push(ValidationIssue {
            path: path.display().to_string(),
            message: format!("failed to read: {err}"),
        }),
    }
    true
}

fn validate_scripts_dir(dir: &Path, issues: &mut Vec<ValidationIssue>) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        count += 1;
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                issues.push(ValidationIssue {
                    path: path.display().to_string(),
                    message: format!("failed to read manifest: {err}"),
                });
                continue;
            }
        };
        if let Err(err) = toml::from_str::<ScriptManifest>(&raw) {
            issues.push(ValidationIssue {
                path: path.display().to_string(),
                message: format!("invalid script manifest: {err}"),
            });
            continue;
        }
        let js_path = path.with_extension("js");
        let code = match fs::read_to_string(&js_path) {
            Ok(c) => c,
            Err(err) => {
                issues.push(ValidationIssue {
                    path: js_path.display().to_string(),
                    message: format!("missing or unreadable paired JS file: {err}"),
                });
                continue;
            }
        };
        if let Err(err) = check_js_syntax(&code) {
            issues.push(ValidationIssue {
                path: js_path.display().to_string(),
                message: format!("JavaScript syntax error: {err}"),
            });
        }
    }
    count
}

fn validate_skills_dir(dir: &Path, issues: &mut Vec<ValidationIssue>) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        count += 1;
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                issues.push(ValidationIssue {
                    path: path.display().to_string(),
                    message: format!("failed to read skill: {err}"),
                });
                continue;
            }
        };
        if let Err(err) = parse_skill_markdown(&path, &raw) {
            issues.push(ValidationIssue {
                path: path.display().to_string(),
                message: err.to_string(),
            });
        }
    }
    count
}

fn validate_staging_dir(dir: &Path, issues: &mut Vec<ValidationIssue>) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        count += 1;
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                issues.push(ValidationIssue {
                    path: path.display().to_string(),
                    message: format!("failed to read staged proposal: {err}"),
                });
                continue;
            }
        };
        let staged: StagedProposal = match serde_json::from_str(&raw) {
            Ok(s) => s,
            Err(err) => {
                issues.push(ValidationIssue {
                    path: path.display().to_string(),
                    message: format!("invalid staged proposal JSON: {err}"),
                });
                continue;
            }
        };
        if let ProposalKind::Script { code } | ProposalKind::Both { code, .. } =
            &staged.proposal.kind
            && let Err(err) = check_js_syntax(code)
        {
            issues.push(ValidationIssue {
                path: path.display().to_string(),
                message: format!("staged JavaScript syntax error: {err}"),
            });
        }
    }
    count
}
