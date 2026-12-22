use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use boa_engine::{Context, Script, Source};
use serde::Serialize;

use crate::config::trust::load_approved_project;
use crate::config::{ConfigError, ProjectOverlay, ToolweirConfig, load_raw_config};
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
/// all active `skills/` frontmatter, all `staging/` proposals, and the approved project
/// overlay, scripts, and skills. Unapproved or changed project files are one issue and
/// are not read further.
pub fn validate_workspace(paths: &AppPaths) -> ValidationReport {
    let mut issues = Vec::new();
    let checked_config = validate_config_file(&paths.config_file(), &mut issues);
    let mut checked_scripts = validate_scripts_dir(&paths.scripts_dir(), &mut issues);
    let mut checked_skills = validate_skills_dir(&paths.skills_dir(), &mut issues);
    let checked_staged = validate_staging_dir(&paths.staging_dir(), &mut issues);
    let (project_scripts, project_skills) = validate_project(paths, &mut issues);
    checked_scripts += project_scripts;
    checked_skills += project_skills;
    validate_profile(paths, &mut issues);

    ValidationReport {
        ok: issues.is_empty(),
        checked_config,
        checked_scripts,
        checked_skills,
        checked_staged,
        issues,
    }
}

/// Reports a `--profile` that neither `config.toml` nor the approved overlay defines.
/// Other load failures are already issues of the file that causes them.
fn validate_profile(paths: &AppPaths, issues: &mut Vec<ValidationIssue>) {
    if let Err(ConfigError::UnknownProfile(name)) = load_raw_config(paths) {
        issues.push(ValidationIssue {
            path: paths.config_file().display().to_string(),
            message: format!("unknown profile '{name}'"),
        });
    }
}

/// The body of the async function a script runs as: `code`, then its `run(args)` if it has one.
pub(crate) fn run_entry_body(code: &str) -> String {
    format!("{code}\nif (typeof run === 'function') {{ return await run(args); }}")
}

/// Paths of the entries of `dir`. A missing directory is empty; one that cannot be
/// listed is an issue.
fn list_dir(dir: &Path, issues: &mut Vec<ValidationIssue>) -> Vec<PathBuf> {
    let listed = fs::read_dir(dir).and_then(|entries| {
        entries
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()
    });
    match listed {
        Ok(paths) => paths,
        Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(err) => {
            issues.push(ValidationIssue {
                path: dir.display().to_string(),
                message: format!("failed to read directory: {err}"),
            });
            Vec::new()
        }
    }
}

pub fn check_js_syntax(code: &str) -> Result<(), String> {
    let wrapped = format!("(async (args) => {{\n{}\n}})", run_entry_body(code));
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
    let mut count = 0;
    for path in list_dir(dir, issues) {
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
        let js_path = path.with_extension("js");
        let code = fs::read_to_string(&js_path).map_err(|err| err.to_string());
        validate_script(&path, &raw, code.as_deref().map_err(String::as_str), issues);
    }
    count
}

/// Checks one manifest and its paired JS source (`Err` holds why it is unavailable).
fn validate_script(
    manifest_path: &Path,
    raw: &str,
    code: Result<&str, &str>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Err(err) = toml::from_str::<ScriptManifest>(raw) {
        issues.push(ValidationIssue {
            path: manifest_path.display().to_string(),
            message: format!("invalid script manifest: {err}"),
        });
        return;
    }
    let js_path = manifest_path.with_extension("js");
    let code = match code {
        Ok(c) => c,
        Err(err) => {
            issues.push(ValidationIssue {
                path: js_path.display().to_string(),
                message: format!("missing or unreadable paired JS file: {err}"),
            });
            return;
        }
    };
    if let Err(err) = check_js_syntax(code) {
        issues.push(ValidationIssue {
            path: js_path.display().to_string(),
            message: format!("JavaScript syntax error: {err}"),
        });
    }
}

/// Validates the approved project files from the bytes the approval covers.
/// Returns the number of project scripts and skills checked.
fn validate_project(paths: &AppPaths, issues: &mut Vec<ValidationIssue>) -> (usize, usize) {
    let project = match load_approved_project(paths) {
        Ok(Some(project)) => project,
        Ok(None) => return (0, 0),
        Err(err) => {
            let dir = paths.project_dir.as_deref().unwrap_or(Path::new("."));
            issues.push(ValidationIssue {
                path: dir.display().to_string(),
                message: err.to_string(),
            });
            return (0, 0);
        }
    };
    if let Some(overlay) = &project.overlay
        && let Err(err) = toml::from_str::<ProjectOverlay>(&overlay.text)
    {
        issues.push(ValidationIssue {
            path: overlay.path.display().to_string(),
            message: format!("invalid TOML: {err}"),
        });
    }
    let by_path: BTreeMap<&Path, &str> = project
        .scripts
        .iter()
        .map(|f| (f.path.as_path(), f.text.as_str()))
        .collect();
    let mut scripts = 0;
    for (path, raw) in &by_path {
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        scripts += 1;
        let code = by_path
            .get(path.with_extension("js").as_path())
            .copied()
            .ok_or("not found");
        validate_script(path, raw, code, issues);
    }
    for file in &project.skills {
        if let Err(err) = parse_skill_markdown(&file.path, &file.text) {
            issues.push(ValidationIssue {
                path: file.path.display().to_string(),
                message: err.to_string(),
            });
        }
    }
    (scripts, project.skills.len())
}

fn validate_skills_dir(dir: &Path, issues: &mut Vec<ValidationIssue>) -> usize {
    let mut count = 0;
    for path in list_dir(dir, issues) {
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
    let mut count = 0;
    for path in list_dir(dir, issues) {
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
