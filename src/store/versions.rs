use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use super::assets::{AssetError, atomic_write, set_script_hash, sha256_hex};
use crate::types::{AppPaths, AssetName};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AssetKind {
    Script,
    Skill,
}

impl AssetKind {
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Script => "scripts",
            Self::Skill => "skills",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "script" | "scripts" => Some(Self::Script),
            "skill" | "skills" => Some(Self::Skill),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackResult {
    pub kind: AssetKind,
    pub name: String,
    pub restored_version: String,
    pub backup_version: Option<String>,
    pub files: Vec<PathBuf>,
}

fn asset_versions_dir(paths: &AppPaths, kind: AssetKind, name: &AssetName) -> PathBuf {
    paths
        .versions_dir()
        .join(kind.dir_name())
        .join(name.as_str())
}

fn version_number(dir_name: &str) -> Option<u32> {
    dir_name.strip_prefix('v')?.parse().ok()
}

fn next_version_id(dir: &Path) -> Result<String, AssetError> {
    let mut max_num = 0u32;
    if dir.exists() {
        let entries = fs::read_dir(dir).map_err(|source| AssetError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| AssetError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
            if let Some(num) = entry.file_name().to_str().and_then(version_number) {
                max_num = max_num.max(num);
            }
        }
    }
    Ok(format!("v{:04}", max_num + 1))
}

/// Writes `files` as a new version under `dir`. The directory is renamed into place, so
/// it appears complete and concurrent writers never share a version.
fn save_version(dir: &Path, files: &[(String, Vec<u8>)]) -> Result<String, AssetError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let staging = dir.join(format!(
        ".staging.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    for (file_name, bytes) in files {
        atomic_write(&staging.join(file_name), bytes)?;
    }
    loop {
        let version = next_version_id(dir)?;
        let target = dir.join(&version);
        match fs::rename(&staging, &target) {
            Ok(()) => return Ok(version),
            Err(_) if target.exists() => continue,
            Err(source) => {
                return Err(AssetError::Io {
                    path: target,
                    source,
                });
            }
        }
    }
}

/// Snapshots an existing active script (`<name>.toml` + `<name>.js`) before overwriting.
/// Returns `Ok(None)` if no active script exists yet.
pub fn snapshot_script(paths: &AppPaths, name: &AssetName) -> Result<Option<String>, AssetError> {
    let toml_path = paths.scripts_dir().join(format!("{name}.toml"));
    let js_path = paths.scripts_dir().join(format!("{name}.js"));
    if !toml_path.exists() && !js_path.exists() {
        return Ok(None);
    }
    let mut files = Vec::new();
    for path in [toml_path, js_path] {
        if !path.exists() {
            continue;
        }
        let bytes = fs::read(&path).map_err(|source| AssetError::Io {
            path: path.clone(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default();
        files.push((format!("{name}.{ext}"), bytes));
    }
    save_version(&asset_versions_dir(paths, AssetKind::Script, name), &files).map(Some)
}

/// Snapshots an existing active skill (`<name>.md`) before overwriting.
/// Returns `Ok(None)` if no active skill exists yet.
pub fn snapshot_skill(paths: &AppPaths, name: &AssetName) -> Result<Option<String>, AssetError> {
    let md_path = paths.skills_dir().join(format!("{name}.md"));
    if !md_path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&md_path).map_err(|source| AssetError::Io {
        path: md_path,
        source,
    })?;
    let dir = asset_versions_dir(paths, AssetKind::Skill, name);
    save_version(&dir, &[(format!("{name}.md"), bytes)]).map(Some)
}

/// Lists saved snapshot version IDs newest-first (e.g. `["v0002", "v0001"]`).
pub fn list_versions(
    paths: &AppPaths,
    kind: AssetKind,
    name: &AssetName,
) -> Result<Vec<String>, AssetError> {
    let dir = asset_versions_dir(paths, kind, name);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut versions = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|source| AssetError::Io { path: dir, source })?;
    for entry in entries {
        let entry = entry.map_err(|source| AssetError::Io {
            path: asset_versions_dir(paths, kind, name),
            source,
        })?;
        if !entry.path().is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && let Some(number) = version_number(name)
        {
            versions.push((number, name.to_owned()));
        }
    }
    versions.sort_by(|a, b| b.cmp(a));
    Ok(versions.into_iter().map(|(_, name)| name).collect())
}

/// Auto-detects whether `name` has saved snapshots as a script or skill.
pub fn detect_versioned_kind(
    paths: &AppPaths,
    name: &AssetName,
) -> Result<Option<AssetKind>, AssetError> {
    let has_script = !list_versions(paths, AssetKind::Script, name)?.is_empty();
    let has_skill = !list_versions(paths, AssetKind::Skill, name)?.is_empty();
    match (has_script, has_skill) {
        (true, false) => Ok(Some(AssetKind::Script)),
        (false, true) => Ok(Some(AssetKind::Skill)),
        (false, false) => Ok(None),
        (true, true) => Err(AssetError::AmbiguousVersionKind {
            path: paths.versions_dir(),
            name: name.clone(),
        }),
    }
}

/// Returns `version` if it is a saved snapshot, or the latest one if `None`.
fn choose_version(
    paths: &AppPaths,
    kind: AssetKind,
    name: &AssetName,
    version: Option<&str>,
) -> Result<String, AssetError> {
    let dir = asset_versions_dir(paths, kind, name);
    let mut versions = list_versions(paths, kind, name)?.into_iter();
    match version {
        Some(v) => versions
            .find(|item| item == v)
            .ok_or_else(|| AssetError::VersionNotFound {
                path: dir.join(v),
                kind: kind.dir_name(),
                name: name.clone(),
                version: v.to_owned(),
            }),
        None => versions.next().ok_or_else(|| AssetError::NoVersions {
            path: dir,
            kind: kind.dir_name(),
            name: name.clone(),
        }),
    }
}

/// Restores `version` (or the latest snapshot if `None`) into active storage, first
/// snapshotting the current active asset so rollback itself is reversible. A restored
/// script JS has its hash recorded.
pub fn rollback_asset(
    paths: &AppPaths,
    kind: AssetKind,
    name: &AssetName,
    version: Option<&str>,
) -> Result<RollbackResult, AssetError> {
    let chosen = choose_version(paths, kind, name, version)?;

    let backup_version = match kind {
        AssetKind::Script => snapshot_script(paths, name)?,
        AssetKind::Skill => snapshot_skill(paths, name)?,
    };

    let snap_dir = asset_versions_dir(paths, kind, name).join(&chosen);
    let mut restored_files = Vec::new();

    match kind {
        AssetKind::Script => {
            for ext in ["toml", "js"] {
                let src = snap_dir.join(format!("{name}.{ext}"));
                if src.exists() {
                    let bytes =
                        fs::read(&src).map_err(|source| AssetError::Io { path: src, source })?;
                    let dst = paths.scripts_dir().join(format!("{name}.{ext}"));
                    atomic_write(&dst, &bytes)?;
                    restored_files.push(dst);
                    if ext == "js" {
                        set_script_hash(paths, name, Some(sha256_hex(&bytes)))?;
                    }
                }
            }
        }
        AssetKind::Skill => {
            let src = snap_dir.join(format!("{name}.md"));
            let bytes = fs::read(&src).map_err(|source| AssetError::Io { path: src, source })?;
            let dst = paths.skills_dir().join(format!("{name}.md"));
            atomic_write(&dst, &bytes)?;
            restored_files.push(dst);
        }
    }

    Ok(RollbackResult {
        kind,
        name: name.to_string(),
        restored_version: chosen,
        backup_version,
        files: restored_files,
    })
}

/// Returns a line diff comparing a saved snapshot against the current active file(s).
pub fn diff_asset(
    paths: &AppPaths,
    kind: AssetKind,
    name: &AssetName,
    version: Option<&str>,
) -> Result<String, AssetError> {
    let chosen = choose_version(paths, kind, name, version)?;

    let snap_dir = asset_versions_dir(paths, kind, name).join(&chosen);
    let pairs: Vec<(String, PathBuf, PathBuf)> = match kind {
        AssetKind::Script => vec![
            (
                format!("{name}.toml"),
                snap_dir.join(format!("{name}.toml")),
                paths.scripts_dir().join(format!("{name}.toml")),
            ),
            (
                format!("{name}.js"),
                snap_dir.join(format!("{name}.js")),
                paths.scripts_dir().join(format!("{name}.js")),
            ),
        ],
        AssetKind::Skill => vec![(
            format!("{name}.md"),
            snap_dir.join(format!("{name}.md")),
            paths.skills_dir().join(format!("{name}.md")),
        )],
    };

    let mut sections = Vec::new();
    for (label, old_path, new_path) in pairs {
        let old_text = if old_path.exists() {
            fs::read_to_string(&old_path).map_err(|source| AssetError::Io {
                path: old_path,
                source,
            })?
        } else {
            String::new()
        };
        let new_text = if new_path.exists() {
            fs::read_to_string(&new_path).map_err(|source| AssetError::Io {
                path: new_path,
                source,
            })?
        } else {
            String::new()
        };
        if old_text == new_text {
            continue;
        }
        sections.push(format_simple_diff(&label, &chosen, &old_text, &new_text));
    }

    if sections.is_empty() {
        return Ok(format!(
            "No differences between {chosen} and active '{name}'."
        ));
    }
    Ok(sections.join("\n"))
}

fn format_simple_diff(label: &str, version: &str, old_text: &str, new_text: &str) -> String {
    let mut lines = vec![
        format!("--- {version}/{label}"),
        format!("+++ active/{label}"),
    ];
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let max_len = old_lines.len().max(new_lines.len());
    for idx in 0..max_len {
        match (old_lines.get(idx), new_lines.get(idx)) {
            (Some(a), Some(b)) if a == b => lines.push(format!(" {a}")),
            (Some(a), Some(b)) => {
                lines.push(format!("-{a}"));
                lines.push(format!("+{b}"));
            }
            (Some(a), None) => lines.push(format!("-{a}")),
            (None, Some(b)) => lines.push(format!("+{b}")),
            (None, None) => {}
        }
    }
    lines.join("\n")
}
