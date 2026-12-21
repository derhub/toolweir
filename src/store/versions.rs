use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::assets::{AssetError, atomic_write};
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

fn next_version_id(dir: &Path) -> Result<String, AssetError> {
    let mut max_num = 0u32;
    if dir.exists() {
        let entries = fs::read_dir(dir).map_err(|source| AssetError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        for entry in entries.flatten() {
            if let Some(num) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix('v'))
                .and_then(|s| s.parse::<u32>().ok())
            {
                max_num = max_num.max(num);
            }
        }
    }
    Ok(format!("v{:04}", max_num + 1))
}

/// Snapshots an existing active script (`<name>.toml` + `<name>.js`) before overwriting.
/// Returns `Ok(None)` if no active script exists yet.
pub fn snapshot_script(paths: &AppPaths, name: &AssetName) -> Result<Option<String>, AssetError> {
    let toml_path = paths.scripts_dir().join(format!("{name}.toml"));
    let js_path = paths.scripts_dir().join(format!("{name}.js"));
    if !toml_path.exists() && !js_path.exists() {
        return Ok(None);
    }
    let dir = asset_versions_dir(paths, AssetKind::Script, name);
    let ver = next_version_id(&dir)?;
    let target_dir = dir.join(&ver);

    if toml_path.exists() {
        let bytes = fs::read(&toml_path).map_err(|source| AssetError::Io {
            path: toml_path,
            source,
        })?;
        atomic_write(&target_dir.join(format!("{name}.toml")), &bytes)?;
    }
    if js_path.exists() {
        let bytes = fs::read(&js_path).map_err(|source| AssetError::Io {
            path: js_path,
            source,
        })?;
        atomic_write(&target_dir.join(format!("{name}.js")), &bytes)?;
    }
    Ok(Some(ver))
}

/// Snapshots an existing active skill (`<name>.md`) before overwriting.
/// Returns `Ok(None)` if no active skill exists yet.
pub fn snapshot_skill(paths: &AppPaths, name: &AssetName) -> Result<Option<String>, AssetError> {
    let md_path = paths.skills_dir().join(format!("{name}.md"));
    if !md_path.exists() {
        return Ok(None);
    }
    let dir = asset_versions_dir(paths, AssetKind::Skill, name);
    let ver = next_version_id(&dir)?;
    let target_dir = dir.join(&ver);

    let bytes = fs::read(&md_path).map_err(|source| AssetError::Io {
        path: md_path,
        source,
    })?;
    atomic_write(&target_dir.join(format!("{name}.md")), &bytes)?;
    Ok(Some(ver))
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
    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with('v')
        {
            versions.push(name.to_owned());
        }
    }
    versions.sort_by(|a, b| b.cmp(a));
    Ok(versions)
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
        (true, true) => Err(AssetError::Io {
            path: paths.versions_dir(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("both script and skill versions exist for '{name}'; specify --kind"),
            ),
        }),
    }
}

/// Restores `version` (or the latest snapshot if `None`) into active storage, first
/// snapshotting the current active asset so rollback itself is reversible.
pub fn rollback_asset(
    paths: &AppPaths,
    kind: AssetKind,
    name: &AssetName,
    version: Option<&str>,
) -> Result<RollbackResult, AssetError> {
    let versions = list_versions(paths, kind, name)?;
    let chosen = match version {
        Some(v) => {
            if !versions.iter().any(|item| item == v) {
                return Err(AssetError::Io {
                    path: asset_versions_dir(paths, kind, name).join(v),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("version '{v}' not found for {} '{name}'", kind.dir_name()),
                    ),
                });
            }
            v.to_owned()
        }
        None => versions.into_iter().next().ok_or_else(|| AssetError::Io {
            path: asset_versions_dir(paths, kind, name),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no saved versions found for {} '{name}'", kind.dir_name()),
            ),
        })?,
    };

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
    let versions = list_versions(paths, kind, name)?;
    let chosen = match version {
        Some(v) => v.to_owned(),
        None => versions.into_iter().next().ok_or_else(|| AssetError::Io {
            path: asset_versions_dir(paths, kind, name),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no saved versions found for {} '{name}'", kind.dir_name()),
            ),
        })?,
    };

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
