//! One-time approval of a project's files: the `.toolweir.toml` overlay and the
//! scripts and skills under `.toolweir/`. An approval binds the canonical project
//! directory to one SHA-256 over every such file, so adding, removing, or editing any
//! of them voids it. Records live under `data_dir/trusted_projects/`, one file per
//! project directory, so approving one project never rewrites another's record.
//!
//! Loaders use the bytes held in [`ProjectFiles`], so the bytes checked are the bytes
//! used.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::{AssetError, atomic_write, sha256_hex};
use crate::types::AppPaths;

const OVERLAY_FILE: &str = ".toolweir.toml";
const SCRIPTS_DIR: &str = ".toolweir/scripts";
const SKILLS_DIR: &str = ".toolweir/skills";

#[derive(Debug, Error)]
pub enum TrustError {
    #[error("project {dir:?} is not approved; review it, then run `toolweir allow` to approve it")]
    NotApproved { dir: PathBuf },
    #[error(
        "project {dir:?} changed since it was approved; review it, then run `toolweir allow` to approve it again"
    )]
    Changed { dir: PathBuf },
    #[error("project file {path:?} is not valid UTF-8")]
    NotUtf8 { path: PathBuf },
    #[error("project file name {path:?} must be UTF-8 without control characters")]
    BadFileName { path: PathBuf },
    #[error("failed to read {path:?}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("invalid project approval record {path:?}: {source}")]
    Record {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("failed to record project approval: {source}")]
    Write { source: Box<AssetError> },
}

/// One project file read once, with the digest shown to the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFile {
    /// Path relative to the project directory, `/`-separated.
    pub rel_path: String,
    pub path: PathBuf,
    pub sha256: String,
    pub text: String,
}

/// Every project file an approval covers, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFiles {
    pub dir: PathBuf,
    /// SHA-256 of the manifest lines `"<file sha256>  <rel_path>\n"` in [`Self::files`] order.
    pub sha256: String,
    pub overlay: Option<ProjectFile>,
    /// `.toolweir/scripts/*.toml` and `*.js`, sorted by path.
    pub scripts: Vec<ProjectFile>,
    /// `.toolweir/skills/*.md`, sorted by path.
    pub skills: Vec<ProjectFile>,
}

impl ProjectFiles {
    /// The overlay first, then scripts, then skills.
    pub fn files(&self) -> impl Iterator<Item = &ProjectFile> {
        self.overlay
            .iter()
            .chain(self.scripts.iter())
            .chain(self.skills.iter())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ApprovalRecord {
    dir: String,
    sha256: String,
}

/// Reads the files an approval covers under `project_dir`. `None` when the project
/// has none of them, so there is nothing to approve.
pub fn read_project(project_dir: &Path) -> Result<Option<ProjectFiles>, TrustError> {
    let dir = match fs::canonicalize(project_dir) {
        Ok(dir) => dir,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(TrustError::Read {
                path: project_dir.to_path_buf(),
                source,
            });
        }
    };
    let overlay_path = dir.join(OVERLAY_FILE);
    let overlay = match fs::read(&overlay_path) {
        Ok(bytes) => Some(project_file(OVERLAY_FILE.to_owned(), overlay_path, bytes)?),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(source) => {
            return Err(TrustError::Read {
                path: overlay_path,
                source,
            });
        }
    };
    let scripts = read_dir_files(&dir, SCRIPTS_DIR, &["toml", "js"])?;
    let skills = read_dir_files(&dir, SKILLS_DIR, &["md"])?;
    if overlay.is_none() && scripts.is_empty() && skills.is_empty() {
        return Ok(None);
    }
    let mut project = ProjectFiles {
        dir,
        sha256: String::new(),
        overlay,
        scripts,
        skills,
    };
    let mut manifest = String::new();
    for file in project.files() {
        // Writing to a `String` cannot fail.
        let _ = writeln!(manifest, "{}  {}", file.sha256, file.rel_path);
    }
    project.sha256 = sha256_hex(manifest.as_bytes());
    Ok(Some(project))
}

/// Reads the project files of `paths.project_dir` and fails unless they were approved
/// exactly as they are now. `None` when there is no project or nothing to approve.
pub fn load_approved_project(paths: &AppPaths) -> Result<Option<ProjectFiles>, TrustError> {
    let Some(project_dir) = &paths.project_dir else {
        return Ok(None);
    };
    let Some(project) = read_project(project_dir)? else {
        return Ok(None);
    };
    ensure_approved(paths, &project)?;
    Ok(Some(project))
}

/// Records `project` as approved for its directory, replacing any earlier approval.
pub fn approve_project(paths: &AppPaths, project: &ProjectFiles) -> Result<(), TrustError> {
    let file = record_file(paths, &project.dir);
    let record = ApprovalRecord {
        dir: project.dir.to_string_lossy().into_owned(),
        sha256: project.sha256.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&record).map_err(|source| TrustError::Record {
        path: file.clone(),
        source,
    })?;
    atomic_write(&file, &bytes).map_err(|source| TrustError::Write {
        source: Box::new(source),
    })
}

/// Fails unless `project` was approved with exactly these files in this directory.
pub fn ensure_approved(paths: &AppPaths, project: &ProjectFiles) -> Result<(), TrustError> {
    let file = record_file(paths, &project.dir);
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(TrustError::NotApproved {
                dir: project.dir.clone(),
            });
        }
        Err(source) => return Err(TrustError::Read { path: file, source }),
    };
    let record: ApprovalRecord =
        serde_json::from_slice(&raw).map_err(|source| TrustError::Record { path: file, source })?;
    if record.sha256 != project.sha256 {
        return Err(TrustError::Changed {
            dir: project.dir.clone(),
        });
    }
    Ok(())
}

/// Reads the files directly in `dir/rel_dir` whose extension is in `extensions`,
/// the same files the asset loaders pick up.
fn read_dir_files(
    dir: &Path,
    rel_dir: &str,
    extensions: &[&str],
) -> Result<Vec<ProjectFile>, TrustError> {
    let abs_dir = dir.join(rel_dir);
    let entries = match fs::read_dir(&abs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(TrustError::Read {
                path: abs_dir,
                source,
            });
        }
    };
    let mut by_name = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|source| TrustError::Read {
            path: abs_dir.clone(),
            source,
        })?;
        let path = entry.path();
        let wanted = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| extensions.contains(&e));
        if !wanted {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .ok()
            .filter(|n| !n.chars().any(char::is_control))
            .ok_or_else(|| TrustError::BadFileName { path: path.clone() })?;
        by_name.insert(name, path);
    }
    by_name
        .into_iter()
        .map(|(name, path)| {
            let bytes = fs::read(&path).map_err(|source| TrustError::Read {
                path: path.clone(),
                source,
            })?;
            project_file(format!("{rel_dir}/{name}"), path, bytes)
        })
        .collect()
}

fn project_file(
    rel_path: String,
    path: PathBuf,
    bytes: Vec<u8>,
) -> Result<ProjectFile, TrustError> {
    let sha256 = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).map_err(|_| TrustError::NotUtf8 { path: path.clone() })?;
    Ok(ProjectFile {
        rel_path,
        path,
        sha256,
        text,
    })
}

fn record_file(paths: &AppPaths, project_dir: &Path) -> PathBuf {
    let key = sha256_hex(project_dir.as_os_str().as_encoded_bytes());
    paths
        .data_dir
        .join("trusted_projects")
        .join(format!("{key}.json"))
}
