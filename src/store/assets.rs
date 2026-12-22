use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::clock;
use crate::config::trust::{ProjectFiles, TrustError, load_approved_project};
use crate::store::versions::{snapshot_script, snapshot_skill};
use crate::types::{AppPaths, AssetName, IdentifierError, ServerName};

#[derive(Debug, Error)]
pub enum AssetError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid TOML in {path}: {source}")]
    Toml {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("invalid JSON in {path}: {source}")]
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("invalid frontmatter in skill {path}: {reason}")]
    SkillFrontmatter { path: PathBuf, reason: String },
    #[error(
        "I/O error on {path}: both script and skill versions exist for '{name}'; specify --kind"
    )]
    AmbiguousVersionKind { path: PathBuf, name: AssetName },
    #[error("I/O error on {path}: version '{version}' not found for {kind} '{name}'")]
    VersionNotFound {
        path: PathBuf,
        kind: &'static str,
        name: AssetName,
        version: String,
    },
    #[error("I/O error on {path}: no saved versions found for {kind} '{name}'")]
    NoVersions {
        path: PathBuf,
        kind: &'static str,
        name: AssetName,
    },
    #[error(transparent)]
    InvalidIdentifier(#[from] IdentifierError),
    #[error(transparent)]
    Trust(#[from] TrustError),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputParamSpec {
    #[serde(rename = "type", default = "default_any_type")]
    pub param_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: String,
}

fn default_any_type() -> String {
    "any".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScriptManifest {
    pub name: AssetName,
    pub description: String,
    #[serde(default)]
    pub requires_mcp: Vec<ServerName>,
    #[serde(default)]
    pub inputs: BTreeMap<String, InputParamSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptAsset {
    pub manifest: ScriptManifest,
    pub code: String,
    pub origin: ScriptOrigin,
}

/// Where a loaded script came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptOrigin {
    /// `scripts/`; its hash is recorded on write and checked by integrity verification.
    Global,
    /// Project `.toolweir/scripts/`, loaded from the bytes approved by `toolweir allow`.
    Project,
}

impl ScriptAsset {
    /// Renders a compact TypeScript-style callable signature for FTS5 search results.
    pub fn compact_signature(&self) -> String {
        let params: Vec<String> = self
            .manifest
            .inputs
            .iter()
            .map(|(k, spec)| {
                let opt = if spec.required { "" } else { "?" };
                format!("{k}{opt}: {}", spec.param_type)
            })
            .collect();
        format!("scripts.{}({{{}}})", self.manifest.name, params.join(", "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillAsset {
    pub name: AssetName,
    pub description: String,
    pub requires_mcp: Vec<ServerName>,
    pub body: String,
}

/// Writes `content` atomically and durably: a synced sibling temp file is renamed into
/// place and the directory is synced.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<(), AssetError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| AssetError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("asset");
    let nonce = clock::unix_nanos();
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.tmp.{}.{nonce}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let written = fs::File::create(&tmp_path).and_then(|mut file| {
        file.write_all(content)?;
        file.sync_all()
    });
    written
        .map_err(|source| AssetError::Io {
            path: tmp_path.clone(),
            source,
        })
        .and_then(|()| {
            fs::rename(&tmp_path, path).map_err(|source| AssetError::Io {
                path: path.to_path_buf(),
                source,
            })
        })
        .inspect_err(|_| {
            // Cleanup only: the write error is what the caller needs, so a failure
            // to remove the temporary file is deliberately dropped.
            let _ = fs::remove_file(&tmp_path);
        })?;
    sync_parent_dir(path)
}

/// Makes a rename into `path`'s directory survive a crash.
fn sync_parent_dir(path: &Path) -> Result<(), AssetError> {
    if !cfg!(unix) {
        return Ok(());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|source| AssetError::Io {
            path: parent.to_path_buf(),
            source,
        })
}

/// Holds an exclusive lock on `path`, across processes, until the file is dropped.
pub(crate) fn lock_file(path: &Path) -> Result<fs::File, AssetError> {
    let io_error = |source| AssetError::Io {
        path: path.to_path_buf(),
        source,
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_error)?;
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(io_error)?;
    file.lock().map_err(io_error)?;
    Ok(file)
}

/// Loads all operator-approved scripts from global `scripts/` and, once approved with
/// `toolweir allow`, project `.toolweir/scripts/` (project overrides global on name
/// collision; never loads `staging/`). Unapproved or changed project files fail the load.
pub fn load_active_scripts(paths: &AppPaths) -> Result<Vec<ScriptAsset>, AssetError> {
    let mut by_name: BTreeMap<AssetName, ScriptAsset> = BTreeMap::new();
    load_scripts_from_dir(&paths.scripts_dir(), &mut by_name)?;
    if let Some(project) = load_approved_project(paths)? {
        load_project_scripts(&project, &mut by_name)?;
    }
    Ok(by_name.into_values().collect())
}

fn load_scripts_from_dir(
    dir: &Path,
    out: &mut BTreeMap<AssetName, ScriptAsset>,
) -> Result<(), AssetError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|source| AssetError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| AssetError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let toml_text = fs::read_to_string(&path).map_err(|source| AssetError::Io {
            path: path.clone(),
            source,
        })?;
        let manifest = parse_script_manifest(&path, &toml_text)?;
        let js_path = path.with_extension("js");
        let code = fs::read_to_string(&js_path).map_err(|source| AssetError::Io {
            path: js_path,
            source,
        })?;
        out.insert(
            manifest.name.clone(),
            ScriptAsset {
                manifest,
                code,
                origin: ScriptOrigin::Global,
            },
        );
    }
    Ok(())
}

/// Loads scripts from the approved project bytes, never re-reading the files.
fn load_project_scripts(
    project: &ProjectFiles,
    out: &mut BTreeMap<AssetName, ScriptAsset>,
) -> Result<(), AssetError> {
    let by_path: BTreeMap<&Path, &str> = project
        .scripts
        .iter()
        .map(|f| (f.path.as_path(), f.text.as_str()))
        .collect();
    for (path, toml_text) in &by_path {
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let manifest = parse_script_manifest(path, toml_text)?;
        let js_path = path.with_extension("js");
        let Some(code) = by_path.get(js_path.as_path()) else {
            return Err(AssetError::Io {
                path: js_path,
                source: std::io::ErrorKind::NotFound.into(),
            });
        };
        let code = (*code).to_owned();
        out.insert(
            manifest.name.clone(),
            ScriptAsset {
                manifest,
                code,
                origin: ScriptOrigin::Project,
            },
        );
    }
    Ok(())
}

fn parse_script_manifest(path: &Path, toml_text: &str) -> Result<ScriptManifest, AssetError> {
    toml::from_str(toml_text).map_err(|source| AssetError::Toml {
        path: path.to_path_buf(),
        source,
    })
}

/// Loads all operator-approved skills from global `skills/` and, once approved with
/// `toolweir allow`, project `.toolweir/skills/` (project overrides global on name
/// collision; never loads `staging/`). Unapproved or changed project files fail the load.
pub fn load_active_skills(paths: &AppPaths) -> Result<Vec<SkillAsset>, AssetError> {
    let mut by_name: BTreeMap<AssetName, SkillAsset> = BTreeMap::new();
    load_skills_from_dir(&paths.skills_dir(), &mut by_name)?;
    if let Some(project) = load_approved_project(paths)? {
        for file in &project.skills {
            let skill = parse_skill_markdown(&file.path, &file.text)?;
            by_name.insert(skill.name.clone(), skill);
        }
    }
    Ok(by_name.into_values().collect())
}

fn load_skills_from_dir(
    dir: &Path,
    out: &mut BTreeMap<AssetName, SkillAsset>,
) -> Result<(), AssetError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|source| AssetError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| AssetError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let raw = fs::read_to_string(&path).map_err(|source| AssetError::Io {
            path: path.clone(),
            source,
        })?;
        let skill = parse_skill_markdown(&path, &raw)?;
        out.insert(skill.name.clone(), skill);
    }
    Ok(())
}

pub fn parse_skill_markdown(path: &Path, raw: &str) -> Result<SkillAsset, AssetError> {
    let trimmed = raw.trim_start();
    let rest = trimmed
        .strip_prefix("---")
        .ok_or_else(|| AssetError::SkillFrontmatter {
            path: path.to_path_buf(),
            reason: "missing opening --- frontmatter delimiter".to_owned(),
        })?;
    let Some(end_idx) = rest.find("\n---") else {
        return Err(AssetError::SkillFrontmatter {
            path: path.to_path_buf(),
            reason: "missing closing --- frontmatter delimiter".to_owned(),
        });
    };
    let fm_block = &rest[..end_idx];
    let body = rest[end_idx + 4..].trim().to_owned();

    let mut name_raw: Option<String> = None;
    let mut description = String::new();
    let mut requires_mcp = Vec::new();

    for line in fm_block.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let quoted = val.trim();
        let val = quoted.trim_matches('"').trim_matches('\'');
        match key.trim() {
            "name" => name_raw = Some(val.to_owned()),
            // Rendered descriptions are JSON strings; hand-written ones may not be.
            "description" => {
                description = serde_json::from_str(quoted).unwrap_or_else(|_| val.to_owned());
            }
            "requires_mcp" => requires_mcp.extend(parse_requires_mcp_list(val)?),
            _ => {}
        }
    }

    let fallback_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    let name = AssetName::parse(name_raw.unwrap_or(fallback_stem))?;

    Ok(SkillAsset {
        name,
        description,
        requires_mcp,
        body,
    })
}

fn parse_requires_mcp_list(val: &str) -> Result<Vec<ServerName>, AssetError> {
    let inner = val.trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(|item| item.trim().trim_matches('"').trim_matches('\''))
        .filter(|item| !item.is_empty())
        .map(|item| ServerName::parse(item).map_err(AssetError::from))
        .collect()
}

pub fn render_skill_markdown(skill: &SkillAsset) -> String {
    let reqs: Vec<String> = skill
        .requires_mcp
        .iter()
        .map(|s| format!("\"{}\"", s.as_str()))
        .collect();
    let req_line = if reqs.is_empty() {
        String::new()
    } else {
        format!("requires_mcp: [{}]\n", reqs.join(", "))
    };
    // A JSON string is a double-quoted YAML scalar that cannot span lines.
    let description = serde_json::Value::from(skill.description.as_str());
    format!(
        "---\nname: {}\ndescription: {}\n{}---\n\n{}\n",
        skill.name,
        description,
        req_line,
        skill.body.trim()
    )
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        // Writing to a `String` cannot fail.
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn script_hashes_file(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("script_hashes.json")
}

fn read_script_hashes(path: &Path) -> Result<BTreeMap<String, String>, AssetError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => {
            return Err(AssetError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    serde_json::from_str(&raw).map_err(|source| AssetError::Json {
        path: path.to_path_buf(),
        source,
    })
}

/// The recorded approved digest of `name`, if any.
pub(crate) fn script_hash(
    paths: &AppPaths,
    name: &AssetName,
) -> Result<Option<String>, AssetError> {
    Ok(read_script_hashes(&script_hashes_file(paths))?.remove(name.as_str()))
}

/// Sets or, with `None`, removes the recorded digest of `name`, leaving other entries.
pub(crate) fn set_script_hash(
    paths: &AppPaths,
    name: &AssetName,
    digest: Option<String>,
) -> Result<(), AssetError> {
    let path = script_hashes_file(paths);
    let _lock = lock_file(&path.with_extension("json.lock"))?;
    let mut map = read_script_hashes(&path)?;
    match digest {
        Some(digest) => {
            map.insert(name.to_string(), digest);
        }
        None => {
            if map.remove(name.as_str()).is_none() {
                return Ok(());
            }
        }
    }
    let bytes = serde_json::to_vec_pretty(&map).map_err(|source| AssetError::Json {
        path: path.clone(),
        source,
    })?;
    atomic_write(&path, &bytes)
}

/// Records the approved SHA-256 digest of a script's JS source in `data_dir/script_hashes.json`.
pub fn record_script_hash(
    paths: &AppPaths,
    name: &AssetName,
    code: &str,
) -> Result<(), AssetError> {
    set_script_hash(paths, name, Some(sha256_hex(code.as_bytes())))
}

/// Installs a global script: snapshots the active version, writes `<name>.toml` and
/// `<name>.js`, and records the JS hash. Returns the written `[toml, js]` paths.
/// The caller reindexes.
pub fn put_script(
    paths: &AppPaths,
    manifest_toml: &str,
    code: &str,
) -> Result<[PathBuf; 2], AssetError> {
    let dir = paths.scripts_dir();
    let name = parse_script_manifest(&dir, manifest_toml)?.name;
    let toml_path = dir.join(format!("{name}.toml"));
    let js_path = dir.join(format!("{name}.js"));
    snapshot_script(paths, &name)?;
    atomic_write(&toml_path, manifest_toml.as_bytes())?;
    atomic_write(&js_path, code.as_bytes())?;
    record_script_hash(paths, &name, code)?;
    Ok([toml_path, js_path])
}

/// Installs a global skill: snapshots the active version and writes `<name>.md`.
/// Returns the written path. The caller reindexes.
pub fn put_skill(
    paths: &AppPaths,
    name: &AssetName,
    markdown: &str,
) -> Result<PathBuf, AssetError> {
    let md_path = paths.skills_dir().join(format!("{name}.md"));
    snapshot_skill(paths, name)?;
    atomic_write(&md_path, markdown.as_bytes())?;
    Ok(md_path)
}

/// Why a script did not pass [`verify_script_hash`].
#[derive(Debug, Error)]
pub enum ScriptIntegrityError {
    #[error("script '{0}' has no recorded integrity hash (re-promote or import it)")]
    NoManifest(AssetName),
    #[error("failed to read script integrity manifest: {0}")]
    Read(#[source] std::io::Error),
    #[error("invalid script integrity manifest JSON: {0}")]
    Json(#[source] serde_json::Error),
    #[error("script '{0}' is not recorded in script integrity manifest")]
    NotRecorded(AssetName),
    #[error("script '{name}' failed integrity check (expected sha256 {expected}, got {actual})")]
    Mismatch {
        name: AssetName,
        expected: String,
        actual: String,
    },
}

/// Verifies a script's JS source against the recorded approved SHA-256 digest.
pub fn verify_script_hash(
    paths: &AppPaths,
    name: &AssetName,
    code: &str,
) -> Result<(), ScriptIntegrityError> {
    let path = script_hashes_file(paths);
    if !path.exists() {
        return Err(ScriptIntegrityError::NoManifest(name.clone()));
    }
    let raw = fs::read_to_string(&path).map_err(ScriptIntegrityError::Read)?;
    let mut map: BTreeMap<String, String> =
        serde_json::from_str(&raw).map_err(ScriptIntegrityError::Json)?;
    let Some(expected) = map.remove(name.as_str()) else {
        return Err(ScriptIntegrityError::NotRecorded(name.clone()));
    };
    let actual = sha256_hex(code.as_bytes());
    if actual != expected {
        return Err(ScriptIntegrityError::Mismatch {
            name: name.clone(),
            expected,
            actual,
        });
    }
    Ok(())
}
