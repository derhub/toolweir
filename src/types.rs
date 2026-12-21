use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Error returned when an identifier fails validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdentifierError {
    #[error("{kind} {value:?} must match ^[a-z][a-z0-9_]{{0,63}}$")]
    Invalid { kind: &'static str, value: String },
}

fn validate_identifier(kind: &'static str, raw: &str) -> Result<String, IdentifierError> {
    let mut chars = raw.chars();
    let valid_first = matches!(chars.next(), Some('a'..='z'));
    let valid_rest = chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'));
    if valid_first && valid_rest && raw.len() <= 64 {
        Ok(raw.to_owned())
    } else {
        Err(IdentifierError::Invalid {
            kind,
            value: raw.to_owned(),
        })
    }
}

/// Validated upstream MCP server name (safe for JS property names and config keys).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerName(String);

impl ServerName {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, IdentifierError> {
        validate_identifier("server name", raw.as_ref()).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ServerName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServerName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated promoted script or skill name (safe for filenames and `scripts.<name>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetName(String);

impl AssetName {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, IdentifierError> {
        validate_identifier("asset name", raw.as_ref()).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AssetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for AssetName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AssetName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Filesystem layout for Toolweir config, promoted assets, staging, project overlays, and SQLite DB.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub project_dir: Option<PathBuf>,
    pub profile: Option<String>,
}

impl AppPaths {
    pub fn default_system() -> anyhow::Result<Self> {
        let config_dir = dirs::config_dir()
            .ok_or_else(|| anyhow::anyhow!("unable to resolve user config directory"))?
            .join("toolweir");
        let data_dir = dirs::data_local_dir()
            .ok_or_else(|| anyhow::anyhow!("unable to resolve user local data directory"))?
            .join("toolweir");
        Ok(Self {
            config_dir,
            data_dir,
            project_dir: None,
            profile: None,
        })
    }

    pub fn from_root(root: &Path) -> Self {
        Self {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            project_dir: None,
            profile: None,
        }
    }

    pub fn with_project_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.project_dir = dir;
        self
    }

    pub fn with_profile(mut self, profile: Option<String>) -> Self {
        self.profile = profile;
        self
    }

    /// Walks upward from `start` looking for `.toolweir.toml` or a `.toolweir/` directory.
    pub fn discover_project_dir(start: &Path) -> Option<PathBuf> {
        let mut current = Some(start);
        while let Some(dir) = current {
            if dir.join(".toolweir.toml").is_file() || dir.join(".toolweir").is_dir() {
                return Some(dir.to_path_buf());
            }
            current = dir.parent();
        }
        None
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn project_config_file(&self) -> Option<PathBuf> {
        self.project_dir.as_ref().map(|d| d.join(".toolweir.toml"))
    }

    pub fn project_scripts_dir(&self) -> Option<PathBuf> {
        self.project_dir
            .as_ref()
            .map(|d| d.join(".toolweir").join("scripts"))
    }

    pub fn project_skills_dir(&self) -> Option<PathBuf> {
        self.project_dir
            .as_ref()
            .map(|d| d.join(".toolweir").join("skills"))
    }

    pub fn env_schema_file(&self) -> PathBuf {
        self.config_dir.join(".env.schema")
    }

    pub fn scripts_dir(&self) -> PathBuf {
        self.config_dir.join("scripts")
    }

    pub fn skills_dir(&self) -> PathBuf {
        self.config_dir.join("skills")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.config_dir.join("staging")
    }

    pub fn db_file(&self) -> PathBuf {
        self.data_dir.join("toolweir.db")
    }

    pub fn versions_dir(&self) -> PathBuf {
        self.data_dir.join("versions")
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.config_dir)?;
        std::fs::create_dir_all(self.scripts_dir())?;
        std::fs::create_dir_all(self.skills_dir())?;
        std::fs::create_dir_all(self.staging_dir())?;
        std::fs::create_dir_all(&self.data_dir)?;
        Ok(())
    }
}
