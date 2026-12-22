pub mod approval;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use approval::{ApprovalGate, NativePromptGate};

use crate::store::assets::script_hashes_file;
use crate::store::{
    AssetError, InputParamSpec, ScriptManifest, SkillAsset, Store, StoreError, atomic_write,
    load_active_scripts, load_active_skills, record_script_hash, render_skill_markdown,
    snapshot_script, snapshot_skill,
};
use crate::types::{AppPaths, AssetName, IdentifierError, ServerName};

#[derive(Debug, Error)]
pub enum PromotionError {
    #[error(transparent)]
    InvalidIdentifier(#[from] IdentifierError),
    #[error("invalid proposal: {0}")]
    InvalidProposal(String),
    #[error("approval gate failed: {0}")]
    GateFailed(String),
    #[error(transparent)]
    Asset(#[from] AssetError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("staged proposal {0} not found")]
    StagedNotFound(AssetName),
    #[error("{cause}; restoring the previous files also failed: {restore}")]
    RollbackFailed {
        cause: Box<PromotionError>,
        restore: AssetError,
    },
    #[error("TOML serialization failed: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ProposalKind {
    Script { code: String },
    Skill { instructions: String },
    Both { code: String, instructions: String },
}

impl ProposalKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Script { .. } => "script",
            Self::Skill { .. } => "skill",
            Self::Both { .. } => "script + skill",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub name: AssetName,
    pub description: String,
    #[serde(default)]
    pub inputs: BTreeMap<String, InputParamSpec>,
    #[serde(default)]
    pub requires_mcp: Vec<ServerName>,
    #[serde(flatten)]
    pub kind: ProposalKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum ApprovalDecision {
    Approved,
    Declined { reason: Option<String> },
    Deferred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedProposal {
    pub proposal: Proposal,
    pub decision: ApprovalDecision,
    pub staged_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum PromotionOutcome {
    Promoted {
        name: AssetName,
        files: Vec<PathBuf>,
    },
    Staged {
        name: AssetName,
        staging_path: PathBuf,
        reason: Option<String>,
    },
}

/// A file path with its previous content; `None` when it did not exist.
type FileBackup = (PathBuf, Option<Vec<u8>>);

/// Validates proposals, enforces the human approval gate, writes atomically, and updates FTS5.
pub struct Promoter {
    paths: AppPaths,
    store: Arc<Store>,
}

impl Promoter {
    pub fn new(paths: AppPaths, store: Arc<Store>) -> Self {
        Self { paths, store }
    }

    pub fn validate(proposal: &Proposal) -> Result<(), PromotionError> {
        if proposal.description.trim().is_empty() {
            return Err(PromotionError::InvalidProposal(
                "description must not be empty".to_owned(),
            ));
        }
        match &proposal.kind {
            ProposalKind::Script { code } => {
                if code.trim().is_empty() {
                    return Err(PromotionError::InvalidProposal(
                        "script proposal requires non-empty code".to_owned(),
                    ));
                }
            }
            ProposalKind::Skill { instructions } => {
                if instructions.trim().is_empty() {
                    return Err(PromotionError::InvalidProposal(
                        "skill proposal requires non-empty instructions".to_owned(),
                    ));
                }
            }
            ProposalKind::Both { code, instructions } => {
                if code.trim().is_empty() || instructions.trim().is_empty() {
                    return Err(PromotionError::InvalidProposal(
                        "both proposal requires non-empty code and instructions".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Runs the human approval gate and either commits atomically to active assets + FTS5
    /// or quarantines the draft under `staging/`.
    pub async fn submit(
        &self,
        proposal: Proposal,
        gate: &dyn ApprovalGate,
    ) -> Result<PromotionOutcome, PromotionError> {
        Self::validate(&proposal)?;

        let decision = gate.request(&proposal).await?;
        match decision {
            ApprovalDecision::Approved => {
                let files = self.commit_active(&proposal)?;
                Ok(PromotionOutcome::Promoted {
                    name: proposal.name,
                    files,
                })
            }
            ApprovalDecision::Declined { reason } => {
                let staging_path = self.write_staged(
                    &proposal,
                    ApprovalDecision::Declined {
                        reason: reason.clone(),
                    },
                )?;
                Ok(PromotionOutcome::Staged {
                    name: proposal.name,
                    staging_path,
                    reason,
                })
            }
            ApprovalDecision::Deferred => {
                let staging_path = self.write_staged(&proposal, ApprovalDecision::Deferred)?;
                Ok(PromotionOutcome::Staged {
                    name: proposal.name,
                    staging_path,
                    reason: Some("deferred for manual review".to_owned()),
                })
            }
        }
    }

    /// Commits an already-approved proposal (used by `submit` on approval and `toolweir review`).
    /// On error the previously active files are restored.
    pub fn commit_active(&self, proposal: &Proposal) -> Result<Vec<PathBuf>, PromotionError> {
        Self::validate(proposal)?;
        let backup = self.backup_targets(proposal)?;
        self.write_and_index(proposal).map_err(|cause| {
            match backup
                .iter()
                .try_for_each(|(path, content)| restore_file(path, content.as_deref()))
            {
                Ok(()) => cause,
                Err(restore) => PromotionError::RollbackFailed {
                    cause: Box::new(cause),
                    restore,
                },
            }
        })
    }

    /// Current content of every file `proposal` may write.
    fn backup_targets(&self, proposal: &Proposal) -> Result<Vec<FileBackup>, PromotionError> {
        let name = &proposal.name;
        let script = || {
            let dir = self.paths.scripts_dir();
            vec![
                dir.join(format!("{name}.toml")),
                dir.join(format!("{name}.js")),
                script_hashes_file(&self.paths),
            ]
        };
        let skill = || self.paths.skills_dir().join(format!("{name}.md"));
        let targets = match proposal.kind {
            ProposalKind::Script { .. } => script(),
            ProposalKind::Skill { .. } => vec![skill()],
            ProposalKind::Both { .. } => {
                let mut targets = script();
                targets.push(skill());
                targets
            }
        };

        targets
            .into_iter()
            .map(|path| match fs::read(&path) {
                Ok(content) => Ok((path, Some(content))),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((path, None)),
                Err(source) => Err(AssetError::Io { path, source }.into()),
            })
            .collect()
    }

    fn write_and_index(&self, proposal: &Proposal) -> Result<Vec<PathBuf>, PromotionError> {
        let mut written = Vec::new();

        match &proposal.kind {
            ProposalKind::Script { code } => {
                written.extend(self.write_script_files(proposal, code)?);
            }
            ProposalKind::Skill { instructions } => {
                written.push(self.write_skill_file(proposal, instructions)?);
            }
            ProposalKind::Both { code, instructions } => {
                written.extend(self.write_script_files(proposal, code)?);
                written.push(self.write_skill_file(proposal, instructions)?);
            }
        }

        // Immediately refresh FTS5 index so the promoted asset is available on the next search.
        let scripts = load_active_scripts(&self.paths)?;
        let skills = load_active_skills(&self.paths)?;
        self.store.replace_scripts(&scripts)?;
        self.store.replace_skills(&skills)?;

        Ok(written)
    }

    fn write_script_files(
        &self,
        proposal: &Proposal,
        code: &str,
    ) -> Result<Vec<PathBuf>, PromotionError> {
        let manifest = ScriptManifest {
            name: proposal.name.clone(),
            description: proposal.description.clone(),
            requires_mcp: proposal.requires_mcp.clone(),
            inputs: proposal.inputs.clone(),
        };
        let toml_body = toml::to_string_pretty(&manifest)?;
        let toml_path = self
            .paths
            .scripts_dir()
            .join(format!("{}.toml", proposal.name));
        let js_path = self
            .paths
            .scripts_dir()
            .join(format!("{}.js", proposal.name));

        snapshot_script(&self.paths, &proposal.name)?;
        atomic_write(&toml_path, toml_body.as_bytes())?;
        atomic_write(&js_path, code.as_bytes())?;
        record_script_hash(&self.paths, &proposal.name, code)?;
        Ok(vec![toml_path, js_path])
    }

    fn write_skill_file(
        &self,
        proposal: &Proposal,
        instructions: &str,
    ) -> Result<PathBuf, PromotionError> {
        let skill = SkillAsset {
            name: proposal.name.clone(),
            description: proposal.description.clone(),
            requires_mcp: proposal.requires_mcp.clone(),
            body: instructions.to_owned(),
        };
        let md = render_skill_markdown(&skill);
        let md_path = self
            .paths
            .skills_dir()
            .join(format!("{}.md", proposal.name));
        snapshot_skill(&self.paths, &proposal.name)?;
        atomic_write(&md_path, md.as_bytes())?;
        Ok(md_path)
    }

    fn write_staged(
        &self,
        proposal: &Proposal,
        decision: ApprovalDecision,
    ) -> Result<PathBuf, PromotionError> {
        let staged_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let record = StagedProposal {
            proposal: proposal.clone(),
            decision,
            staged_at_unix,
        };
        let payload = serde_json::to_string_pretty(&record)?;
        let path = self
            .paths
            .staging_dir()
            .join(format!("{}.json", proposal.name));
        atomic_write(&path, payload.as_bytes())?;
        Ok(path)
    }

    pub fn list_staged(&self) -> Result<Vec<StagedProposal>, PromotionError> {
        let dir = self.paths.staging_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|source| AssetError::Io {
            path: dir.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| AssetError::Io {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path).map_err(|source| AssetError::Io {
                path: path.clone(),
                source,
            })?;
            let staged: StagedProposal =
                serde_json::from_str(&raw).map_err(|source| AssetError::Json { path, source })?;
            out.push(staged);
        }
        out.sort_by(|a, b| a.proposal.name.cmp(&b.proposal.name));
        Ok(out)
    }

    pub fn load_staged(&self, name: &AssetName) -> Result<StagedProposal, PromotionError> {
        let path = self.paths.staging_dir().join(format!("{name}.json"));
        if !path.exists() {
            return Err(PromotionError::StagedNotFound(name.clone()));
        }
        let raw = fs::read_to_string(&path).map_err(|source| AssetError::Io {
            path: path.clone(),
            source,
        })?;
        let staged: StagedProposal =
            serde_json::from_str(&raw).map_err(|source| AssetError::Json { path, source })?;
        Ok(staged)
    }

    pub fn promote_staged(&self, name: &AssetName) -> Result<Vec<PathBuf>, PromotionError> {
        let path = self.paths.staging_dir().join(format!("{name}.json"));
        let staged = self.load_staged(name)?;
        let files = self.commit_active(&staged.proposal)?;
        let _ = fs::remove_file(&path);
        Ok(files)
    }

    pub fn discard_staged(&self, name: &AssetName) -> Result<(), PromotionError> {
        let path = self.paths.staging_dir().join(format!("{name}.json"));
        if !path.exists() {
            return Err(PromotionError::StagedNotFound(name.clone()));
        }
        fs::remove_file(&path).map_err(|source| AssetError::Io { path, source })?;
        Ok(())
    }
}

fn restore_file(path: &Path, content: Option<&[u8]>) -> Result<(), AssetError> {
    let Some(content) = content else {
        return match fs::remove_file(path) {
            Err(source) if source.kind() != io::ErrorKind::NotFound => Err(AssetError::Io {
                path: path.to_path_buf(),
                source,
            }),
            _ => Ok(()),
        };
    };
    atomic_write(path, content)
}
