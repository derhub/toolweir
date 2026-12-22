pub mod assets;
pub mod index;
pub mod versions;
pub mod workflows;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::Connection;
use thiserror::Error;

use crate::clock;

pub use assets::{
    AssetError, InputParamSpec, ScriptAsset, ScriptIntegrityError, ScriptManifest, ScriptOrigin,
    SkillAsset, atomic_write, load_active_scripts, load_active_skills, parse_skill_markdown,
    put_script, put_skill, record_script_hash, render_skill_markdown, sha256_hex,
    verify_script_hash,
};
pub use index::{
    CachedToolRecord, ContextSavingsSummary, ExecutionRecord, IndexKind, PatternHint, SearchHit,
    SequenceStat, TelemetryStats, ToolCallStat, ToolIndexEntry,
};
pub use versions::{
    AssetKind, RollbackResult, detect_versioned_kind, diff_asset, list_versions, rollback_asset,
    snapshot_script, snapshot_skill,
};
pub use workflows::{
    Claim, JournalEntry, RunOutcome, RunStatus, StepKind, StepOutcome, StepStatus, WaitingStep,
    WorkflowDetail, WorkflowError, WorkflowRun, WorkflowSummary, escape_control,
    escape_keeping_layout,
};

/// Stamped into `PRAGMA user_version`; a database stamped higher is refused.
const SCHEMA_VERSION: i64 = 1;
/// How long telemetry rows and finished workflow runs are kept.
const RETENTION_SECS: i64 = 30 * 24 * 3600;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("failed to create store directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("database lock poisoned")]
    LockPoisoned,
    #[error(
        "database schema version {found} is newer than the supported version {supported}; upgrade toolweir"
    )]
    SchemaTooNew { found: i64, supported: i64 },
    #[error(transparent)]
    Asset(#[from] AssetError),
}

/// Embedded SQLite store holding the FTS5 search index and call-pattern telemetry.
pub struct Store {
    pub(crate) conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|source| StoreError::CreateDir {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let conn = Connection::open(path)?;
        Self::init_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(mut conn: Connection) -> Result<Self, StoreError> {
        // Checked before anything writes, so a newer database stays untouched.
        let found: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if found > SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE VIRTUAL TABLE IF NOT EXISTS search_index USING fts5(
                 kind,
                 name,
                 server,
                 summary,
                 body,
                 tokenize = 'porter unicode61'
             );
             CREATE TABLE IF NOT EXISTS call_sequences (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 sequence_hash TEXT NOT NULL,
                 steps_json TEXT NOT NULL,
                 succeeded INTEGER NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_call_sequences_hash
                 ON call_sequences(sequence_hash, succeeded);
             CREATE TABLE IF NOT EXISTS cached_tools (
                 server TEXT NOT NULL,
                 name TEXT NOT NULL,
                 description TEXT NOT NULL,
                 input_schema_json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (server, name)
             );
             CREATE TABLE IF NOT EXISTS execution_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 started_at INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 succeeded INTEGER NOT NULL,
                 calls_json TEXT NOT NULL,
                 error_summary TEXT
             );
             CREATE TABLE IF NOT EXISTS kv_store (
                 key TEXT PRIMARY KEY,
                 value_json TEXT NOT NULL,
                 expires_at INTEGER,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS context_savings (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_type TEXT NOT NULL,
                 raw_bytes INTEGER NOT NULL,
                 returned_bytes INTEGER NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS workflow_runs (
                 run_id TEXT PRIMARY KEY,
                 script_sha256 TEXT NOT NULL,
                 script TEXT NOT NULL,
                 status TEXT NOT NULL,
                 claim_owner TEXT,
                 claim_expires_at_ms INTEGER,
                 result_json TEXT,
                 error TEXT,
                 created_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS workflow_journal (
                 run_id TEXT NOT NULL REFERENCES workflow_runs(run_id),
                 seq INTEGER NOT NULL,
                 name TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 status TEXT NOT NULL,
                 value_json TEXT,
                 error TEXT,
                 wake_at_ms INTEGER,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (run_id, seq),
                 UNIQUE (run_id, name)
             );",
        )?;
        if found == 0 {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Self::prune(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn prune(conn: &mut Connection) -> Result<(), StoreError> {
        let cutoff_secs = clock::unix_secs() as i64 - RETENTION_SECS;
        let tx = conn.transaction()?;
        index::prune_telemetry(&tx, cutoff_secs)?;
        workflows::prune_finished(&tx, cutoff_secs.saturating_mul(1000))?;
        tx.commit()?;
        Ok(())
    }
}
