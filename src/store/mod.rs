pub mod assets;
pub mod index;
pub mod versions;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::Connection;
use thiserror::Error;

pub use assets::{
    AssetError, InputParamSpec, ScriptAsset, ScriptManifest, SkillAsset, atomic_write,
    load_active_scripts, load_active_skills, parse_skill_markdown, record_script_hash,
    render_skill_markdown, sha256_hex, verify_script_hash,
};
pub use index::{
    CachedToolRecord, ContextSavingsSummary, ExecutionRecord, IndexKind, PatternHint, SearchHit,
    SequenceStat, TelemetryStats, ToolCallStat, ToolIndexEntry,
};
pub use versions::{
    AssetKind, RollbackResult, detect_versioned_kind, diff_asset, list_versions, rollback_asset,
    snapshot_script, snapshot_skill,
};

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

    fn init_conn(conn: Connection) -> Result<Self, StoreError> {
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
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}
