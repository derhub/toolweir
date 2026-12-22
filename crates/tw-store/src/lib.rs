//! SQLite store of the event-sourced core: one file, WAL, the append-only `events`
//! table with its `runs`, `calls`, and `effects` projections written in the same
//! transaction, payload blobs, and run leases.

mod blobs;
mod lease;
mod ledger;
mod log;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use thiserror::Error;
use tw_model::{CallId, RunId, WallMs};

pub use lease::Epoch;
pub use ledger::{EffectRow, EffectState};
pub use log::{Appended, RunSummary};

/// Stamped into `PRAGMA user_version`; a database stamped higher is refused.
const SCHEMA_VERSION: i64 = 1;
/// Stamped into `PRAGMA application_id` ("TWE1"). The legacy toolweir database also
/// stamps `user_version` 1, so the version alone cannot tell the two apart.
const APPLICATION_ID: i64 = 0x5457_4531;
/// How long a writer waits for another connection's write transaction.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("failed to create store directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to restrict permissions of {path}: {source}")]
    Permissions {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error(
        "database schema version {found} is newer than the supported version {supported}; upgrade toolweir"
    )]
    SchemaTooNew { found: i64, supported: i64 },
    #[error("run {run} is leased by {owner} until {expires_at} ms")]
    LeaseHeld {
        run: RunId,
        owner: String,
        expires_at: i64,
    },
    #[error("run {run}: epoch {epoch} is not the current lease epoch")]
    StaleEpoch { run: RunId, epoch: Epoch },
    #[error("run {0} already started")]
    RunExists(RunId),
    #[error("run {0} has not started")]
    UnknownRun(RunId),
    #[error("run {run} call {call}: no {from} record to move to {to}")]
    InvalidTransition {
        run: RunId,
        call: CallId,
        from: &'static str,
        to: &'static str,
    },
    #[error("stored {what} {value:?} is invalid")]
    Corrupt { what: &'static str, value: String },
    #[error(
        "database is not a tw event store (application_id {application_id}, user_version {user_version}); refusing to open it"
    )]
    ForeignDatabase {
        application_id: i64,
        user_version: i64,
    },
}

/// One connection to the store. Open one per thread or process; SQLite serializes
/// writers across connections.
pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_private_dir(parent).map_err(|source| StoreError::CreateDir {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        restrict_db_files(path).map_err(|source| StoreError::Permissions {
            path: path.to_path_buf(),
            source,
        })?;
        let conn = Connection::open(path)?;
        Self::init_conn(conn)
    }

    fn init_conn(mut conn: Connection) -> Result<Self, StoreError> {
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Checked before anything writes, so a newer or foreign database stays untouched.
        check_identity(&conn)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )?;
        // Checked again under the write lock: another process may have created the
        // schema since, and the stamp must land in the transaction that creates it.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let fresh = check_identity(&tx)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS events (
                 run TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 at INTEGER NOT NULL,
                 v INTEGER NOT NULL,
                 body TEXT NOT NULL,
                 PRIMARY KEY (run, seq)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS runs (
                 run TEXT PRIMARY KEY,
                 lineage TEXT NOT NULL,
                 script TEXT NOT NULL,
                 policy TEXT NOT NULL,
                 state TEXT NOT NULL CHECK (state IN ('running','completed','failed')),
                 started_at INTEGER NOT NULL,
                 ended_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS calls (
                 run TEXT NOT NULL,
                 call TEXT NOT NULL,
                 target TEXT,
                 step TEXT,
                 class TEXT CHECK (class IN ('read','write')),
                 state TEXT NOT NULL CHECK (state IN
                     ('intended','denied','done','error','not_sent','unknown','not_done')),
                 at INTEGER NOT NULL,
                 PRIMARY KEY (run, call)
             );
             CREATE TABLE IF NOT EXISTS effects (
                 effect_key BLOB PRIMARY KEY,
                 content_key BLOB NOT NULL,
                 lineage TEXT NOT NULL,
                 run TEXT NOT NULL,
                 call TEXT NOT NULL,
                 state TEXT NOT NULL CHECK (state IN
                     ('intended','done','error','not_sent','unknown','not_done','compensated','comp_stuck')),
                 at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS effects_by_content ON effects (content_key, at);
             CREATE TABLE IF NOT EXISTS blobs (
                 id INTEGER PRIMARY KEY,
                 run TEXT NOT NULL,
                 data BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS leases (
                 run TEXT PRIMARY KEY,
                 owner TEXT NOT NULL,
                 epoch INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );",
        )?;
        if fresh {
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        }
        tx.commit()?;
        Ok(Self { conn })
    }
}

/// True for an empty database; refuses one stamped by another application (the legacy
/// toolweir store included) or by a newer schema.
fn check_identity(conn: &Connection) -> Result<bool, StoreError> {
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let application_id: i64 = conn.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    let objects: i64 =
        conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))?;
    let fresh = application_id == 0 && user_version == 0 && objects == 0;
    if !fresh && application_id != APPLICATION_ID {
        return Err(StoreError::ForeignDatabase {
            application_id,
            user_version,
        });
    }
    if user_version > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: user_version,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(fresh)
}

/// Directories the store creates are owner-only; an existing directory is left as is.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Creates the database file 0600 before SQLite opens it, so the `-wal` and `-shm`
/// files SQLite derives from it inherit that mode, and tightens files that exist.
fn restrict_db_files(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            match std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => {}
                other => other?,
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// A clock set before 1970 reads as the epoch: `at` only stamps events for display
/// and the virtual clock, so it never justifies failing an append.
fn now() -> WallMs {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    WallMs::new(i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
}

fn corrupt(what: &'static str, value: impl ToString) -> StoreError {
    StoreError::Corrupt {
        what,
        value: value.to_string(),
    }
}
