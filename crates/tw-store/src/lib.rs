//! SQLite store of the event-sourced core: one file, WAL, the append-only `events`
//! table with its `runs`, `calls`, and `effects` projections written in the same
//! transaction, sealed payload blobs, and run leases.

mod blobs;
mod lease;
mod ledger;
mod limits;
mod log;
mod modules;
mod retention;
mod reviews;
mod waits;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OptionalExtension};
use thiserror::Error;
use tw_model::{CallId, DigestKey, MasterKey, RunId, WallMs};

pub use blobs::Blob;
pub use lease::Epoch;
pub use ledger::{EffectRow, EffectState, RepeatCheck};
pub use limits::CircuitBreakerConfig;
pub use log::{Appended, RunSummary};
pub use retention::Purged;
pub use reviews::StoredReview;
pub use waits::{Queued, Signal};

/// Stamped into `PRAGMA user_version`; a database stamped higher is refused. Version 1
/// held plaintext blobs; opening one seals them (version 2). Version 3 adds the
/// suspended and approval states to the projections, version 4 `superseded` and `dry_run`,
/// version 5 `sleeping` and `awaiting_signal`. Version 6 adds reviewed scripts, whose events an
/// older toolweir cannot read, and digests integers by all their digits; an older store that logged
/// anything is refused. Version 7 adds runs that wait for a login and runs whose events retention
/// deleted, which an older toolweir would take for runs that sent nothing; what version 6 logged
/// means the same in it.
const SCHEMA_VERSION: i64 = 7;
/// First version whose log this toolweir reads.
const LOG_VERSION: i64 = 6;
/// First version whose blobs are sealed.
const SEALED_VERSION: i64 = 2;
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
    #[error(
        "the store {path} was written by an older toolweir (schema {found}, this toolweir needs {LOG_VERSION}) and holds runs. This toolweir compares arguments in another way, so it could send a write of that store again without asking, or roll one back with a rounded id. Nothing in the store was changed. Finish or inspect its runs with the toolweir that wrote it, or move {path}, {path}-wal and {path}-shm away to start with an empty store, which does not know what was sent before"
    )]
    Outdated { path: PathBuf, found: i64 },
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
    #[error("run {0} has already ended")]
    RunEnded(RunId),
    #[error("run {run} call {call}: no {from} record to move to {to}")]
    InvalidTransition {
        run: RunId,
        call: CallId,
        from: &'static str,
        to: &'static str,
    },
    #[error("run {run} call {call} is {state}; it cannot move to {to}")]
    CannotMove {
        run: RunId,
        call: CallId,
        state: String,
        to: &'static str,
    },
    #[error(
        "run {run} call {call} is {state}; it cannot be intended again with this class and effect key"
    )]
    Reintent {
        run: RunId,
        call: CallId,
        state: String,
    },
    #[error("run {0} was shredded; its payloads cannot be read or added")]
    Shredded(RunId),
    #[error(
        "retention deleted the events of run {0}; it cannot be shown, resumed, forked, or rolled back"
    )]
    Purged(RunId),
    #[error("sealing a payload failed")]
    Seal,
    #[error("random source failed: {0}")]
    Random(String),
    #[error(
        "the {which} key does not match the one this store was created with; restore that key to the keychain"
    )]
    WrongKey { which: &'static str },
    #[error("this store holds data but records no {which} key check; refusing to use a new key")]
    MissingKeyCheck { which: &'static str },
    #[error("a reader holds the WAL; the shredded key may remain in it until a retry succeeds")]
    CheckpointBusy,
    #[error("stored {what} {value:?} is invalid")]
    Corrupt { what: &'static str, value: String },
    #[error(
        "database is not a toolweir event store (application_id {application_id}, user_version {user_version}); refusing to open it"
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
    master: MasterKey,
}

/// A store opened before its keys are known: it names the keychain entries its keys
/// live under and whether new keys may be created for it.
pub struct Unkeyed {
    conn: Connection,
    path: PathBuf,
    store_id: String,
    digest_check: Option<[u8; 32]>,
    may_create_master: bool,
    may_create_digest: bool,
}

impl Store {
    /// [`Store::prepare`] then [`Unkeyed::unlock`].
    pub fn open(path: &Path, master: &MasterKey, digest: &DigestKey) -> Result<Self, StoreError> {
        Self::prepare(path)?.unlock(master, digest)
    }

    /// Opens or creates the store file and its schema, minting a random store id on
    /// creation. Nothing is sealed or migrated until [`Unkeyed::unlock`].
    pub fn prepare(path: &Path) -> Result<Unkeyed, StoreError> {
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
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Checked before anything writes, so a refused database stays untouched. Closing the
        // last connection would write what the WAL holds into it.
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        check_identity(&conn, path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;",
        )?;
        // Checked again under the write lock: another process may have created the
        // schema since, and the stamp must land in the transaction that creates it.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let fresh = check_identity(&tx, path)?;
        tx.execute_batch(SCHEMA)?;
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|err| StoreError::Random(err.to_string()))?;
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        tx.execute(
            "INSERT OR IGNORE INTO store_meta (id, store_id) VALUES (1, ?1)",
            [id],
        )?;
        if fresh {
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        let (store_id, master_check, digest_check): (String, Option<Vec<u8>>, Option<Vec<u8>>) = tx
            .query_row(
                "SELECT store_id, master_check, digest_check FROM store_meta",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
        let exists = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, bool>(0));
        let sealed = exists("SELECT EXISTS (SELECT 1 FROM run_keys)")?;
        let logged = holds_log(&tx)?;
        tx.commit()?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
        Ok(Unkeyed {
            conn,
            path: path.to_path_buf(),
            store_id,
            digest_check: digest_check
                .as_deref()
                .and_then(|check| <[u8; 32]>::try_from(check).ok()),
            may_create_master: master_check.is_none() && !sealed,
            may_create_digest: digest_check.is_none() && !logged,
        })
    }
}

impl Unkeyed {
    /// Random per store; scopes the keychain entries of this store's keys.
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    /// The check value of the digest key this store recorded, if any.
    pub fn digest_check(&self) -> Option<[u8; 32]> {
        self.digest_check
    }

    /// False once data was sealed: a new master key could open none of it.
    pub fn may_create_master(&self) -> bool {
        self.may_create_master
    }

    /// False once anything was logged: a new digest key would move every effect key,
    /// so a committed write would be sent again.
    pub fn may_create_digest(&self) -> bool {
        self.may_create_digest
    }

    /// Binds the keys: the first unlock records a check value of each, every later one
    /// refuses a key whose check differs. A schema-1 store is sealed here.
    pub fn unlock(self, master: &MasterKey, digest: &DigestKey) -> Result<Store, StoreError> {
        let Self { mut conn, path, .. } = self;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // An older toolweir may have logged something since the store was prepared.
        check_identity(&tx, &path)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let (master_check, digest_check): (Option<Vec<u8>>, Option<Vec<u8>>) = tx.query_row(
            "SELECT master_check, digest_check FROM store_meta",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let exists = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, bool>(0));
        let sealed = exists("SELECT EXISTS (SELECT 1 FROM run_keys)")?;
        verify("master", master_check, master.check(), sealed)?;
        verify("digest", digest_check, digest.check(), holds_log(&tx)?)?;
        tx.execute(
            "UPDATE store_meta SET master_check = ?1, digest_check = ?2",
            rusqlite::params![master.check().as_slice(), digest.check().as_slice()],
        )?;
        if version < SEALED_VERSION {
            blobs::seal_plaintext(&tx, master)?;
            // The plaintext may survive in freed pages and WAL frames until compaction.
            tx.execute(
                "INSERT OR IGNORE INTO compact_pending (id, stage) VALUES (1, 'vacuum')",
                [],
            )?;
        }
        if version < LOG_VERSION {
            widen_states(&tx)?;
        }
        if version < SCHEMA_VERSION {
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        compact_if_pending(&conn)?;
        Ok(Store {
            conn,
            master: master.clone(),
        })
    }
}

/// Rebuilds `runs` and `calls` under the current schema: SQLite cannot alter the
/// `CHECK` that lists their states.
fn widen_states(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    tx.execute_batch(
        "ALTER TABLE runs RENAME TO runs_old;
         ALTER TABLE calls RENAME TO calls_old;",
    )?;
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(
        "INSERT INTO runs SELECT run, lineage, script, policy, state, started_at, ended_at FROM runs_old;
         INSERT INTO calls SELECT run, call, target, step, class, state, at FROM calls_old;
         DROP TABLE runs_old;
         DROP TABLE calls_old;",
    )?;
    Ok(())
}

fn verify(
    which: &'static str,
    stored: Option<Vec<u8>>,
    check: [u8; 32],
    has_data: bool,
) -> Result<(), StoreError> {
    match stored {
        Some(stored) if stored == check => Ok(()),
        Some(_) => Err(StoreError::WrongKey { which }),
        None if has_data => Err(StoreError::MissingKeyCheck { which }),
        None => Ok(()),
    }
}

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS events (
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
         state TEXT NOT NULL CHECK (state IN
             ('running','suspended','sleeping','awaiting_signal',
              'completed','failed','diverged','superseded')),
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
             ('awaiting_approval','approved','intended','denied','done','error','not_sent',
              'unknown','not_done','dry_run')),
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
     );
     CREATE TABLE IF NOT EXISTS waits (
         run TEXT NOT NULL,
         call TEXT NOT NULL,
         signal TEXT,
         wake_at INTEGER,
         PRIMARY KEY (run, call),
         CHECK (signal IS NOT NULL OR wake_at IS NOT NULL)
     );
     CREATE TABLE IF NOT EXISTS signals (
         seq INTEGER PRIMARY KEY,
         run TEXT NOT NULL,
         id TEXT NOT NULL,
         name TEXT NOT NULL,
         payload INTEGER NOT NULL,
         at INTEGER NOT NULL,
         call TEXT,
         UNIQUE (run, id)
     );
     CREATE TABLE IF NOT EXISTS run_keys (
         run TEXT PRIMARY KEY,
         wrapped_dek BLOB NOT NULL
     );
     CREATE TABLE IF NOT EXISTS store_meta (
         id INTEGER PRIMARY KEY CHECK (id = 1),
         store_id TEXT NOT NULL,
         master_check BLOB,
         digest_check BLOB
     );
     CREATE TABLE IF NOT EXISTS modules (
         hash TEXT PRIMARY KEY,
         bytes BLOB NOT NULL
     );
     CREATE TABLE IF NOT EXISTS scripts (
         hash TEXT PRIMARY KEY,
         source TEXT NOT NULL
     );
     CREATE TABLE IF NOT EXISTS reviews (
         hash TEXT PRIMARY KEY,
         record TEXT NOT NULL,
         at INTEGER NOT NULL
     );
     CREATE TABLE IF NOT EXISTS current_reviews (
         name TEXT PRIMARY KEY,
         review TEXT NOT NULL REFERENCES reviews (hash)
     );
     CREATE TABLE IF NOT EXISTS breakers (
         server TEXT PRIMARY KEY,
         failures INTEGER NOT NULL,
         opened_at INTEGER
     );
     CREATE TABLE IF NOT EXISTS rate_slots (
         server TEXT NOT NULL,
         at INTEGER NOT NULL
     );
     CREATE INDEX IF NOT EXISTS rate_slots_by_server ON rate_slots (server, at);
     CREATE TABLE IF NOT EXISTS compact_pending (
         id INTEGER PRIMARY KEY CHECK (id = 1),
         stage TEXT NOT NULL CHECK (stage IN ('vacuum','checkpoint'))
     );";

/// Rewrites the database and truncates the WAL once plaintext was sealed in place, so
/// no freed page or WAL frame keeps it. A reader holding the WAL leaves the mark for the
/// next open.
///
/// The rewrite runs once; later opens only retry the checkpoint.
fn compact_if_pending(conn: &Connection) -> Result<(), StoreError> {
    let stage: Option<String> = conn
        .query_row("SELECT stage FROM compact_pending", [], |row| row.get(0))
        .optional()?;
    let Some(stage) = stage else {
        return Ok(());
    };
    if stage == "vacuum" {
        conn.execute_batch("VACUUM")?;
        conn.execute("UPDATE compact_pending SET stage = 'checkpoint'", [])?;
    }
    if blobs::checkpoint(conn)? {
        conn.execute("DELETE FROM compact_pending", [])?;
        let _ = blobs::checkpoint(conn)?;
    }
    Ok(())
}

/// Whether anything was logged. Checks the ledger as well: it is what tells a repeated write.
fn holds_log(conn: &Connection) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM effects) OR EXISTS (SELECT 1 FROM events)",
        [],
        |row| row.get(0),
    )
}

/// True for an empty database; refuses one stamped by another application (the legacy
/// toolweir store included) or by a newer schema, and one of a schema before [`LOG_VERSION`] that
/// logged anything.
fn check_identity(conn: &Connection, path: &Path) -> Result<bool, StoreError> {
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
    if !fresh && user_version < LOG_VERSION && holds_log(conn)? {
        return Err(StoreError::Outdated {
            path: path.to_path_buf(),
            found: user_version,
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
