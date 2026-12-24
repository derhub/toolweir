//! Guest modules by hash, so a run resumes on the engine it started on after the
//! binary ships another one. The bytes are public code and are stored unsealed.

use rusqlite::{OptionalExtension, params};
use tw_model::ModuleHash;

use crate::{Store, StoreError, corrupt};

impl Store {
    /// Keeps `bytes` under their hash; storing the same module again changes nothing.
    pub fn put_module(&self, bytes: &[u8]) -> Result<ModuleHash, StoreError> {
        let hash = ModuleHash::of(bytes);
        self.conn.execute(
            "INSERT OR IGNORE INTO modules (hash, bytes) VALUES (?1, ?2)",
            params![hash.to_string(), bytes],
        )?;
        Ok(hash)
    }

    /// The module bytes; refused when they no longer match `hash`.
    pub fn module(&self, hash: &ModuleHash) -> Result<Option<Vec<u8>>, StoreError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT bytes FROM modules WHERE hash = ?1",
                params![hash.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        match bytes {
            Some(bytes) if ModuleHash::of(&bytes) != *hash => Err(corrupt("guest module", hash)),
            bytes => Ok(bytes),
        }
    }
}
