//! Payload blobs, scoped to the run that wrote them. Plaintext until S2 seals them.

use rusqlite::{OptionalExtension, params};
use tw_model::{BlobRef, RunId};

use crate::{Store, StoreError};

impl Store {
    pub fn put_blob(&self, run: &RunId, data: &[u8]) -> Result<BlobRef, StoreError> {
        self.conn.execute(
            "INSERT INTO blobs (run, data) VALUES (?1, ?2)",
            params![run.as_str(), data],
        )?;
        Ok(BlobRef::new(self.conn.last_insert_rowid()))
    }

    /// `None` when `blob` does not exist or belongs to another run.
    pub fn get_blob(&self, run: &RunId, blob: BlobRef) -> Result<Option<Vec<u8>>, StoreError> {
        let data = self
            .conn
            .query_row(
                "SELECT data FROM blobs WHERE id = ?1 AND run = ?2",
                params![blob.get(), run.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(data)
    }
}
