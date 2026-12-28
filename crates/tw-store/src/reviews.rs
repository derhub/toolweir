//! Scripts and skills the user reviewed. A text and its review record are kept under their
//! hashes for good, because runs refer to them; a name points at its current review only. Both
//! hold nothing secret and are stored unsealed.

use rusqlite::{OptionalExtension, Row, TransactionBehavior, params};
use tw_model::{ReviewHash, ScriptHash, ScriptName};

use crate::{Store, StoreError, corrupt, now};

/// A review record as it was stored, checked against its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReview {
    pub hash: ReviewHash,
    pub record: String,
}

impl Store {
    /// Keeps `source` and the `record` of its review, and makes that the current review of
    /// `name`.
    pub fn put_review(
        &mut self,
        name: &ScriptName,
        record: &str,
        source: &str,
    ) -> Result<ReviewHash, StoreError> {
        let hash = ReviewHash::of(record.as_bytes());
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO scripts (hash, source) VALUES (?1, ?2)",
            params![ScriptHash::of(source.as_bytes()).to_string(), source],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO reviews (hash, record, at) VALUES (?1, ?2, ?3)",
            params![hash.to_string(), record, now().get()],
        )?;
        tx.execute(
            "INSERT INTO current_reviews (name, review) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET review = excluded.review",
            params![name.as_str(), hash.to_string()],
        )?;
        tx.commit()?;
        Ok(hash)
    }

    /// Leaves `name` without a review; false when it had none.
    pub fn withdraw_review(&self, name: &ScriptName) -> Result<bool, StoreError> {
        let withdrawn = self.conn.execute(
            "DELETE FROM current_reviews WHERE name = ?1",
            params![name.as_str()],
        )?;
        Ok(withdrawn == 1)
    }

    /// The text of a script or skill; refused when it no longer matches `hash`.
    pub fn script(&self, hash: &ScriptHash) -> Result<Option<String>, StoreError> {
        let source: Option<String> = self
            .conn
            .query_row(
                "SELECT source FROM scripts WHERE hash = ?1",
                params![hash.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        match source {
            Some(source) if ScriptHash::of(source.as_bytes()) != *hash => {
                Err(corrupt("script", hash))
            }
            source => Ok(source),
        }
    }

    /// A review by its hash, also one that is no longer current.
    pub fn review(&self, hash: &ReviewHash) -> Result<Option<StoredReview>, StoreError> {
        self.conn
            .query_row(
                "SELECT hash, record FROM reviews WHERE hash = ?1",
                params![hash.to_string()],
                review_columns,
            )
            .optional()?
            .map(checked)
            .transpose()
    }

    pub fn current_review(&self, name: &ScriptName) -> Result<Option<StoredReview>, StoreError> {
        self.conn
            .query_row(
                "SELECT hash, record FROM current_reviews JOIN reviews ON review = hash
                 WHERE name = ?1",
                params![name.as_str()],
                review_columns,
            )
            .optional()?
            .map(checked)
            .transpose()
    }

    /// The current review of every name, by name.
    pub fn current_reviews(&self) -> Result<Vec<StoredReview>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT hash, record FROM current_reviews JOIN reviews ON review = hash ORDER BY name",
        )?;
        let rows = stmt.query_map([], review_columns)?;
        rows.map(|row| checked(row?)).collect()
    }
}

fn review_columns(row: &Row<'_>) -> rusqlite::Result<(String, String)> {
    Ok((row.get(0)?, row.get(1)?))
}

fn checked((hash, record): (String, String)) -> Result<StoredReview, StoreError> {
    let actual = ReviewHash::of(record.as_bytes());
    if actual.to_string() != hash {
        return Err(corrupt("review", hash));
    }
    Ok(StoredReview {
        hash: actual,
        record,
    })
}
