//! Per-server circuit breaker and sliding-window rate limit, shared by every process on
//! the store. State machine of the legacy `src/upstream/circuit.rs`; time is wall time,
//! because processes share no monotonic clock. A stamp in the future means the clock was
//! set back, and counts as expired instead of blocking until the clock catches up.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use tw_model::{ServerName, WallMs};

use crate::{Store, StoreError};

const RATE_WINDOW_MS: i64 = 60_000;

/// Breaker settings of one server, from its `servers.toml` entry. A threshold of 0
/// turns the breaker off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub circuit_breaker_threshold: u32,
    pub circuit_breaker_cooldown_ms: u64,
}

impl Store {
    /// Whether a call to `server` may proceed. Past the cooldown the breaker is half
    /// open: calls pass, one failure reopens it, one success closes it.
    pub fn breaker_allows(
        &self,
        server: &ServerName,
        config: CircuitBreakerConfig,
        now: WallMs,
    ) -> Result<bool, StoreError> {
        if config.circuit_breaker_threshold == 0 {
            return Ok(true);
        }
        let opened_at: Option<Option<i64>> = self
            .conn
            .query_row(
                "SELECT opened_at FROM breakers WHERE server = ?1",
                params![server.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(opened_at) = opened_at.flatten() else {
            return Ok(true);
        };
        let cooldown = i64::try_from(config.circuit_breaker_cooldown_ms).unwrap_or(i64::MAX);
        let elapsed = now.get().saturating_sub(opened_at);
        Ok(elapsed < 0 || elapsed >= cooldown)
    }

    pub fn breaker_succeeded(&self, server: &ServerName) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM breakers WHERE server = ?1",
            params![server.as_str()],
        )?;
        Ok(())
    }

    /// Counts a failure. The breaker opens at the threshold and, once opened, reopens on
    /// every further failure until a success.
    pub fn breaker_failed(
        &self,
        server: &ServerName,
        config: CircuitBreakerConfig,
        now: WallMs,
    ) -> Result<(), StoreError> {
        if config.circuit_breaker_threshold == 0 {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO breakers (server, failures, opened_at)
             VALUES (?1, 1, CASE WHEN 1 >= ?2 THEN ?3 END)
             ON CONFLICT (server) DO UPDATE SET
                 failures = failures + 1,
                 opened_at = CASE WHEN opened_at IS NOT NULL OR failures + 1 >= ?2 THEN ?3 END",
            params![server.as_str(), config.circuit_breaker_threshold, now.get()],
        )?;
        Ok(())
    }

    /// Takes one of `max_per_minute` slots of `server`; false when the last minute used
    /// them all. A maximum of 0 is unlimited.
    pub fn take_rate_slot(
        &mut self,
        server: &ServerName,
        max_per_minute: u32,
        now: WallMs,
    ) -> Result<bool, StoreError> {
        if max_per_minute == 0 {
            return Ok(true);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let taken = slots_in_window(&tx, server, now)?;
        if taken >= i64::from(max_per_minute) {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO rate_slots (server, at) VALUES (?1, ?2)",
            params![server.as_str(), now.get()],
        )?;
        tx.commit()?;
        Ok(true)
    }
}

/// Drops slots outside the window ending at `now` and counts the rest.
fn slots_in_window(
    tx: &Transaction<'_>,
    server: &ServerName,
    now: WallMs,
) -> Result<i64, StoreError> {
    tx.execute(
        "DELETE FROM rate_slots WHERE server = ?1 AND (at <= ?2 OR at > ?3)",
        params![server.as_str(), now.get() - RATE_WINDOW_MS, now.get()],
    )?;
    Ok(tx.query_row(
        "SELECT COUNT(*) FROM rate_slots WHERE server = ?1",
        params![server.as_str()],
        |row| row.get(0),
    )?)
}
