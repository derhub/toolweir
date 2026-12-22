//! Per-server circuit breaker and sliding-window rate limiter. Copied from the legacy
//! `src/upstream/circuit.rs`; only the config struct moved here.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tw_model::ServerName;

#[derive(Debug, Clone, Copy)]
enum CircuitState {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant },
    HalfOpen,
}

/// Per-server circuit breaker state machine shared across `execute` runs.
#[derive(Debug, Default)]
pub struct CircuitBreaker {
    states: Mutex<BTreeMap<ServerName, CircuitState>>,
}

impl CircuitBreaker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether a call to `server` may proceed under `cfg`.
    /// Returns `Err(remaining_ms)` when the circuit is open and still within cooldown.
    pub fn check_allowed(&self, server: &ServerName, cfg: CircuitBreakerConfig) -> Result<(), u64> {
        if cfg.circuit_breaker_threshold == 0 {
            return Ok(());
        }
        let mut states = self.states();
        let Some(state) = states.get_mut(server) else {
            return Ok(());
        };
        let CircuitState::Open { opened_at } = *state else {
            return Ok(());
        };
        let cooldown = Duration::from_millis(cfg.circuit_breaker_cooldown_ms);
        let elapsed = opened_at.elapsed();
        if elapsed < cooldown {
            let remaining_ms = cooldown.saturating_sub(elapsed).as_millis() as u64;
            return Err(remaining_ms.max(1));
        }
        *state = CircuitState::HalfOpen;
        Ok(())
    }

    pub fn record_success(&self, server: &ServerName, cfg: CircuitBreakerConfig) {
        if cfg.circuit_breaker_threshold == 0 {
            return;
        }
        self.states().insert(
            server.clone(),
            CircuitState::Closed {
                consecutive_failures: 0,
            },
        );
    }

    pub fn record_failure(&self, server: &ServerName, cfg: CircuitBreakerConfig) {
        if cfg.circuit_breaker_threshold == 0 {
            return;
        }
        let mut states = self.states();
        let next = match states.get(server).copied() {
            Some(CircuitState::HalfOpen) => CircuitState::Open {
                opened_at: Instant::now(),
            },
            Some(CircuitState::Closed {
                consecutive_failures,
            }) => {
                let failures = consecutive_failures.saturating_add(1);
                if failures >= cfg.circuit_breaker_threshold {
                    CircuitState::Open {
                        opened_at: Instant::now(),
                    }
                } else {
                    CircuitState::Closed {
                        consecutive_failures: failures,
                    }
                }
            }
            Some(CircuitState::Open { .. }) => CircuitState::Open {
                opened_at: Instant::now(),
            },
            None => {
                if cfg.circuit_breaker_threshold <= 1 {
                    CircuitState::Open {
                        opened_at: Instant::now(),
                    }
                } else {
                    CircuitState::Closed {
                        consecutive_failures: 1,
                    }
                }
            }
        };
        states.insert(server.clone(), next);
    }

    /// Every update is a single insert, so the map stays consistent after a panic and the
    /// breaker keeps enforcing instead of failing open.
    fn states(&self) -> MutexGuard<'_, BTreeMap<ServerName, CircuitState>> {
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sliding-window (60s) per-server rate limiter shared across `execute` runs.
#[derive(Debug, Default)]
pub struct RateLimiter {
    windows: Mutex<BTreeMap<ServerName, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(&self, server: &ServerName, max_per_min: u32) -> Result<(), u32> {
        if max_per_min == 0 {
            return Ok(());
        }
        // A poisoned window is still a valid list of call times: keep limiting.
        let mut map = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let deque = map.entry(server.clone()).or_default();
        while let Some(&front) = deque.front() {
            if now.duration_since(front) >= window {
                deque.pop_front();
            } else {
                break;
            }
        }
        if deque.len() >= max_per_min as usize {
            return Err(max_per_min);
        }
        deque.push_back(now);
        Ok(())
    }
}

/// Breaker settings of one server, from its `servers.toml` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub circuit_breaker_threshold: u32,
    pub circuit_breaker_cooldown_ms: u64,
}
