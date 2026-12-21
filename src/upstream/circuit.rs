use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::CircuitBreakerConfig;
use crate::types::ServerName;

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
        let Ok(mut states) = self.states.lock() else {
            return Ok(());
        };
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
        if let Ok(mut states) = self.states.lock() {
            states.insert(
                server.clone(),
                CircuitState::Closed {
                    consecutive_failures: 0,
                },
            );
        }
    }

    pub fn record_failure(&self, server: &ServerName, cfg: CircuitBreakerConfig) {
        if cfg.circuit_breaker_threshold == 0 {
            return;
        }
        let Ok(mut states) = self.states.lock() else {
            return;
        };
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
        let Ok(mut map) = self.windows.lock() else {
            return Ok(());
        };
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
