//! `tw purge`, and the purge a serving `tw mcp` makes by itself.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use tw_gateway::{Gateway, Purged};

use crate::cli::note;

/// The pause after a purge that got through.
const DAILY: Duration = Duration::from_secs(24 * 60 * 60);
/// The pause after one that did not.
const RETRY: Duration = Duration::from_secs(60 * 60);

pub(crate) fn run(gateway: &Gateway) -> anyhow::Result<ExitCode> {
    let purged = gateway.purge()?;
    println!("{}", counts(&purged));
    for (run, call) in &purged.held {
        note(&format!(
            "Run {run} and those it belongs with are kept: call {call} is not settled. Settle it with tw resolve {run} {call} done|not-done, or tw rollback {run}."
        ));
    }
    if purged.wal_held {
        note(
            "Another process is reading the store, so its log file may still hold what was deleted. Run tw purge again later.",
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn counts(purged: &Purged) -> String {
    format!(
        "purged shredded_runs={} event_runs={} ledger_rows={}",
        purged.shredded, purged.events, purged.ledger
    )
}

/// When the next purge of a server is due.
pub(crate) struct Schedule(Option<Instant>);

impl Schedule {
    /// The first is due at once.
    pub(crate) fn new() -> Self {
        Self(None)
    }

    /// Purges if it is time. A failure is noted and tried again later: runs are woken all
    /// the same.
    pub(crate) fn tend(&mut self, gateway: &Gateway, now: Instant) {
        if self.0.is_some_and(|at| now < at) {
            return;
        }
        let pause = match gateway.purge() {
            Ok(purged) => {
                if (purged.shredded, purged.events, purged.ledger) != (0, 0, 0) {
                    note(&format!("tw: {}", counts(&purged)));
                }
                if purged.wal_held { RETRY } else { DAILY }
            }
            Err(err) => {
                note(&format!("tw: cannot purge old runs: {err}"));
                RETRY
            }
        };
        self.0 = Some(now + pause);
    }
}
