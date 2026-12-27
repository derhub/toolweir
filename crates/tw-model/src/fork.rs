//! What a forked run records about the run it was forked from.

use serde::{Deserialize, Serialize};

use crate::ids::{CallId, RunId, Seq};

/// The cut a fork was made at. A parent call that ended at or before `at` is kept. A
/// parent write that ended later has exactly one entry in `dispositions`; a read that ended
/// later is made again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkOrigin {
    pub parent: RunId,
    pub at: Seq,
    pub dispositions: Vec<(CallId, Disposition)>,
}

/// What a fork does with a parent write that its script issues again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// The script gets the recorded result; nothing is sent.
    Keep,
    /// The write is sent again as `attempt`, one past the highest the ledger held.
    Rerun { attempt: u32 },
}
