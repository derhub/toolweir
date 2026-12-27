//! Call classification and call outcomes.

use serde::{Deserialize, Serialize};

use crate::ids::BlobRef;

/// Whether a call may change upstream state. Only `Write` gets a ledger row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Read,
    Write,
}

/// What policy lets a call do. Ordered by strictness, so `max` tightens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Approve,
    Deny,
}

/// Terminal result of one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok(BlobRef),
    /// The tool reported `isError`; it may still have changed state.
    ToolError(BlobRef),
    /// The transport proved no request byte was written.
    NotSent,
    /// A write of a dry run, which is never sent; the result stands in for the tool's.
    DryRun(BlobRef),
}

/// Why a sent call has no known outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownCause {
    Crash,
    Timeout,
    TransportLost,
}
