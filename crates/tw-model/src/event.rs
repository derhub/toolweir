//! The event envelope and the bodies a run's log holds.

use serde::{Deserialize, Serialize};

use crate::class::{Class, Outcome, UnknownCause};
use crate::ids::{BlobRef, CallId, LineageId, RuleId, RunId, Seq, Target, WallMs};
use crate::keys::{ContentKey, EffectKey, PolicyHash, SchemaHash, ScriptHash, Seed, StepKey};

/// Model version stamped into every event. A run whose `v` differs is never replayed.
pub const MODEL_VERSION: u16 = 1;

/// One entry of a run's log; identity is `(run, seq)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub run: RunId,
    pub seq: Seq,
    /// Wall time for display and timers; replay reads it only through the virtual clock.
    pub at: WallMs,
    pub v: u16,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Body {
    RunStarted {
        script: ScriptHash,
        input: BlobRef,
        mode: Mode,
        seed: Seed,
        policy: PolicyHash,
        lineage: LineageId,
    },
    Effect(EffectEvent),
    Finished {
        end: RunEnd,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Live,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunEnd {
    Completed(BlobRef),
    Failed(BlobRef),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "Intended is the most common variant; boxing it would allocate for most effect events"
)]
pub enum EffectEvent {
    /// Write-ahead record, committed before any byte goes upstream.
    Intended {
        call: CallId,
        step: StepKey,
        target: Target,
        class: Class,
        schema: SchemaHash,
        args: BlobRef,
        effect: EffectKey,
        content: ContentKey,
    },
    /// Refused by policy or a gateway limit; written instead of `Intended`.
    Denied {
        call: CallId,
        rule: RuleId,
    },
    Completed {
        call: CallId,
        outcome: Outcome,
    },
    Unknown {
        call: CallId,
        cause: UnknownCause,
    },
    Resolved {
        call: CallId,
        to: Resolution,
        by: Resolver,
    },
}

impl EffectEvent {
    pub fn call(&self) -> &CallId {
        match self {
            Self::Intended { call, .. }
            | Self::Denied { call, .. }
            | Self::Completed { call, .. }
            | Self::Unknown { call, .. }
            | Self::Resolved { call, .. } => call,
        }
    }
}

/// How an `Unknown` call was settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    Done(BlobRef),
    NotDone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolver {
    User,
}
