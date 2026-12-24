//! The event envelope and the bodies a run's log holds.

use serde::{Deserialize, Serialize};

use crate::class::{Class, Outcome, UnknownCause};
use crate::ids::{BlobRef, CallId, LineageId, RuleId, RunId, Seq, Target, WallMs};
use crate::keys::{
    ArgsDigest, ContentKey, EffectKey, ModuleHash, PolicyHash, SchemaHash, ScriptHash, Seed,
    StepKey,
};

/// Model version stamped into every event. A run whose `v` differs is never replayed.
/// Fields added since version 1 are optional and absent from older events; a run is
/// replayed only when it recorded `runtime`, so an older run needs no version bump.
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
        /// The guest module the run executes on. `None` for `tw call` runs and runs
        /// older than the sandbox, which are never replayed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<ModuleHash>,
        /// The script text; present exactly when `runtime` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<BlobRef>,
        lineage: LineageId,
    },
    Effect(EffectEvent),
    /// The run waits for the user; no call is in flight and no guest exists.
    Suspended {
        waiting: Waiting,
    },
    Resumed,
    Finished {
        end: RunEnd,
    },
}

/// What a suspended run waits for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Waiting {
    /// `tw approve` or `tw deny` on this call.
    Approval(CallId),
    /// `tw resolve` on this call, whose outcome is unknown.
    Resolution(CallId),
}

impl Waiting {
    pub fn call(&self) -> &CallId {
        match self {
            Self::Approval(call) | Self::Resolution(call) => call,
        }
    }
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
    /// Replay issued other calls than the log holds; nothing was sent for it.
    Diverged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    /// The call waits for the user's decision on exactly these arguments.
    ApprovalRequested {
        call: CallId,
        step: StepKey,
        class: Class,
        schema: SchemaHash,
        args: BlobRef,
        args_digest: ArgsDigest,
        reason: ApprovalReason,
    },
    /// Refusing ends the call; approving lets the resumed run send it.
    ApprovalDecided {
        call: CallId,
        approved: bool,
        args_digest: ArgsDigest,
    },
    /// Refused by policy, a gateway limit, or the ledger; written instead of `Intended`.
    Denied {
        call: CallId,
        rule: RuleId,
        /// What was refused, so replay can match it; absent from older events.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued: Option<Issued>,
    },
    Completed {
        call: CallId,
        outcome: Outcome,
        /// Why nothing was sent, for `NotSent`; replay delivers the same text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<BlobRef>,
        /// Set on a `NotSent` that is followed by another attempt. The script never saw
        /// it, so replay does not deliver it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        will_retry: bool,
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
            | Self::ApprovalRequested { call, .. }
            | Self::ApprovalDecided { call, .. }
            | Self::Denied { call, .. }
            | Self::Completed { call, .. }
            | Self::Unknown { call, .. }
            | Self::Resolved { call, .. } => call,
        }
    }
}

/// Identity of one issued call. A label alone does not identify it: the same label with
/// other arguments is another call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issued {
    pub step: StepKey,
    pub args_digest: ArgsDigest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalReason {
    Policy,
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
