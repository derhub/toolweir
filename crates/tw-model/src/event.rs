//! The event envelope and the bodies a run's log holds.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::class::{Class, Outcome, Undo, UnknownCause};
use crate::fork::ForkOrigin;
use crate::ids::{
    BlobRef, CallId, LineageId, RuleId, RunId, ScriptName, Seq, ServerName, SignalId, SignalName,
    Target, WallMs,
};
use crate::keys::{
    ArgsDigest, ContentKey, EffectKey, ModuleHash, PolicyHash, ReviewHash, SchemaHash, ScriptHash,
    Seed, SendDigest, StepKey, UpstreamKey,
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
#[expect(
    clippy::large_enum_variant,
    reason = "most events are effects, and a box would only add an allocation to each"
)]
pub enum Body {
    RunStarted {
        script: ScriptHash,
        input: BlobRef,
        mode: Mode,
        seed: Seed,
        policy: PolicyHash,
        /// The guest module the run executes on. `None` for `toolweir call` runs and runs
        /// older than the sandbox, which are never replayed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<ModuleHash>,
        /// The script text; present exactly when `runtime` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<BlobRef>,
        lineage: LineageId,
        /// Present exactly in a forked run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<ForkOrigin>,
    },
    Effect(EffectEvent),
    Wait(WaitEvent),
    ScriptRun(ScriptRun),
    /// The run waits for the user, a timer, or a signal; no call is in flight and no guest
    /// exists.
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
    /// `toolweir approve` or `toolweir deny` on this call.
    Approval(CallId),
    /// `toolweir resolve` on this call, whose outcome is unknown.
    Resolution(CallId),
    /// The time `tw.sleep` ends at, the earliest when several do.
    Timer { call: CallId, wake_at: WallMs },
    /// `toolweir signal` with this name.
    Signal {
        call: CallId,
        name: SignalName,
        /// When the run goes on without it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_at: Option<WallMs>,
    },
    /// `toolweir oauth login` to the server of this call, of which nothing is logged.
    Auth {
        call: CallId,
        server: ServerName,
        /// The id of the login the server refused; `None` when there was none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login: Option<String>,
    },
}

impl Waiting {
    pub fn call(&self) -> &CallId {
        match self {
            Self::Approval(call)
            | Self::Resolution(call)
            | Self::Timer { call, .. }
            | Self::Signal { call, .. }
            | Self::Auth { call, .. } => call,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Live,
    /// Reads are sent; a write is recorded and never sent.
    DryRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunEnd {
    Completed(BlobRef),
    Failed(BlobRef),
    /// Replay issued other calls than the log holds; nothing was sent for it.
    Diverged,
    /// This fork took the unfinished run's place; the run is never resumed.
    Superseded(RunId),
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
        /// The idempotency key this send carries; `None` when policy names no slot.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upstream_key: Option<SentKey>,
        /// What a file write takes the place of; present exactly for one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaces: Option<Replaced>,
        /// The directory the root of a file call led to, symlinks resolved; present exactly
        /// for one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        directory: Option<PathBuf>,
        /// The review of the script that issued the call; `None` for one the run's own
        /// script issued.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        review: Option<ReviewHash>,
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
        /// As in `Intended`; approving allows the call only there.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        directory: Option<PathBuf>,
        /// Only the server says that the tool reads, and the question is whether this dry run
        /// may take its word. The answer covers every call of the tool in the run.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        claimed_read: bool,
    },
    /// Refusing ends the call, or holds a claimed read back as a write; approving lets the
    /// resumed run send it.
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
        /// What was not sent, for `DryRun`, which no `Intended` precedes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued: Option<Issued>,
        /// The write itself, for `DryRun`; absent from older events.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        held: Option<Held>,
    },
    /// A forked run took the call's outcome from its parent; nothing was sent.
    Reused {
        call: CallId,
        step: StepKey,
        content: ContentKey,
        class: Class,
        args: BlobRef,
        /// The send the outcome is from; its run is an ancestor when the parent had itself
        /// reused it.
        from: EarlierSend,
        /// `Ok` or `ToolError`, holding this run's copy of the result.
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
        /// With `NotDone`: the attempt the call is sent as next, one past the highest the
        /// ledger held. Absent from older events.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_attempt: Option<u32>,
    },
    /// What a rollback does about one write another run sent. The write counts as stuck from
    /// here until its compensator is done.
    CompensationFor {
        call: CallId,
        compensates: (RunId, CallId),
        by: Compensation,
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
            | Self::Reused { call, .. }
            | Self::Unknown { call, .. }
            | Self::Resolved { call, .. }
            | Self::CompensationFor { call, .. } => call,
        }
    }
}

/// A `tw.sleep` or `tw.signal`. It has a call id like an effect, taken from the same count,
/// so replay matches both by position; nothing is sent for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitEvent {
    TimerSet {
        call: CallId,
        /// How long the script asked to sleep; replay must ask for the same.
        ms: u64,
        wake_at: WallMs,
    },
    /// The sleep is over, or the signal did not come in time.
    TimerFired { call: CallId },
    SignalAwaited {
        call: CallId,
        name: SignalName,
        /// As `ms` of `TimerSet`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_at: Option<WallMs>,
    },
    SignalReceived {
        call: CallId,
        signal: SignalId,
        payload: BlobRef,
    },
}

impl WaitEvent {
    pub fn call(&self) -> &CallId {
        match self {
            Self::TimerSet { call, .. }
            | Self::TimerFired { call }
            | Self::SignalAwaited { call, .. }
            | Self::SignalReceived { call, .. } => call,
        }
    }
}

/// A `tw.run`. It has a call id from the same count as effects and waits. What the script
/// returned is not logged: replaying it on the outcomes of its own calls gives the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptRun {
    pub call: CallId,
    pub name: ScriptName,
    /// Replay must pass the same input.
    pub input: ArgsDigest,
    pub verdict: ScriptVerdict,
}

/// What the name given to `tw.run` stood for. A resumed run goes on with the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptVerdict {
    Reviewed {
        script: ScriptHash,
        review: ReviewHash,
    },
    Refused(RuleId),
}

/// Identity of one issued call. A label alone does not identify it: the same label with
/// other arguments is another call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issued {
    pub step: StepKey,
    pub args_digest: ArgsDigest,
}

/// A write a dry run held back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    /// With secret handles in place, and every secret and credential known then redacted: they
    /// are only shown, never sent.
    pub args: BlobRef,
    /// As known when the write was held back; policy may change later.
    pub undo: Undo,
}

/// An upstream key, where in the arguments it was put, and what was sent where. A resend is
/// a duplicate for the upstream only when all three are the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentKey {
    pub key: UpstreamKey,
    /// JSON Pointer into the arguments.
    pub arg: String,
    /// `None` when toolweir could not know all that was sent, and in older events; the write is
    /// then never resent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<SendDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalReason {
    Policy,
    /// Another run sent the same call recently. Policy may also want the approval.
    Repeats(EarlierSend),
    /// A forked run issued a write that looks like one its parent sent with other
    /// arguments. Asked even when policy allows the write.
    Changed(ChangedWrite),
    /// The user chose to send this write again when a run was forked, and that choice no
    /// longer sends it: it was for an earlier fork that did not take the write over, or this
    /// run has asked about the same content since. Asked even when policy allows the write.
    CarriedOver {
        from: EarlierSend,
        /// As [`ChangedWrite::attempt`].
        attempt: u32,
    },
    /// A forked run of an unedited script issued a write no run above it sent. Asked even
    /// when policy allows the write.
    NotInParent,
}

/// The parent's write a changed one is likely an edit of.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChangedWrite {
    pub from: EarlierSend,
    /// This run's copy of the arguments that write had.
    pub args: BlobRef,
    /// The attempt the call is sent as once approved: the first the ledger held no row for.
    pub attempt: u32,
}

/// A write another run sent.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EarlierSend {
    pub run: RunId,
    pub call: CallId,
    /// When that write last changed state.
    pub at: WallMs,
}

/// What was at the path of a file write before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Replaced {
    /// No file; the write creates it.
    Nothing,
    Contents(BlobRef),
}

/// How a write is dealt with by a rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compensation {
    /// The compensator that policy or the review of its script declares is called; its own
    /// `Intended` follows.
    Call,
    /// The user reversed the write by other means.
    User,
    /// The user leaves the write as it is.
    Skipped,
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
    /// The policy's probe found the write's effect.
    Probe,
    /// The upstream accepted a resend under the same upstream key.
    UpstreamKeyRetry,
}
