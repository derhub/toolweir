//! Pure types of the event-sourced core: the event envelope and bodies, step and
//! effect keys, call classification, and identifiers. Nothing here performs I/O.

pub mod class;
pub mod event;
pub mod fork;
pub mod ids;
pub mod keys;
pub mod numbers;
pub mod secret;

pub use class::{Class, Decision, Outcome, Undo, UnknownCause};
pub use event::{
    ApprovalReason, Body, ChangedWrite, Compensation, EarlierSend, EffectEvent, Event, Held,
    Issued, MODEL_VERSION, Mode, Replaced, Resolution, Resolver, RunEnd, ScriptRun, ScriptVerdict,
    SentKey, WaitEvent, Waiting,
};
pub use fork::{Disposition, ForkOrigin};
pub use ids::{
    BlobRef, CallId, FilePath, IdentifierError, LineageId, PromptName, ResourceUri, RootName,
    RuleId, RunId, ScriptName, SecretName, Seq, ServerName, SignalId, SignalName, StepLabel,
    Target, ToolName, WallMs,
};
pub use keys::{
    ArgsDigest, ContentKey, DigestKey, EffectKey, HashParseError, MasterKey, ModuleHash,
    PolicyHash, ReviewHash, SchemaHash, ScriptHash, Seed, SendDigest, StepAssigner, StepKey,
    UpstreamKey,
};
pub use numbers::{large_integers_as_strings, rounded_number, unsafe_number};
pub use secret::{
    HANDLE_KEY, HTTP_TOKEN_ENV, HTTP_TOKEN_ENVS, HandleError, map_handles, secret_handles,
};
