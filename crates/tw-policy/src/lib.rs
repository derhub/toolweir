//! The user's `policy.toml`, the classification of a call against it, and review records.
//! Policy is the only source of a tool's class; annotations may only tighten it.

mod classify;
mod file;
mod review;
mod template;

pub use classify::{Annotations, Classification, classify, disallowed_secret};
pub use file::{
    CallTemplate, DryRunStub, Policy, PolicyError, Probe, RootPolicy, ToolPolicy, UpstreamKeySlot,
};
pub use review::{Ask, Grant, Manifest, ManifestError, RequestedGrant, Review, ReviewKind};
pub use template::expand;
