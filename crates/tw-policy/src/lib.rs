//! The user's `policy.toml` and the classification of a call against it.
//! Policy is the only source of a tool's class; annotations may only tighten it.

mod classify;
mod file;
mod template;

pub use classify::{Annotations, Classification, classify, disallowed_secret};
pub use file::{
    CallTemplate, DryRunStub, Policy, PolicyError, Probe, RootPolicy, ToolPolicy, UpstreamKeySlot,
};
pub use template::expand;
