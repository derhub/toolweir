//! Class and decision of one call. Default Write; annotations are untrusted and may
//! only tighten (MCP 2026-07-28 Tools).

use std::collections::BTreeSet;

use tw_model::{Class, Decision, SchemaHash, SecretName, Target};

use crate::file::Policy;
use crate::review::Ask;

/// The upstream's tool annotations, as listed; never a reason to relax.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Annotations {
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub class: Class,
    pub decision: Decision,
}

/// Unreviewed calls: Write, and approval before every send.
const UNREVIEWED: Classification = Classification {
    class: Class::Write,
    decision: Decision::Approve,
};

/// An entry applies in full only while its pinned `schema` equals the tool's current
/// hash. An entry with no pin or a stale pin is unclassified: Write, and its
/// decision raised to at least `approve`, so a `deny` still holds.
/// `readOnlyHint` is never read; `destructiveHint: true` raises `allow` to `approve`,
/// and so does `ask = "every_time"`.
/// Resources and prompts are retrieval methods by protocol, so they are Reads. A file is
/// taken to be written, because only the arguments of a call say that it is a read.
pub fn classify(
    policy: &Policy,
    target: &Target,
    schema: &SchemaHash,
    annotations: &Annotations,
) -> Classification {
    if let Target::Fs { root, .. } = target {
        return Classification {
            class: Class::Write,
            decision: policy.root(root).map_or(Decision::Deny, |root| root.write),
        };
    }
    if !matches!(target, Target::Tool { .. }) {
        return Classification {
            class: Class::Read,
            decision: policy.retrieval(target),
        };
    }
    let reviewed = match (policy.reviewed(target, schema), policy.entry(target)) {
        (_, None) => UNREVIEWED,
        (Some(entry), _) => {
            let decision = entry.decision.unwrap_or(Decision::Approve);
            Classification {
                class: entry.class.unwrap_or(Class::Write),
                decision: match entry.ask {
                    Some(Ask::EveryTime) => decision.max(Decision::Approve),
                    Some(Ask::Once) | None => decision,
                },
            }
        }
        (None, Some(entry)) => Classification {
            class: Class::Write,
            decision: entry
                .decision
                .unwrap_or(Decision::Approve)
                .max(Decision::Approve),
        },
    };
    if annotations.destructive_hint == Some(true) {
        return Classification {
            decision: reviewed.decision.max(Decision::Approve),
            ..reviewed
        };
    }
    reviewed
}

/// The first of `names` that a call to `target` may not carry. A secret is allowed only
/// by an entry whose pinned `schema` equals the tool's current hash, so a changed or
/// unlisted tool never receives one.
pub fn disallowed_secret<'a>(
    policy: &Policy,
    target: &Target,
    schema: &SchemaHash,
    names: &'a BTreeSet<SecretName>,
) -> Option<&'a SecretName> {
    let allowed = policy
        .reviewed(target, schema)
        .map(|entry| entry.secrets.as_slice())
        .unwrap_or_default();
    names.iter().find(|name| !allowed.contains(name))
}
