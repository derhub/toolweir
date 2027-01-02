//! Reads that only their server calls reads. Without a policy entry a tool is a write, so a dry
//! run would hold back every read of a new script. In a dry run, and only there, the user is
//! asked once whether such a tool may be sent as a read. The answer holds for every call of the
//! tool in that run, also for those that wait side by side.

use std::collections::HashSet;

use tw_model::{ApprovalReason, Body, Class, EffectEvent, SchemaHash, Target};
use tw_policy::Annotations;

use crate::history::PastState;
use crate::invoke::IssuedCall;
use crate::{Gateway, GatewayError, RunHandle, Settlement};

/// What the run was answered about claimed reads.
#[derive(Debug, Default)]
pub(crate) struct ClaimedReads {
    /// A changed tool is not the one the user said yes to.
    granted: HashSet<(Target, SchemaHash)>,
    /// A no holds whatever becomes of the tool, and against a yes to another of its calls.
    declined: HashSet<Target>,
}

impl ClaimedReads {
    pub(crate) fn record(&mut self, target: Target, schema: SchemaHash, approved: bool) {
        if approved {
            self.granted.insert((target, schema));
        } else {
            self.declined.insert(target);
        }
    }

    /// Whether the tool is sent as a read; `None` while nobody has said.
    fn answer(&self, target: &Target, schema: &SchemaHash) -> Option<bool> {
        if self.declined.contains(target) {
            return Some(false);
        }
        self.granted
            .contains(&(target.clone(), *schema))
            .then_some(true)
    }
}

/// What an admitted call is to a dry run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// What policy says it is.
    None,
    /// The user has to say first.
    Unanswered,
    /// The user agreed to send it as a read.
    Read,
}

/// Whether the server says that the tool only reads, and nothing against it.
pub(crate) fn says_it_reads(annotations: &Annotations) -> bool {
    annotations.read_only_hint == Some(true) && annotations.destructive_hint != Some(true)
}

impl Gateway {
    pub(crate) fn claim_of(
        &self,
        run: &RunHandle,
        target: &Target,
        schema: &SchemaHash,
        annotations: &Annotations,
    ) -> Claim {
        let is_unreviewed =
            matches!(target, Target::Tool { .. }) && self.policy.entry(target).is_none();
        if !run.dry_run || !is_unreviewed || !says_it_reads(annotations) {
            return Claim::None;
        }
        match run.history.borrow().claimed.answer(target, schema) {
            None => Claim::Unanswered,
            Some(true) => Claim::Read,
            Some(false) => Claim::None,
        }
    }

    /// The answer to the question the log holds for a claimed read, with the schema the user was
    /// shown. When it was given for another call of the tool, it is logged for this one too.
    pub(crate) fn claim_answer(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
    ) -> Result<Option<(bool, SchemaHash)>, GatewayError> {
        let Some(past) = issued.past.as_ref().filter(|past| past.claimed_read) else {
            return Ok(None);
        };
        let Some((_, schema)) = past.asked else {
            return Ok(None);
        };
        let answer = run.history.borrow().claimed.answer(&issued.target, &schema);
        let Some(approved) = answer else {
            return Ok(None);
        };
        if matches!(past.state, PastState::AwaitingApproval(_)) {
            let decided = EffectEvent::ApprovalDecided {
                call: issued.call.clone(),
                approved,
                args_digest: issued.digest,
            };
            self.append(&run.run, run.epoch, Body::Effect(decided))?;
        }
        Ok(Some((approved, schema)))
    }

    /// Records the question whether the tool of `issued` may be sent as a read in this run.
    pub(crate) fn ask_claimed(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        schema: SchemaHash,
    ) -> Result<Settlement, GatewayError> {
        let as_read = (Class::Read, schema, None);
        self.request_approval(run, issued, as_read, ApprovalReason::Policy, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_its_server_calls_destructive_does_not_claim_to_read() {
        let claims = [
            (Some(true), None),
            (Some(true), Some(false)),
            (Some(true), Some(true)),
            (Some(false), None),
            (None, Some(false)),
        ]
        .map(|(read_only_hint, destructive_hint)| {
            says_it_reads(&Annotations {
                read_only_hint,
                destructive_hint,
            })
        });

        assert_eq!(claims, [true, true, false, false, false]);
    }
}
