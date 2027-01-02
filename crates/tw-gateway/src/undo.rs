//! What is known to reverse a write, and when a granted call is asked about.

use tw_model::{Class, Decision, SchemaHash, Target, Undo};
use tw_policy::{Annotations, Ask, CallTemplate, Classification, Grant, classify};

use crate::Gateway;

/// What a grant means under current policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantTerms {
    pub undo: Undo,
    /// Policy names the compensator a rollback would call, whatever the grant names.
    pub undo_by_policy: bool,
    /// Of a call the script makes: `Allow` sends it, `Approve` asks every time.
    pub decision: Decision,
}

impl Gateway {
    /// What reverses a write to `target`, sent while the tool had this `schema`. `reviewed` is
    /// the compensator that the review of the script that sends it declares. One that a rollback
    /// would refuse to call reverses nothing.
    pub(crate) fn known_undo(
        &self,
        target: &Target,
        schema: &SchemaHash,
        reviewed: Option<&CallTemplate>,
    ) -> Undo {
        if matches!(target, Target::Fs { .. }) {
            return Undo::RestoresFile;
        }
        match self.policy_compensator(target, schema).or(reviewed) {
            Some(template) if self.check_compensator(target, template).is_ok() => Undo::Declared,
            _ => Undo::NoneKnown,
        }
    }

    /// The compensator policy declares for `target`. A rollback takes it over that of a review.
    pub(crate) fn policy_compensator(
        &self,
        target: &Target,
        schema: &SchemaHash,
    ) -> Option<&CallTemplate> {
        self.policy.reviewed(target, schema)?.compensate.as_ref()
    }

    /// What becomes of a call policy would ask about once `grant`, which counts, covers it.
    /// A write is still asked about when nothing is known to undo it, unless policy, or else the
    /// grant, says when to ask.
    pub(crate) fn asked_when_granted(
        &self,
        grant: &Grant,
        class: Class,
        target: &Target,
    ) -> Decision {
        let entry = self.policy.reviewed(target, &grant.schema);
        let asks = match entry.and_then(|entry| entry.ask).or(grant.ask) {
            Some(Ask::EveryTime) => true,
            Some(Ask::Once) => false,
            None => {
                let undo = self.known_undo(target, &grant.schema, grant.compensate.as_ref());
                class == Class::Write && undo == Undo::NoneKnown
            }
        };
        if asks {
            Decision::Approve
        } else {
            Decision::Allow
        }
    }

    /// What `grant` means now, for showing it.
    pub fn grant_terms(&self, grant: &Grant) -> GrantTerms {
        let target = Target::Tool {
            server: grant.server.clone(),
            tool: grant.tool.clone(),
        };
        let annotations = Annotations {
            destructive_hint: Some(grant.destructive),
            ..Annotations::default()
        };
        let Classification { class, decision } =
            classify(&self.policy, &target, &grant.schema, &annotations);
        GrantTerms {
            undo: self.known_undo(&target, &grant.schema, grant.compensate.as_ref()),
            undo_by_policy: self.policy_compensator(&target, &grant.schema).is_some(),
            decision: match decision {
                Decision::Approve => self.asked_when_granted(grant, class, &target),
                decided => decided,
            },
        }
    }
}
