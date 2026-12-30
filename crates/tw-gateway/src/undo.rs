//! What is known to reverse a write.

use tw_model::{SchemaHash, Target, Undo};

use crate::Gateway;

impl Gateway {
    /// What reverses a write to `target`, sent while the tool had this `schema`.
    pub(crate) fn known_undo(&self, target: &Target, schema: &SchemaHash) -> Undo {
        if matches!(target, Target::Fs { .. }) {
            return Undo::RestoresFile;
        }
        let entry = self.policy.reviewed(target, schema);
        match entry.and_then(|entry| entry.compensate.as_ref()) {
            Some(_) => Undo::Declared,
            None => Undo::NoneKnown,
        }
    }
}
