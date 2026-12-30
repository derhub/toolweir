//! The user's decision on a call a suspended run waits for.

use std::path::PathBuf;

use serde_json::{Map, Value};
use tw_model::{
    ApprovalReason, ArgsDigest, Body, CallId, Class, EffectEvent, Event, RunId, SchemaHash, Target,
};
use tw_store::StoreError;

use crate::script::is_finished;
use crate::{ApprovalRequest, EarlierWrite, Gateway, GatewayError};

/// One undecided approval request, as the log holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingApproval {
    pub run: RunId,
    pub call: CallId,
    target: Target,
    args: Map<String, Value>,
    class: Class,
    schema: SchemaHash,
    directory: Option<PathBuf>,
    args_digest: ArgsDigest,
    reason: ApprovalReason,
    claimed_read: bool,
    /// What the parent of a forked run sent, when `reason` is `Changed`.
    earlier_args: Map<String, Value>,
}

impl PendingApproval {
    pub fn request(&self) -> ApprovalRequest<'_> {
        ApprovalRequest {
            target: &self.target,
            args: &self.args,
            class: self.class,
            schema: self.schema,
            directory: self.directory.as_deref(),
            repeats: match &self.reason {
                ApprovalReason::Repeats(from) | ApprovalReason::CarriedOver { from, .. } => {
                    Some(from)
                }
                ApprovalReason::Policy
                | ApprovalReason::Changed(_)
                | ApprovalReason::NotInParent => None,
            },
            carried_over: matches!(self.reason, ApprovalReason::CarriedOver { .. }),
            claimed_read: self.claimed_read,
            not_in_parent: self.reason == ApprovalReason::NotInParent,
            changed: match &self.reason {
                ApprovalReason::Changed(changed) => Some(EarlierWrite {
                    sent: &changed.from,
                    args: &self.earlier_args,
                }),
                ApprovalReason::Policy
                | ApprovalReason::Repeats(_)
                | ApprovalReason::CarriedOver { .. }
                | ApprovalReason::NotInParent => None,
            },
        }
    }
}

impl Gateway {
    /// The request `call` waits on; refused when it waits for nothing.
    pub fn pending_approval(
        &self,
        run: &RunId,
        call: &CallId,
    ) -> Result<PendingApproval, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        if events.is_empty() {
            return Err(StoreError::UnknownRun(run.clone()).into());
        }
        if is_finished(&events) {
            return Err(GatewayError::Finished(run.clone()));
        }
        let last = events
            .iter()
            .rev()
            .find_map(|Event { body, .. }| match body {
                Body::Effect(effect) if effect.call() == call => Some(effect),
                _ => None,
            });
        let none_pending = || GatewayError::NoApprovalPending {
            run: run.clone(),
            call: call.clone(),
        };
        let Some(EffectEvent::ApprovalRequested {
            step,
            class,
            schema,
            args,
            args_digest,
            reason,
            directory,
            claimed_read,
            ..
        }) = last
        else {
            return Err(none_pending());
        };
        let Value::Object(args) = self.blob_json(run, *args)? else {
            return Err(none_pending());
        };
        let earlier_args = match reason {
            ApprovalReason::Changed(changed) => self.blob_json(run, changed.args)?,
            ApprovalReason::Policy
            | ApprovalReason::Repeats(_)
            | ApprovalReason::CarriedOver { .. }
            | ApprovalReason::NotInParent => Value::Null,
        };
        Ok(PendingApproval {
            run: run.clone(),
            call: call.clone(),
            target: step.target().clone(),
            args,
            class: *class,
            schema: *schema,
            directory: directory.clone(),
            args_digest: *args_digest,
            reason: reason.clone(),
            claimed_read: *claimed_read,
            earlier_args: earlier_args.as_object().cloned().unwrap_or_default(),
        })
    }

    /// Records the decision on exactly the request the user was shown. The run stays
    /// suspended until it is resumed.
    pub fn decide(&self, shown: &PendingApproval, approved: bool) -> Result<(), GatewayError> {
        let run = &shown.run;
        self.holding(run, |epoch| {
            if self.pending_approval(run, &shown.call)? != *shown {
                return Err(GatewayError::ApprovalChanged {
                    run: run.clone(),
                    call: shown.call.clone(),
                });
            }
            let decided = EffectEvent::ApprovalDecided {
                call: shown.call.clone(),
                approved,
                args_digest: shown.args_digest,
            };
            self.append(run, epoch, Body::Effect(decided))
        })?;
        Ok(())
    }
}
