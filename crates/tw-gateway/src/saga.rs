//! Rolling a run back: the compensators policy, or else the review of the script that sent
//! them, declares for its writes, and for a file write the one that puts back what it
//! replaced, sent in reverse completion order in a run of their own, each an ordinary call of
//! the gateway.
//!
//! Everything that can be checked without sending is checked first, for every write, and a
//! write that cannot simply be compensated needs the user's word. A write counts as stuck
//! from before its compensator is sent until that is known to be done, and every try is the
//! next attempt of one step, so neither a crash nor a second rollback sends one twice.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use tw_model::{
    Body, CallId, Class, Compensation, EffectEvent, EffectKey, Event, LineageId, Mode, Outcome,
    RunId, StepKey, Target,
};
use tw_policy::expand;
use tw_store::{EffectState, Epoch, StoreError};

use crate::fork::{Applied, Fate, ParentCall, name, names};
use crate::invoke::{Reversal, holds_marker};
use crate::script::is_finished;
use crate::{
    CallRequest, Delivered, Gateway, GatewayError, LEASE_MARGIN, RunHandle, Start, committed_at,
    now,
};

/// The script every rollback run records.
const ROLLBACK_SCRIPT: &str = "tw.rollback(run)";

/// Which run to roll back, and what the user decided about writes that cannot simply be
/// compensated, by call id.
#[derive(Debug, Clone, Copy)]
pub struct RollbackRequest<'a> {
    pub run: &'a RunId,
    /// Call the compensator again although an earlier try did not succeed.
    pub retry: &'a [CallId],
    /// Leave these writes as they are.
    pub skip: &'a [CallId],
    /// The user reversed these writes by other means.
    pub compensated: &'a [CallId],
}

/// What a rollback did. Nothing is sent after a compensator that did not succeed.
#[derive(Debug, Clone, PartialEq)]
pub struct Rollback {
    /// The run the compensators were called in; `None` when there was nothing to do.
    pub run: Option<RunId>,
    /// The writes whose compensator was applied, in that order.
    pub compensated: Vec<CallId>,
    pub stuck: Option<Stuck>,
    pub left: Vec<Left>,
}

/// The write the rollback halted at.
#[derive(Debug, Clone, PartialEq)]
pub struct Stuck {
    pub call: CallId,
    /// What became of its compensator.
    pub outcome: Delivered,
}

/// A write no compensator can be called for, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub call: CallId,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    Retry,
    Skip,
    Compensated,
}

/// A compensator that may be sent, and the write it reverses.
struct Undo {
    write: CallId,
    effect: EffectKey,
    attempt: u32,
    request: CallRequest,
}

/// What a rollback is going to do.
#[derive(Default)]
struct Plan {
    /// The user's word on a write; nothing is sent for it.
    decided: Vec<(CallId, Compensation)>,
    undo: Vec<Undo>,
    left: Vec<Left>,
}

impl Gateway {
    /// Compensates the writes `request.run` sent that still stand, last completed first,
    /// and halts at the first compensator that does not succeed. The run is held meanwhile;
    /// one that has not finished ends, so it cannot go on with what is being undone. Refused
    /// with nothing recorded while a secret or stored login cannot be loaded.
    pub async fn rollback(&self, request: &RollbackRequest<'_>) -> Result<Rollback, GatewayError> {
        let run = request.run;
        if self.store.borrow().read_run(run)?.is_empty() {
            return Err(StoreError::UnknownRun(run.clone()).into());
        }
        // Nothing resumes a rollback, so none may start that could not record how it ended.
        self.seed_scrubber()?;
        let epoch = self
            .claim(run)?
            .ok_or_else(|| GatewayError::RunBusy(run.clone()))?;
        let done = self.rollback_claimed(request, epoch).await;
        // Compensators may have been sent, and the caller needs to know that more than this
        // error; a lease that cannot be given up expires.
        let _ = self.store.borrow_mut().release(run, &self.owner, epoch);
        done
    }

    async fn rollback_claimed(
        &self,
        request: &RollbackRequest<'_>,
        epoch: Epoch,
    ) -> Result<Rollback, GatewayError> {
        let run = request.run;
        self.settle_open_intents(run, epoch).await?;
        let events = self.store.borrow().read_run(run)?;
        let Some(Body::RunStarted { lineage, .. }) = events.first().map(|event| &event.body) else {
            return Err(StoreError::UnknownRun(run.clone()).into());
        };
        let plan = self.plan_rollback(request, epoch, lineage, &events).await?;
        // One that has not finished still has to end, or it would go on.
        if plan.decided.is_empty() && plan.undo.is_empty() && is_finished(&events) {
            return Ok(Rollback {
                run: None,
                compensated: Vec::new(),
                stuck: None,
                left: plan.left,
            });
        }
        let start = Start {
            source: ROLLBACK_SCRIPT,
            input: &json!({ "rolls_back": run }),
            module: None,
            mode: Mode::Live,
            fork: None,
            supersedes: (!is_finished(&events)).then_some((run, epoch)),
        };
        let handle = self.start(Some(lineage.clone()), &start)?;
        let undone = self
            .undo(&handle, (run, epoch), plan.decided, plan.undo)
            .await;
        match undone {
            Ok((compensated, stuck)) => Ok(Rollback {
                run: Some(handle.run),
                compensated,
                stuck,
                left: plan.left,
            }),
            Err(source) => {
                // As above: the first error is the one to report.
                let _ = self.release(&handle);
                Err(GatewayError::Settling {
                    run: handle.run,
                    source: Box::new(source),
                })
            }
        }
    }

    /// Records the user's decisions, then calls the compensators one after the other. Each
    /// record and each send fails once another process has taken over `run`, the run being
    /// rolled back: it may have reversed the write, or the user may have told it something
    /// else.
    async fn undo(
        &self,
        handle: &RunHandle,
        (run, epoch): (&RunId, Epoch),
        decided: Vec<(CallId, Compensation)>,
        undo: Vec<Undo>,
    ) -> Result<(Vec<CallId>, Option<Stuck>), GatewayError> {
        for (write, by) in decided {
            self.record_compensation(handle, (run, epoch), write, by)?;
        }
        let mut compensated = Vec::new();
        for step in undo {
            self.keep_held(run, epoch)?;
            let write = step.write;
            let by = Compensation::Call;
            let id = self.record_compensation(handle, (run, epoch), write.clone(), by)?;
            let reversal = Reversal {
                of: step.effect,
                attempt: step.attempt,
                run: (run.clone(), epoch),
            };
            let issued = self.issue_compensation(id, step.request, reversal);
            let outcome = self.settle(handle, issued).await?.delivered;
            match outcome {
                Delivered::Ok { .. } => compensated.push(write),
                Delivered::Unknown { .. } => {
                    // The run stays open: it needs `toolweir resolve`, not a guess.
                    self.release(handle)?;
                    return Ok((
                        compensated,
                        Some(Stuck {
                            call: write,
                            outcome,
                        }),
                    ));
                }
                _ => {
                    let message = format!("the compensation of run {run} call {write} is stuck");
                    self.finish(handle, Err(&message))?;
                    return Ok((
                        compensated,
                        Some(Stuck {
                            call: write,
                            outcome,
                        }),
                    ));
                }
            }
        }
        self.finish(handle, Ok(&json!({ "compensated": compensated })))?;
        Ok((compensated, None))
    }

    fn keep_held(&self, run: &RunId, epoch: Epoch) -> Result<(), GatewayError> {
        let mut store = self.store.borrow_mut();
        Ok(store.heartbeat(run, &self.owner, epoch, now(), LEASE_MARGIN)?)
    }

    /// Logs what is done about `write` as the next call of the rollback, and returns its id.
    fn record_compensation(
        &self,
        handle: &RunHandle,
        (run, epoch): (&RunId, Epoch),
        write: CallId,
        by: Compensation,
    ) -> Result<CallId, GatewayError> {
        let position = handle.issued.get() + 1;
        handle.issued.set(position);
        let call = CallId::parse(format!("c-{position}"))?;
        let event = Body::Effect(EffectEvent::CompensationFor {
            call: call.clone(),
            compensates: (run.clone(), write),
            by,
        });
        let appended = self.store.borrow_mut().append_compensation(
            &handle.run,
            handle.epoch,
            event,
            (run, epoch),
        )?;
        committed_at(&handle.run, &appended)?;
        Ok(call)
    }

    /// Decides about every write of the run, or refuses naming those that need the user.
    async fn plan_rollback(
        &self,
        request: &RollbackRequest<'_>,
        epoch: Epoch,
        lineage: &LineageId,
        events: &[Event],
    ) -> Result<Plan, GatewayError> {
        let run = request.run;
        let is_rollback = events.iter().any(|event| {
            matches!(
                event.body,
                Body::Effect(EffectEvent::CompensationFor { .. })
            )
        });
        if is_rollback {
            return Err(refused(run, "it is itself a rollback"));
        }
        let calls = self.parent_calls(run, events)?;
        let unknown = calls
            .iter()
            .filter(|call| matches!(call.fate, Fate::Unknown) && call.class != Some(Class::Read));
        if let Some(names) = names(unknown) {
            let reason = format!(
                "the outcome of {names} is unknown; settle it first with toolweir resolve {run} <call> done|not-done"
            );
            return Err(refused(run, reason));
        }
        let mut choices = choices(request)?;
        let mut writes: Vec<(&ParentCall, &Applied)> = calls
            .iter()
            .filter_map(|call| match &call.fate {
                Fate::Applied(applied) if applied.class == Class::Write => Some((call, applied)),
                _ => None,
            })
            .collect();
        writes.sort_by_key(|(_, applied)| std::cmp::Reverse(applied.ended));

        let mut plan = Plan::default();
        let mut undecided = Vec::new();
        for (call, applied) in writes {
            let row = self.store.borrow().applied_effect(run, &call.id)?;
            let applied_here = applied.from.run == *run;
            let state = row.as_ref().map(|row| row.state);
            if applied_here && state == Some(EffectState::Compensated) {
                continue;
            }
            let reversible = matches!(state, Some(EffectState::Done | EffectState::CompStuck));
            let Some(row) = row.filter(|_| applied_here && reversible) else {
                let (from, sent_as) = (&applied.from.run, &applied.from.call);
                let reason = if applied_here {
                    "the tool reported an error, so what it changed is not known".to_owned()
                } else {
                    format!("run {from} sent it as {sent_as}; roll that run back to reverse it")
                };
                let call = call.id.clone();
                plan.left.push(Left { call, reason });
                continue;
            };
            let attempt = self.next_compensation(run, lineage, call, row.effect)?;
            let choice = choices.remove(&call.id);
            let tried = self.store.borrow().compensation_tried(run, &call.id)?;
            let found = match choice {
                Some(Choice::Skip) => {
                    plan.decided.push((call.id.clone(), Compensation::Skipped));
                    continue;
                }
                Some(Choice::Compensated) => {
                    plan.decided.push((call.id.clone(), Compensation::User));
                    continue;
                }
                None if tried => Err("an earlier try to compensate it did not succeed".to_owned()),
                None | Some(Choice::Retry) => {
                    self.keep_held(run, epoch)?;
                    self.sendable_compensator(run, events, call, applied)
                        .await?
                }
            };
            match found {
                Ok(request) => plan.undo.push(Undo {
                    write: call.id.clone(),
                    effect: row.effect,
                    attempt,
                    request,
                }),
                Err(why) => undecided.push(format!("{}: {why}", name(call))),
            }
        }
        if let Some(call) = choices.keys().next() {
            return Err(refused(
                run,
                format!("{call} is no write of it that still stands"),
            ));
        }
        if !undecided.is_empty() {
            let reason = format!(
                "say what to do with {}; use --retry, --skip, or --compensated",
                undecided.join("; ")
            );
            return Err(refused(run, reason));
        }
        Ok(plan)
    }

    /// The attempt the compensator of the write `effect` is sent as next. Refused while the
    /// last one may have been applied.
    fn next_compensation(
        &self,
        run: &RunId,
        lineage: &LineageId,
        call: &ParentCall,
        effect: EffectKey,
    ) -> Result<u32, GatewayError> {
        let step = StepKey::Compensation {
            target: call.step.target().clone(),
            of: effect,
        };
        let next = self.first_free_attempt(lineage, &step)?;
        let Some(last) = next.checked_sub(1) else {
            return Ok(next);
        };
        let last = EffectKey::derive(&self.key, lineage, &step, last);
        let row = self.store.borrow().effect(&last)?;
        let open =
            row.filter(|row| matches!(row.state, EffectState::Unknown | EffectState::Intended));
        let Some(open) = open else {
            return Ok(next);
        };
        let reason = format!(
            "whether {} was compensated is unknown; settle it first with toolweir resolve {} {} done|not-done",
            name(call),
            open.run,
            open.call
        );
        Err(refused(run, reason))
    }

    /// [`Self::compensator`], unless it is already known that it would be refused.
    async fn sendable_compensator(
        &self,
        run: &RunId,
        events: &[Event],
        call: &ParentCall,
        applied: &Applied,
    ) -> Result<Result<CallRequest, String>, GatewayError> {
        let request = match self.compensator(run, events, call, applied)? {
            Ok(request) => request,
            Err(why) => return Ok(Err(why.to_owned())),
        };
        let admitted = self.admit(&request.target, &request.args).await?;
        Ok(match admitted {
            Ok(_) => Ok(request),
            Err(rule) => Err(format!("its compensator would be refused ({rule})")),
        })
    }

    /// The call that reverses `call`, as current policy or else the review of its script
    /// declares it for the tool as it was when the write was sent, or the undo of a file
    /// write; or why there is none.
    fn compensator(
        &self,
        run: &RunId,
        events: &[Event],
        call: &ParentCall,
        applied: &Applied,
    ) -> Result<Result<CallRequest, &'static str>, GatewayError> {
        let intent = match self.last_intent(run, events, &call.id) {
            Ok(Some(intent)) => intent,
            Ok(None) | Err(GatewayError::ShreddedBlob { .. }) => {
                return Ok(Err("its arguments are no longer stored"));
            }
            Err(err) => return Err(err),
        };
        let Some(server) = intent.target.server() else {
            return self.file_undo(run, &intent);
        };
        let entry = self.policy.reviewed(&intent.target, &intent.schema);
        let template = match entry.and_then(|entry| entry.compensate.clone()) {
            None => self.reviewed_compensator(&intent)?,
            declared => declared,
        };
        let Some(template) = template else {
            return Ok(Err(match intent.review {
                Some(_) => {
                    "neither policy nor the review of its script declares a compensator for it"
                }
                None => "policy declares no compensator for it",
            }));
        };
        let target = Target::Tool {
            server: server.clone(),
            tool: template.tool.clone(),
        };
        // A read is sent again after an unknown outcome and holds no ledger row.
        let entry = self.policy.entry(&target);
        if entry.is_some_and(|entry| entry.class == Some(Class::Read)) {
            return Ok(Err("policy calls its compensator a read"));
        }
        let result = match applied.outcome {
            Outcome::Ok(blob) => match self.blob_json(run, blob) {
                Ok(result) => result,
                Err(GatewayError::ShreddedBlob { .. }) => {
                    return Ok(Err("its result is no longer stored"));
                }
                Err(err) => return Err(err),
            },
            _ => Value::Null,
        };
        let key = intent.upstream_key.as_ref().map(|sent| sent.key.as_str());
        let structured = result.get("structuredContent");
        let Some(args) = expand(&template.args, &intent.args, key, structured) else {
            return Ok(Err(
                "its compensator needs a value that its arguments and structured result do not have",
            ));
        };
        // The scrubbed text would name another object than the one the write made.
        if holds_marker(&args) {
            return Ok(Err("its compensator needs a value that was redacted"));
        }
        Ok(Ok(CallRequest {
            target,
            args,
            label: None,
        }))
    }
}

/// The run that the compensator `call` of a rollback reverses a write of.
pub(crate) fn reversed_run<'a>(events: &'a [Event], call: &CallId) -> Option<&'a RunId> {
    events.iter().find_map(|event| match &event.body {
        Body::Effect(EffectEvent::CompensationFor {
            call: by,
            compensates: (run, _),
            ..
        }) if by == call => Some(run),
        _ => None,
    })
}

/// The user's decisions by call; refused when a call has two.
fn choices<'a>(
    request: &RollbackRequest<'a>,
) -> Result<BTreeMap<&'a CallId, Choice>, GatewayError> {
    let mut choices = BTreeMap::new();
    for (calls, choice) in [
        (request.retry, Choice::Retry),
        (request.skip, Choice::Skip),
        (request.compensated, Choice::Compensated),
    ] {
        for call in calls {
            if choices.insert(call, choice).is_some() {
                let reason = format!("{call} is named more than once");
                return Err(refused(request.run, reason));
            }
        }
    }
    Ok(choices)
}

fn refused(run: &RunId, reason: impl Into<String>) -> GatewayError {
    GatewayError::NotReversible {
        run: run.clone(),
        reason: reason.into(),
    }
}
