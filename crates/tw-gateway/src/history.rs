//! What a run's log holds for each call, for a resume to match the replayed script
//! against. A call is identified by its issue position, which its id carries, and must
//! have the same step and content there.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;

use tw_model::{
    ApprovalReason, Body, CallId, Class, ContentKey, EarlierSend, EffectEvent, Event, Issued,
    Outcome, Resolution, RuleId, RunId, SchemaHash, Seq, StepKey, UnknownCause, WallMs,
};

use crate::{Delivered, Gateway, GatewayError, Settlement};

/// The rule a declined approval is delivered with.
pub(crate) const DECLINED: &str = "approval:declined";

#[derive(Debug, Default)]
pub(crate) struct History {
    calls: BTreeMap<u32, PastCall>,
    /// Outcomes not yet delivered again, in the order their events were committed.
    settled: VecDeque<(u32, Settlement)>,
    asked: HashMap<ContentKey, Asked>,
}

/// What the run has asked the user about some content, in any of its calls.
#[derive(Debug, Clone, Default)]
pub(crate) struct Asked {
    /// The earlier send of the content the user was last shown.
    pub(crate) repeats: Option<EarlierSend>,
}

#[derive(Debug, Clone)]
pub(crate) struct PastCall {
    pub(crate) step: StepKey,
    pub(crate) content: ContentKey,
    pub(crate) state: PastState,
    /// The class it was last asked about or sent under.
    pub(crate) class: Option<Class>,
    /// The class and schema the user was last asked about. Once the state is
    /// `Sendable`, the user approved exactly these.
    pub(crate) asked: Option<(Class, SchemaHash)>,
    /// The earlier send the user was last shown; approving accepted it.
    pub(crate) repeats: Option<EarlierSend>,
    /// The attempt fixed when the call was resolved as not done, or shown as a changed or
    /// carried over write.
    pub(crate) attempt: Option<u32>,
    /// Of a file call: where its root led when it was last asked about or sent.
    pub(crate) directory: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PastState {
    Settled,
    AwaitingApproval(WallMs),
    Unknown(WallMs, UnknownCause),
    /// Approved, resolved as not done, or not sent with a retry left: the resumed run
    /// sends it.
    Sendable,
}

/// The outcome event of one call before its payload is read.
enum Ending {
    Outcome(Outcome, Option<tw_model::BlobRef>),
    ResolvedDone(tw_model::BlobRef),
    Denied(RuleId),
}

/// The issue position a call id carries.
pub(crate) fn position(call: &CallId) -> Option<u32> {
    call.as_str().strip_prefix("c-")?.parse().ok()
}

impl History {
    pub(crate) fn call(&self, position: u32) -> Option<&PastCall> {
        self.calls.get(&position)
    }

    pub(crate) fn next_settled(&mut self) -> Option<(u32, Settlement)> {
        self.settled.pop_front()
    }

    /// Whether the call at `position` has a result that is not delivered again yet.
    pub(crate) fn succeeded(&self, position: u32) -> bool {
        self.settled.iter().any(|(settled, outcome)| {
            *settled == position && matches!(outcome.delivered, Delivered::Ok { .. })
        })
    }

    /// Remembers that the user is asked about `content`.
    pub(crate) fn ask(&mut self, content: ContentKey, reason: &ApprovalReason) {
        let asked = self.asked.entry(content).or_default();
        match reason {
            ApprovalReason::Repeats(from) | ApprovalReason::CarriedOver { from, .. } => {
                asked.repeats = Some(from.clone());
            }
            ApprovalReason::Policy | ApprovalReason::Changed(_) => {}
        }
    }

    /// `None` when the run never asked about `content`.
    pub(crate) fn asked(&self, content: &ContentKey) -> Option<&Asked> {
        self.asked.get(content)
    }

    /// The highest issue position the log holds, 0 when it holds no call.
    pub(crate) fn last_position(&self) -> u32 {
        self.calls.last_key_value().map_or(0, |(last, _)| *last)
    }
}

impl Gateway {
    /// Folds `events` into the state each call was left in. An `Intended` without a
    /// terminal event must have been recovered first.
    pub(crate) fn history(&self, run: &RunId, events: &[Event]) -> Result<History, GatewayError> {
        let corrupt = || GatewayError::NotReplayable {
            run: run.clone(),
            reason: "its log holds a call this version cannot match",
        };
        let mut calls: BTreeMap<u32, PastCall> = BTreeMap::new();
        let mut history = History::default();
        let mut endings: BTreeMap<u32, (Seq, WallMs, CallId, Ending)> = BTreeMap::new();
        for event in events {
            let Body::Effect(effect) = &event.body else {
                continue;
            };
            let id = position(effect.call()).ok_or_else(corrupt)?;
            if let Some((step, content)) = self.identity(effect) {
                calls.entry(id).or_insert(PastCall {
                    step,
                    content,
                    state: PastState::Sendable,
                    class: None,
                    asked: None,
                    repeats: None,
                    attempt: None,
                    directory: None,
                });
            }
            let call = calls.get_mut(&id).ok_or_else(corrupt)?;
            let ending = match effect {
                EffectEvent::Intended {
                    class, directory, ..
                } => {
                    call.class = Some(*class);
                    call.directory.clone_from(directory);
                    None
                }
                EffectEvent::ApprovalRequested {
                    class,
                    schema,
                    reason,
                    directory,
                    ..
                } => {
                    call.directory.clone_from(directory);
                    call.state = PastState::AwaitingApproval(event.at);
                    call.class = Some(*class);
                    call.asked = Some((*class, *schema));
                    history.ask(call.content, reason);
                    match reason {
                        ApprovalReason::Policy => {}
                        ApprovalReason::Repeats(earlier) => call.repeats = Some(earlier.clone()),
                        ApprovalReason::Changed(changed) => call.attempt = Some(changed.attempt),
                        ApprovalReason::CarriedOver { from, attempt } => {
                            call.repeats = Some(from.clone());
                            call.attempt = Some(*attempt);
                        }
                    }
                    endings.remove(&id);
                    continue;
                }
                EffectEvent::ApprovalDecided { approved: true, .. } => None,
                EffectEvent::ApprovalDecided {
                    approved: false, ..
                } => Some(Ending::Denied(RuleId::parse(DECLINED)?)),
                EffectEvent::Denied { rule, .. } => Some(Ending::Denied(rule.clone())),
                EffectEvent::Completed {
                    will_retry: true, ..
                } => None,
                EffectEvent::Completed {
                    outcome, reason, ..
                } => Some(Ending::Outcome(*outcome, *reason)),
                EffectEvent::Reused { outcome, .. } => Some(Ending::Outcome(*outcome, None)),
                // Only a rollback logs it, and a rollback is never replayed.
                EffectEvent::CompensationFor { .. } => return Err(corrupt()),
                EffectEvent::Unknown { cause, .. } => {
                    call.state = PastState::Unknown(event.at, *cause);
                    endings.remove(&id);
                    continue;
                }
                EffectEvent::Resolved {
                    to, next_attempt, ..
                } => match to {
                    Resolution::Done(blob) => Some(Ending::ResolvedDone(*blob)),
                    Resolution::NotDone => {
                        call.attempt = *next_attempt;
                        None
                    }
                },
            };
            match ending {
                Some(ending) => {
                    call.state = PastState::Settled;
                    endings.insert(id, (event.seq, event.at, effect.call().clone(), ending));
                }
                None => {
                    call.state = PastState::Sendable;
                    endings.remove(&id);
                }
            }
        }
        let mut ordered: Vec<_> = endings.into_iter().collect();
        ordered.sort_by_key(|(_, (seq, ..))| *seq);
        history.settled = ordered
            .into_iter()
            .map(|(id, (_, at, call, ending))| {
                let delivered = self.replayed(run, call, ending)?;
                Ok((id, Settlement { at, delivered }))
            })
            .collect::<Result<_, GatewayError>>()?;
        history.calls = calls;
        Ok(history)
    }

    /// Which call an event that can be the first of its call is about.
    pub(crate) fn identity(&self, effect: &EffectEvent) -> Option<(StepKey, ContentKey)> {
        let content = |step: &StepKey, digest| ContentKey::derive(&self.key, step.target(), digest);
        match effect {
            EffectEvent::Intended { step, content, .. }
            | EffectEvent::Reused { step, content, .. } => Some((step.clone(), *content)),
            EffectEvent::ApprovalRequested {
                step, args_digest, ..
            } => Some((step.clone(), content(step, args_digest))),
            EffectEvent::Denied { issued, .. } | EffectEvent::Completed { issued, .. } => {
                let Issued { step, args_digest } = issued.as_ref()?;
                Some((step.clone(), content(step, args_digest)))
            }
            EffectEvent::ApprovalDecided { .. }
            | EffectEvent::Unknown { .. }
            | EffectEvent::Resolved { .. }
            | EffectEvent::CompensationFor { .. } => None,
        }
    }

    fn replayed(
        &self,
        run: &RunId,
        call: CallId,
        ending: Ending,
    ) -> Result<Delivered, GatewayError> {
        Ok(match ending {
            Ending::Outcome(Outcome::Ok(blob) | Outcome::DryRun(blob), _)
            | Ending::ResolvedDone(blob) => Delivered::Ok {
                call,
                result: self.blob_json(run, blob)?,
            },
            Ending::Outcome(Outcome::ToolError(blob), _) => Delivered::ToolError {
                call,
                result: self.blob_json(run, blob)?,
            },
            Ending::Outcome(Outcome::NotSent, reason) => {
                let reason = reason.map(|blob| self.blob_json(run, blob)).transpose()?;
                let reason = reason.as_ref().and_then(|reason| reason.as_str());
                Delivered::NotSent {
                    call,
                    reason: reason.unwrap_or_default().to_owned(),
                }
            }
            Ending::Denied(rule) => Delivered::Denied { call, rule },
        })
    }
}
