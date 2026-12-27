//! What a run's log holds for each call, for a resume to match the replayed script
//! against. A call is identified by its issue position, which its id carries, and must
//! have the same step and content there.

use std::collections::{BTreeMap, VecDeque};

use tw_model::{
    ApprovalReason, Body, CallId, Class, ContentKey, EarlierSend, EffectEvent, Event, Outcome,
    Resolution, RuleId, RunId, SchemaHash, Seq, StepKey, UnknownCause, WallMs,
};

use crate::{Delivered, Gateway, GatewayError, Settlement};

/// The rule a declined approval is delivered with.
pub(crate) const DECLINED: &str = "approval:declined";

#[derive(Debug, Default)]
pub(crate) struct History {
    calls: BTreeMap<u32, PastCall>,
    /// Outcomes not yet delivered again, in the order their events were committed.
    settled: VecDeque<(u32, Settlement)>,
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
    /// The attempt fixed when the call was resolved as not done.
    pub(crate) attempt: Option<u32>,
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
        let mut endings: BTreeMap<u32, (Seq, WallMs, CallId, Ending)> = BTreeMap::new();
        for event in events {
            let Body::Effect(effect) = &event.body else {
                continue;
            };
            let id = position(effect.call()).ok_or_else(corrupt)?;
            let identity = match effect {
                EffectEvent::Intended { step, content, .. } => Some((step.clone(), *content)),
                EffectEvent::ApprovalRequested {
                    step, args_digest, ..
                } => Some((
                    step.clone(),
                    ContentKey::derive(&self.key, step.target(), args_digest),
                )),
                EffectEvent::Denied { issued, .. } => issued.as_ref().map(|issued| {
                    let target = issued.step.target();
                    let content = ContentKey::derive(&self.key, target, &issued.args_digest);
                    (issued.step.clone(), content)
                }),
                _ => None,
            };
            if let Some((step, content)) = identity {
                calls.entry(id).or_insert(PastCall {
                    step,
                    content,
                    state: PastState::Sendable,
                    class: None,
                    asked: None,
                    repeats: None,
                    attempt: None,
                });
            }
            let call = calls.get_mut(&id).ok_or_else(corrupt)?;
            let ending = match effect {
                EffectEvent::Intended { class, .. } => {
                    call.class = Some(*class);
                    None
                }
                EffectEvent::ApprovalRequested {
                    class,
                    schema,
                    reason,
                    ..
                } => {
                    call.state = PastState::AwaitingApproval(event.at);
                    call.class = Some(*class);
                    call.asked = Some((*class, *schema));
                    if let ApprovalReason::Repeats(earlier) = reason {
                        call.repeats = Some(earlier.clone());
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
        let settled = ordered
            .into_iter()
            .map(|(id, (_, at, call, ending))| {
                let delivered = self.replayed(run, call, ending)?;
                Ok((id, Settlement { at, delivered }))
            })
            .collect::<Result<_, GatewayError>>()?;
        Ok(History { calls, settled })
    }

    fn replayed(
        &self,
        run: &RunId,
        call: CallId,
        ending: Ending,
    ) -> Result<Delivered, GatewayError> {
        Ok(match ending {
            Ending::Outcome(Outcome::Ok(blob), _) | Ending::ResolvedDone(blob) => Delivered::Ok {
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
