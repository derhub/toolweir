//! What a run's log holds for each call and wait, for a resume to match the replayed script
//! against. A call is identified by its issue position, which its id carries, and must
//! have the same step and content there.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;

use tw_model::{
    ApprovalReason, Body, CallId, Class, ContentKey, EarlierSend, EffectEvent, Event, Issued,
    Outcome, Resolution, RuleId, RunId, SchemaHash, ScriptRun, Seq, StepKey, UnknownCause,
    WaitEvent, WallMs,
};

use crate::claimed::ClaimedReads;
use crate::waits::{PastWait, WaitRequest, requested, slept};
use crate::{Delivered, Gateway, GatewayError, Settlement};

/// The rule a declined approval is delivered with.
pub(crate) const DECLINED: &str = "approval:declined";

#[derive(Debug, Default)]
pub(crate) struct History {
    calls: BTreeMap<u32, PastCall>,
    waits: BTreeMap<u32, PastWait>,
    scripts: BTreeMap<u32, ScriptRun>,
    /// Outcomes not yet delivered again, in the order their events were committed.
    settled: VecDeque<(u32, Settlement)>,
    asked: HashMap<ContentKey, Asked>,
    pub(crate) claimed: ClaimedReads,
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
    /// The user was last asked whether to send it as the read its server says it is.
    pub(crate) claimed_read: bool,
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
    /// sends it. Also a declined claimed read, which is then held back as a write.
    Sendable,
}

/// The outcome event of one call or wait before its payload is read.
enum Ending {
    Slept,
    /// `None` when the signal did not come in time.
    Signal(Option<tw_model::BlobRef>),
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

    pub(crate) fn wait(&self, position: u32) -> Option<&PastWait> {
        self.waits.get(&position)
    }

    /// The `tw.run` at `position`.
    pub(crate) fn script(&self, position: u32) -> Option<&ScriptRun> {
        self.scripts.get(&position)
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
            ApprovalReason::Policy | ApprovalReason::Changed(_) | ApprovalReason::NotInParent => {}
        }
    }

    /// Takes in one event of the wait at `position`; how and when it ended, if it did.
    fn fold_wait(
        &mut self,
        position: u32,
        at: WallMs,
        event: &WaitEvent,
    ) -> Option<(WallMs, Ending)> {
        if let Some(request) = requested(event) {
            let wake_at = match event {
                WaitEvent::TimerSet { wake_at, .. } => Some(*wake_at),
                WaitEvent::SignalAwaited { wake_at, .. } => *wake_at,
                WaitEvent::TimerFired { .. } | WaitEvent::SignalReceived { .. } => None,
            };
            let wait = PastWait {
                request,
                wake_at,
                ended: false,
            };
            self.waits.insert(position, wait);
            return None;
        }
        // The store ends only a wait it has open.
        let wait = self.waits.get_mut(&position)?;
        wait.ended = true;
        if let WaitEvent::SignalReceived { payload, .. } = event {
            return Some((at, Ending::Signal(Some(*payload))));
        }
        let ending = match wait.request {
            WaitRequest::Sleep { .. } => Ending::Slept,
            WaitRequest::Signal { .. } => Ending::Signal(None),
        };
        Some((wait.wake_at.map_or(at, |due| due.max(at)), ending))
    }

    /// `None` when the run never asked about `content`.
    pub(crate) fn asked(&self, content: &ContentKey) -> Option<&Asked> {
        self.asked.get(content)
    }

    /// The highest issue position the log holds, 0 when it holds none.
    pub(crate) fn last_position(&self) -> u32 {
        let call = self.calls.last_key_value().map(|(last, _)| *last);
        let wait = self.waits.last_key_value().map(|(last, _)| *last);
        let script = self.scripts.last_key_value().map(|(last, _)| *last);
        call.max(wait).max(script).unwrap_or(0)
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
            let effect = match &event.body {
                Body::Effect(effect) => effect,
                Body::Wait(wait) => {
                    let id = position(wait.call()).ok_or_else(corrupt)?;
                    if let Some((at, ending)) = history.fold_wait(id, event.at, wait) {
                        endings.insert(id, (event.seq, at, wait.call().clone(), ending));
                    }
                    continue;
                }
                Body::ScriptRun(script) => {
                    let id = position(&script.call).ok_or_else(corrupt)?;
                    history.scripts.insert(id, script.clone());
                    continue;
                }
                _ => continue,
            };
            let id = position(effect.call()).ok_or_else(corrupt)?;
            if let Some((step, content)) = self.identity(effect) {
                calls.entry(id).or_insert(PastCall {
                    step,
                    content,
                    state: PastState::Sendable,
                    class: None,
                    asked: None,
                    claimed_read: false,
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
                    claimed_read,
                    ..
                } => {
                    call.directory.clone_from(directory);
                    call.claimed_read = *claimed_read;
                    call.state = PastState::AwaitingApproval(event.at);
                    call.class = Some(*class);
                    call.asked = Some((*class, *schema));
                    if !claimed_read {
                        history.ask(call.content, reason);
                    }
                    match reason {
                        ApprovalReason::Policy | ApprovalReason::NotInParent => {}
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
                EffectEvent::ApprovalDecided { approved, .. } if call.claimed_read => {
                    if let Some((_, schema)) = call.asked {
                        let target = call.step.target().clone();
                        history.claimed.record(target, schema, *approved);
                    }
                    None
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
            Ending::Slept => slept(call),
            Ending::Signal(payload) => self.received(run, call, payload)?,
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
