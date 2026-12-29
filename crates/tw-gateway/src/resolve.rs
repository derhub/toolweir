//! Settling writes whose outcome is unknown: by the user's word, by one resend under the
//! upstream key the write was first sent with, or by a probe that shows its effect.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Value, json};
use tw_model::{
    Body, CallId, Class, Decision, EffectEvent, EffectKey, Event, LineageId, Mode, Resolution,
    Resolver, RunId, ServerName, StepKey, Target, UnknownCause,
};
use tw_policy::{
    Annotations, Probe, ToolPolicy, UpstreamKeySlot, classify, disallowed_secret, expand,
};
use tw_store::{Appended, CircuitBreakerConfig, Epoch, RepeatCheck, StoreError};
use tw_upstream::{ListError, SendError, ServerConfig};

use crate::failpoint::{self, Failpoint};
use crate::invoke::{
    Binding, Intent, MAX_BACKOFF, UNLISTED_RULE, breaker_config, holds_marker, listed,
};
use crate::saga::reversed_run;
use crate::{CallRequest, Delivered, Gateway, GatewayError, Recovered, Start, lease_ttl, now};

/// The script every probe run records.
const PROBE_SCRIPT: &str = "tw.call(probe, args)";
/// A write is not probed again sooner, so a burst of commands does not hammer its server.
const PROBE_INTERVAL_MS: i64 = 5 * 60 * 1000;
const HOUR_MS: i64 = 60 * 60 * 1000;
/// For a server whose own breaker is off: settling runs at the start of most commands, and
/// a server that hangs would delay each of them by its call timeout.
const SETTLE_BREAKER: CircuitBreakerConfig = CircuitBreakerConfig {
    circuit_breaker_threshold: 1,
    circuit_breaker_cooldown_ms: 5 * 60 * 1000,
};

/// What the user says became of a call whose outcome is unknown.
#[derive(Debug, Clone, Copy)]
pub enum Verdict<'a> {
    /// It was applied; the script receives this result.
    Done(&'a Value),
    /// It was not applied; resuming the run sends it as a new attempt.
    NotDone,
}

/// A write settled as not done although its file could not be looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unchecked {
    pub target: Target,
    /// Why not, as the rule a script's call to it would be refused by.
    pub rule: &'static str,
}

/// Servers that did not answer while the unknown writes were being settled.
type Silent = BTreeSet<ServerName>;

/// An unknown write whose run this process holds.
struct Unsettled<'a> {
    run: &'a RunId,
    epoch: Epoch,
    events: &'a [Event],
    intent: &'a Intent,
    server: &'a ServerName,
    config: &'a ServerConfig,
    cause: UnknownCause,
    /// Of a compensator: the run it reverses a write of, also held.
    reverses: Option<(&'a RunId, Epoch)>,
}

/// What came of trying to resend an unknown write.
enum Resend {
    Done(Value),
    /// Sent once more, and its outcome is still unknown.
    Unknown(UnknownCause),
    /// Nothing was sent.
    NotResent,
}

/// A probe that may be sent, and the run it is sent in.
struct ProbeCall<'a> {
    probe: &'a Probe,
    lineage: LineageId,
    input: Value,
    request: CallRequest,
}

impl Gateway {
    /// Appends `Resolved { by: User }` for an `Unknown` call; any other state is refused
    /// naming the call. So is `NotDone` for a write the file shows was done: made again, it
    /// would save what it left itself as the contents an undo restores. Where the file
    /// cannot be looked at the user's word stands, and the caller has to tell them so.
    pub fn resolve(
        &self,
        run: &RunId,
        call: &CallId,
        verdict: Verdict<'_>,
    ) -> Result<Option<Unchecked>, GatewayError> {
        if self.store.borrow().read_run(run)?.is_empty() {
            return Err(StoreError::UnknownRun(run.clone()).into());
        }
        self.holding(run, |epoch| {
            let (to, next_attempt, unchecked) = match verdict {
                Verdict::Done(result) => {
                    let result = self.put_json(run, result)?;
                    (Resolution::Done(result), None, None)
                }
                Verdict::NotDone => {
                    let unchecked = self.refuse_if_reached(run, call)?;
                    let attempt = self.free_attempt(run, call)?;
                    (Resolution::NotDone, attempt, unchecked)
                }
            };
            let resolved = Body::Effect(EffectEvent::Resolved {
                call: call.clone(),
                to,
                by: Resolver::User,
                next_attempt,
            });
            self.append(run, epoch, resolved)?;
            Ok(unchecked)
        })
    }

    /// Refuses when its file shows that the unknown write `call` was done.
    fn refuse_if_reached(
        &self,
        run: &RunId,
        call: &CallId,
    ) -> Result<Option<Unchecked>, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        let intent = match self.last_intent(run, &events, call) {
            Ok(Some(intent)) if still_unknown(&events, &intent).is_some() => intent,
            Ok(_) | Err(GatewayError::ShreddedBlob { .. }) => return Ok(None),
            Err(err) => return Err(err),
        };
        match self.reached_file(&intent) {
            Ok(false) => Ok(None),
            Ok(true) => Err(GatewayError::AlreadyDone {
                run: run.clone(),
                call: call.clone(),
                target: intent.target,
            }),
            Err(rule) => Ok(Some(Unchecked {
                target: intent.target,
                rule,
            })),
        }
    }

    /// The first attempt of the call's step that the ledger holds no row for. `None` when
    /// the log has no send of the call.
    fn free_attempt(&self, run: &RunId, call: &CallId) -> Result<Option<u32>, GatewayError> {
        let store = self.store.borrow();
        let events = store.read_run(run)?;
        let lineage = events.iter().find_map(|event| match &event.body {
            Body::RunStarted { lineage, .. } => Some(lineage),
            _ => None,
        });
        let step = events.iter().rev().find_map(|event| match &event.body {
            Body::Effect(EffectEvent::Intended { call: of, step, .. }) if of == call => Some(step),
            _ => None,
        });
        let (Some(lineage), Some(step)) = (lineage, step) else {
            return Ok(None);
        };
        self.first_free_attempt(lineage, step).map(Some)
    }

    /// One past the highest attempt of `step` the ledger holds a row for: attempts are
    /// only ever added in order.
    pub(crate) fn first_free_attempt(
        &self,
        lineage: &LineageId,
        step: &StepKey,
    ) -> Result<u32, GatewayError> {
        let store = self.store.borrow();
        let mut attempt = 0;
        while store
            .effect(&EffectKey::derive(&self.key, lineage, step, attempt))?
            .is_some()
        {
            attempt += 1;
        }
        Ok(attempt)
    }

    /// Settles the unknown writes of unfinished runs that policy gives a way to settle:
    /// one resend under the recorded upstream key inside its dedup window, then a probe. For
    /// a file write that is a look at the file.
    /// Anything else, and any doubt, leaves a write unknown for the user. The write the
    /// user is `deciding` right now is left alone, as is a run a live process holds.
    ///
    /// `tell` gets each write that was settled, and as `Unknown` each that was resent and
    /// is still unknown, at once, so a later failure hides none. A server that does not
    /// answer is not tried again for the rest.
    pub async fn settle_unknowns(
        &self,
        deciding: Option<(&RunId, &CallId)>,
        mut tell: impl FnMut(Recovered),
    ) -> Result<(), GatewayError> {
        let unknown = self.store.borrow().unknown_writes()?;
        let mut silent = Silent::new();
        for (run, call) in unknown {
            if self.is_stopping() {
                break;
            }
            if deciding == Some((&run, &call)) {
                continue;
            }
            let outcome = self
                .settle_unknown(&run, &call, &mut silent)
                .await
                .map_err(|source| GatewayError::Settling {
                    run: run.clone(),
                    source: Box::new(source),
                })?;
            if let Some(outcome) = outcome {
                tell(Recovered { run, call, outcome });
            }
        }
        Ok(())
    }

    /// What became of the write, committed; `None` when it was neither settled nor resent.
    async fn settle_unknown(
        &self,
        run: &RunId,
        call: &CallId,
        silent: &mut Silent,
    ) -> Result<Option<Delivered>, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        // Without its arguments a write can be neither resent nor probed for.
        let intent = match self.last_intent(run, &events, call) {
            Ok(Some(intent)) => intent,
            Ok(None) | Err(GatewayError::ShreddedBlob { .. }) => return Ok(None),
            Err(err) => return Err(err),
        };
        let Some(server) = intent.target.server() else {
            return self.settle_file(run, &intent);
        };
        let Some(entry) = self
            .policy
            .reviewed(&intent.target, &intent.schema)
            .filter(|entry| entry.upstream_key.is_some() || entry.probe.is_some())
        else {
            return Ok(None);
        };
        let Some(config) = self.upstream.server(server).cloned() else {
            return Ok(None);
        };
        let breaker = settle_breaker(&config);
        if silent.contains(server) || !self.store.borrow().breaker_allows(server, breaker, now())? {
            return Ok(None);
        }
        let Some(epoch) = self.claim(run)? else {
            return Ok(None);
        };
        let settled = self
            .settle_claimed((run, epoch), &intent, entry, (server, &config), silent)
            .await;
        self.give_up(run, epoch, settled)
    }

    async fn settle_claimed(
        &self,
        (run, epoch): (&RunId, Epoch),
        intent: &Intent,
        entry: &ToolPolicy,
        (server, config): (&ServerName, &ServerConfig),
        silent: &mut Silent,
    ) -> Result<Option<Delivered>, GatewayError> {
        // Another process may have settled the call before the claim; from here only the
        // holder of the epoch may append.
        let events = self.store.borrow().read_run(run)?;
        let Some(cause) = still_unknown(&events, intent) else {
            return Ok(None);
        };
        // What the log and policy rule out is decided first, so a write nothing can settle
        // costs no secret lookup and no server start.
        let slot = entry
            .upstream_key
            .as_ref()
            .filter(|slot| may_resend(&events, intent, slot))
            .filter(|_| self.still_agreed(&events, intent, &Annotations::default()));
        let slot = match slot {
            Some(slot) if !self.sent_since(run, &events, intent)? => Some(slot),
            _ => None,
        };
        let probe = match &entry.probe {
            Some(probe) => self.probe_call(run, intent, server, probe)?,
            None => None,
        };
        if slot.is_none() && probe.is_none() {
            return Ok(None);
        }
        // The replies cannot be scrubbed without every secret; leave the write unknown
        // instead of blocking the command.
        if self.seed_scrubber().is_err() {
            return Ok(None);
        }
        // Covers the resend and every attempt of the probe.
        let ttl = (lease_ttl(config) + MAX_BACKOFF)
            .checked_mul(config.max_retries.saturating_add(2))
            .unwrap_or(Duration::from_secs(24 * 60 * 60));
        self.store
            .borrow_mut()
            .heartbeat(run, &self.owner, epoch, now(), ttl)?;

        let call = intent.call.clone();
        let mut left = None;
        if let Some(slot) = slot {
            let unknown = Unsettled {
                run,
                epoch,
                events: &events,
                intent,
                server,
                config,
                cause,
                reverses: None,
            };
            match self.resend_held(unknown, slot, silent).await? {
                Resend::Done(result) => return Ok(Some(Delivered::Ok { call, result })),
                Resend::Unknown(cause) => {
                    left = Some(Delivered::Unknown {
                        call: call.clone(),
                        cause,
                    });
                }
                Resend::NotResent => {}
            }
        }
        let Some(probe) = probe.filter(|_| !silent.contains(server)) else {
            return Ok(left);
        };
        let Some(found) = self.probe(probe, server, config, silent).await? else {
            return Ok(left);
        };
        self.resolve_done(run, epoch, &intent.call, &found, Resolver::Probe)?;
        Ok(Some(Delivered::Ok {
            call,
            result: found,
        }))
    }

    /// Whether policy still lets this write be sent as the reviewed tool it was sent to,
    /// and the user agreed where policy asks. Never with the redaction marker in it.
    fn still_agreed(&self, events: &[Event], intent: &Intent, annotations: &Annotations) -> bool {
        let current = classify(&self.policy, &intent.target, &intent.schema, annotations);
        let agreed = match current.decision {
            Decision::Allow => true,
            Decision::Approve => was_approved(events, intent),
            Decision::Deny => false,
        };
        let args = Value::Object(intent.args.clone());
        let secrets_allowed = tw_model::secret_handles(&args).is_ok_and(|secrets| {
            disallowed_secret(&self.policy, &intent.target, &intent.schema, &secrets).is_none()
        });
        current.class == Class::Write && agreed && secrets_allowed && !holds_marker(&intent.args)
    }

    /// Whether another run sent the same content after this write was first sent. A resend
    /// would then come after a send the user made knowing of this one.
    fn sent_since(
        &self,
        run: &RunId,
        events: &[Event],
        intent: &Intent,
    ) -> Result<bool, GatewayError> {
        let Some(check) = since_first_send(events, intent) else {
            return Ok(false);
        };
        let store = self.store.borrow();
        Ok(store.earlier_send(&intent.content, run, check)?.is_some())
    }

    /// The server did not answer: counted on its breaker, and not tried again in this pass.
    fn unanswered(
        &self,
        server: &ServerName,
        config: &ServerConfig,
        silent: &mut Silent,
    ) -> Result<(), GatewayError> {
        silent.insert(server.clone());
        let breaker = settle_breaker(config);
        Ok(self.store.borrow().breaker_failed(server, breaker, now())?)
    }

    pub(crate) fn resolve_done(
        &self,
        run: &RunId,
        epoch: Epoch,
        call: &CallId,
        result: &Value,
        by: Resolver,
    ) -> Result<(), GatewayError> {
        let blob = self.put_json(run, result)?;
        failpoint::hit(Failpoint::ResponseUncommitted);
        let resolved = Body::Effect(EffectEvent::Resolved {
            call: call.clone(),
            to: Resolution::Done(blob),
            by,
            next_attempt: None,
        });
        self.append(run, epoch, resolved)?;
        Ok(())
    }

    /// [`Self::resend`], for a compensator only while the run it reverses a write of is held
    /// as well.
    async fn resend_held(
        &self,
        unknown: Unsettled<'_>,
        slot: &UpstreamKeySlot,
        silent: &mut Silent,
    ) -> Result<Resend, GatewayError> {
        let Some(target) = reversed_run(unknown.events, &unknown.intent.call) else {
            return self.resend(&unknown, slot, silent).await;
        };
        let Some(epoch) = self.claim(target)? else {
            return Ok(Resend::NotResent);
        };
        let unknown = Unsettled {
            reverses: Some((target, epoch)),
            ..unknown
        };
        let resent = self.resend(&unknown, slot, silent).await;
        self.give_up(target, epoch, resent)
    }

    /// Sends the write once more with the key its first send carried, to the server and
    /// with the arguments that send had, when policy would still send it. Only a success
    /// settles it: an error reply or a failed send tells nothing about the first one, so
    /// the call is unknown again.
    async fn resend(
        &self,
        unknown: &Unsettled<'_>,
        slot: &UpstreamKeySlot,
        silent: &mut Silent,
    ) -> Result<Resend, GatewayError> {
        let Unsettled {
            run,
            epoch,
            events,
            intent,
            server,
            config,
            cause,
            reverses,
        } = *unknown;
        let Target::Tool { tool, .. } = &intent.target else {
            return Ok(Resend::NotResent);
        };
        // The upstream dedups per account: another server config or secret value may reach
        // one that never saw the key.
        let sent = intent.upstream_key.as_ref().and_then(|sent| sent.digest);
        let args = match self.bind(intent, None) {
            Binding::Bound { args, digest } if digest.is_some() && digest == sent => args,
            Binding::Bound { .. } | Binding::Failed(_) => return Ok(Resend::NotResent),
        };
        let conn = match self.connect(server).await {
            Ok(conn) => conn,
            Err(SendError::NeedsAuth { .. }) => return Ok(Resend::NotResent),
            Err(_) => {
                self.unanswered(server, config, silent)?;
                return Ok(Resend::NotResent);
            }
        };
        // The user may have logged in to another account while it was opened.
        if !matches!(self.bind(intent, Some(&conn)), Binding::Bound { digest, .. } if digest == sent)
        {
            return Ok(Resend::NotResent);
        }
        let tool = match listed(&conn, tool).await {
            Ok(tool) => tool,
            Err(ListError::NeedsAuth { .. }) => return Ok(Resend::NotResent),
            Err(ListError::Failed(_)) => {
                self.unanswered(server, config, silent)?;
                return Ok(Resend::NotResent);
            }
        };
        let still_allowed = tool.is_some_and(|(schema, annotations)| {
            schema == intent.schema && self.still_agreed(events, intent, &annotations)
        });
        if !still_allowed || !self.take_rate_slot((server, config))? {
            return Ok(Resend::NotResent);
        }
        // Connecting and listing took time the window may not have had left.
        let Some(check) =
            since_first_send(events, intent).filter(|_| may_resend(events, intent, slot))
        else {
            return Ok(Resend::NotResent);
        };

        let logged =
            self.store
                .borrow_mut()
                .append_send(run, epoch, intent.event(sent), check, reverses)?;
        match logged {
            Appended::Recorded(_) => {}
            Appended::DuplicateBlocked | Appended::Repeats(_) => return Ok(Resend::NotResent),
        }
        failpoint::hit(Failpoint::IntentCommitted);
        let reply = conn.call(&intent.target, &args).await;
        failpoint::hit(Failpoint::SendReturned);
        if reply.is_ok() {
            self.store.borrow().breaker_succeeded(server)?;
        } else {
            self.unanswered(server, config, silent)?;
        }
        let cause = match reply {
            Ok(reply) if !reply.is_error => {
                let result = self.scrubber.borrow().scrub_json(&reply.result);
                let by = Resolver::UpstreamKeyRetry;
                self.resolve_done(run, epoch, &intent.call, &result, by)?;
                return Ok(Resend::Done(result));
            }
            Err(SendError::Unknown { cause, .. }) => cause,
            Ok(_) | Err(SendError::NotSent(_) | SendError::NeedsAuth { .. }) => cause,
        };
        let unknown = EffectEvent::Unknown {
            call: intent.call.clone(),
            cause,
        };
        self.append(run, epoch, Body::Effect(unknown))?;
        Ok(Resend::Unknown(cause))
    }

    /// The probe to send for the write; `None` when it may not be sent now, or its answer
    /// would prove nothing.
    fn probe_call<'a>(
        &self,
        run: &RunId,
        intent: &Intent,
        server: &ServerName,
        probe: &'a Probe,
    ) -> Result<Option<ProbeCall<'a>>, GatewayError> {
        let target = Target::Tool {
            server: server.clone(),
            tool: probe.tool.clone(),
        };
        let allowed_read = self.policy.entry(&target).is_some_and(|entry| {
            entry.class == Some(Class::Read)
                && entry.decision == Some(Decision::Allow)
                && entry.schema.is_some()
        });
        let key = intent.upstream_key.as_ref().map(|sent| sent.key.as_str());
        let args = expand(&probe.args, &intent.args, key, None);
        let Some(args) = args.filter(|_| allowed_read) else {
            return Ok(None);
        };
        let lineage = LineageId::parse(format!("probe-{run}-{}", intent.call))?;
        let probed_lately = self.store.borrow().list_runs()?.iter().any(|earlier| {
            let age = now().get().saturating_sub(earlier.started_at.get());
            earlier.lineage == lineage && age < PROBE_INTERVAL_MS
        });
        if probed_lately {
            return Ok(None);
        }
        Ok(Some(ProbeCall {
            probe,
            lineage,
            input: json!({ "probes": { "run": run, "call": intent.call } }),
            request: CallRequest {
                target,
                args,
                label: None,
            },
        }))
    }

    /// Asks the declared read whether the write was done, in a run of its own that never
    /// prompts. `None` when it does not show the effect, which proves nothing: the write
    /// may still be in flight or not visible yet.
    async fn probe(
        &self,
        call: ProbeCall<'_>,
        server: &ServerName,
        config: &ServerConfig,
        silent: &mut Silent,
    ) -> Result<Option<Value>, GatewayError> {
        let start = Start {
            source: PROBE_SCRIPT,
            input: &call.input,
            module: None,
            mode: Mode::Live,
            fork: None,
            supersedes: None,
        };
        let mut handle = self.start(Some(call.lineage), &start)?;
        handle.suspends = true;
        let result = match self.invoke(&handle, call.request).await? {
            Delivered::Ok { result, .. } => result,
            other => {
                match other {
                    Delivered::Denied { rule, .. } if rule.as_str() == UNLISTED_RULE => {
                        self.unanswered(server, config, silent)?;
                    }
                    Delivered::NotSent { .. } | Delivered::Unknown { .. } => {
                        if config.circuit_breaker_threshold == 0 {
                            self.unanswered(server, config, silent)?;
                        } else {
                            // The send loop has counted it on the server's own breaker.
                            silent.insert(server.clone());
                        }
                    }
                    _ => {}
                }
                self.finish(&handle, Err("the probe got no answer"))?;
                return Ok(None);
            }
        };
        self.finish(&handle, Ok(&result))?;
        let found = result
            .get("structuredContent")
            .and_then(|answer| call.probe.found(answer));
        Ok(found.map(|found| {
            json!({
                "content": [{ "type": "text", "text": found.to_string() }],
                "structuredContent": found,
            })
        }))
    }
}

/// Why the write is unknown; `None` when its last event says otherwise.
pub(crate) fn still_unknown(events: &[Event], intent: &Intent) -> Option<UnknownCause> {
    let last = events.iter().rev().find_map(|event| match &event.body {
        Body::Effect(effect) if *effect.call() == intent.call => Some(effect),
        _ => None,
    });
    match last {
        Some(EffectEvent::Unknown { cause, .. }) => Some(*cause),
        _ => None,
    }
}

/// The log from the first send of the write under its current effect key.
fn from_first_send<'a>(events: &'a [Event], intent: &Intent) -> Option<&'a [Event]> {
    let first = events.iter().position(|event| {
        matches!(&event.body, Body::Effect(EffectEvent::Intended { call, effect, .. })
            if *call == intent.call && *effect == intent.effect)
    })?;
    Some(&events[first..])
}

/// Holds a resend back for what other runs sent since the write's first send. Nobody is
/// asked about a resend, so there is no accepted send. An older send whose state changed
/// since counts too, because the ledger keeps only the time of the last change.
fn since_first_send(events: &[Event], intent: &Intent) -> Option<RepeatCheck<'static>> {
    Some(RepeatCheck {
        since: from_first_send(events, intent)?[0].at,
        accepted: None,
    })
}

/// The breaker settling obeys.
fn settle_breaker(config: &ServerConfig) -> CircuitBreakerConfig {
    match config.circuit_breaker_threshold {
        0 => SETTLE_BREAKER,
        _ => breaker_config(config),
    }
}

/// Whether the upstream still dedups the write: its first send carried a key in the
/// `slot` policy names now, is younger than the window, and was not resent yet.
fn may_resend(events: &[Event], intent: &Intent, slot: &UpstreamKeySlot) -> bool {
    if intent.upstream_key.as_ref().map(|sent| &sent.arg) != Some(&slot.arg) {
        return false;
    }
    let Some(sends) = from_first_send(events, intent) else {
        return false;
    };
    let unknowns = sends
        .iter()
        .filter(|event| {
            matches!(&event.body, Body::Effect(EffectEvent::Unknown { call, .. })
                if *call == intent.call)
        })
        .count();
    let age = now().get().saturating_sub(sends[0].at.get());
    unknowns == 1 && (0..i64::from(slot.window_hours) * HOUR_MS).contains(&age)
}

/// Whether the user approved the call as this class of this tool. A send after the
/// question means they did.
fn was_approved(events: &[Event], intent: &Intent) -> bool {
    events.iter().any(|event| {
        matches!(&event.body, Body::Effect(EffectEvent::ApprovalRequested { call, class, schema, .. })
            if *call == intent.call && *class == intent.class && *schema == intent.schema)
    })
}
