//! `Gateway::invoke`: the ordered steps of one guarded call, and the send loop shared
//! with recovery. Arguments are logged and digested with secret handles in place; each
//! attempt binds the values after its `Intended` commits and only for its send.

use std::time::Duration;

use serde_json::{Map, Value};
use tw_model::{
    ApprovalReason, ArgsDigest, BlobRef, Body, CallId, Class, ContentKey, Decision, EffectEvent,
    EffectKey, Issued, LineageId, Outcome, RuleId, RunId, SchemaHash, StepKey, Target, ToolName,
    WallMs, secret_handles,
};
use tw_policy::{Annotations, Classification, classify, disallowed_secret};
use tw_store::{Appended, CircuitBreakerConfig, EffectState, Epoch};
use tw_upstream::{CallReply, Connection, SendError, ServerConfig};

use crate::failpoint::{self, Failpoint};
use crate::history::{DECLINED, PastCall, PastState};
use crate::{
    ApprovalRequest, CallRequest, Delivered, Gateway, GatewayError, RunHandle, Settlement,
    lease_ttl, now,
};

/// Longest wait between two send attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// One write-ahead intent and what each of its sends needs.
pub(crate) struct Intent {
    pub(crate) call: CallId,
    pub(crate) step: StepKey,
    pub(crate) target: Target,
    pub(crate) class: Class,
    pub(crate) schema: SchemaHash,
    pub(crate) args_blob: BlobRef,
    pub(crate) args: Map<String, Value>,
    pub(crate) effect: EffectKey,
    pub(crate) content: ContentKey,
    /// The listed hints the decision used; a fresh connection must list the same.
    pub(crate) annotations: Annotations,
}

/// A call with its identity fixed: position, step, and content.
#[derive(Debug)]
pub struct IssuedCall {
    call: CallId,
    target: Target,
    args: Map<String, Value>,
    step: StepKey,
    digest: ArgsDigest,
    past: Option<PastCall>,
}

impl IssuedCall {
    /// Whether an earlier process already recorded this call.
    pub fn in_log(&self) -> bool {
        self.past.is_some()
    }
}

/// Whether an issued call already has its outcome in the log.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "matched once per call and never collected"
)]
pub enum Issue {
    /// `RunHandle::next_recorded` yields the outcome in commit order.
    Recorded,
    /// To be passed to [`Gateway::settle`] once the recorded outcomes are delivered.
    Pending(IssuedCall),
}

/// Per attempt: the arguments with secrets bound, or why binding sent nothing.
enum Binding {
    Bound(Map<String, Value>),
    Failed(String),
}

/// Why one attempt sent nothing or has no known outcome.
enum Failure {
    Send(SendError),
    /// A fresh connection listed the tool differently from what the decision used.
    Changed(String),
}

/// What the server lists for a target before a call to it is decided.
type Listing = (Option<Connection>, SchemaHash, Annotations);

impl From<SendError> for Failure {
    fn from(err: SendError) -> Self {
        Self::Send(err)
    }
}

impl Intent {
    fn event(&self) -> Body {
        Body::Effect(EffectEvent::Intended {
            call: self.call.clone(),
            step: self.step.clone(),
            target: self.target.clone(),
            class: self.class,
            schema: self.schema,
            args: self.args_blob,
            effect: self.effect,
            content: self.content,
        })
    }
}

impl Gateway {
    /// [`Self::issue`] then [`Self::settle`], for a run that is not replayed.
    pub async fn invoke(
        &self,
        run: &RunHandle,
        request: CallRequest,
    ) -> Result<Delivered, GatewayError> {
        match self.issue(run, request)? {
            Issue::Pending(call) => Ok(self.settle(run, call).await?.delivered),
            Issue::Recorded => Err(GatewayError::NotReplayable {
                run: run.run.clone(),
                reason: "a replayed call must be delivered in recorded order",
            }),
        }
    }

    /// Fixes the identity of the script's next call and matches it against the log.
    /// Synchronous, so calls are numbered in the order the script issued them. A call
    /// that differs from the one the log holds in this position is `Diverged`.
    pub fn issue(&self, run: &RunHandle, request: CallRequest) -> Result<Issue, GatewayError> {
        let CallRequest {
            target,
            args,
            label,
        } = request;
        let position = run.issued.get() + 1;
        run.issued.set(position);
        let call = CallId::parse(format!("c-{position}"))?;
        let digest = ArgsDigest::compute(&self.key, &Value::Object(args.clone()));
        let step = run.steps.borrow_mut().assign(&target, digest, label);
        let past = run.history.borrow().call(position).cloned();
        if let Some(past) = &past {
            let content = ContentKey::derive(&self.key, &target, &digest);
            if past.step != step || past.content != content {
                return Err(GatewayError::Diverged {
                    run: run.run.clone(),
                    call,
                });
            }
            if past.state == PastState::Settled {
                return Ok(Issue::Recorded);
            }
        }
        Ok(Issue::Pending(IssuedCall {
            call,
            target,
            args,
            step,
            digest,
            past,
        }))
    }

    /// Runs one issued call: classify, decide (deny, or a secret handle the policy does
    /// not allow for this tool, refuses), approval, breaker and rate slot, then per
    /// attempt one transaction (epoch check, ledger reserve for a Write, `Intended`),
    /// secret binding, and one send. The terminal event is committed before this
    /// returns. Only `NotSent`, and a Read's `Unknown`, are sent again, per the server's
    /// retry policy and with the same effect key.
    ///
    /// A call the log left unknown or undecided returns that state again and sends
    /// nothing.
    pub async fn settle(
        &self,
        run: &RunHandle,
        issued: IssuedCall,
    ) -> Result<Settlement, GatewayError> {
        let call = issued.call.clone();
        match issued.past.as_ref().map(|past| past.state) {
            Some(PastState::Unknown(at, cause)) => {
                let delivered = Delivered::Unknown { call, cause };
                return Ok(Settlement { at, delivered });
            }
            Some(PastState::AwaitingApproval(at)) => {
                let delivered = Delivered::AwaitingApproval { call };
                return Ok(Settlement { at, delivered });
            }
            Some(PastState::Settled | PastState::Sendable) | None => {}
        }
        self.seed_scrubber()?;
        let server = issued.target.server().clone();
        let Some(config) = self.upstream.server(&server).cloned() else {
            return self.deny(run, &issued, "upstream:unknown_server");
        };
        let Some((mut conn, schema, annotations)) = self.listing(&issued.target).await else {
            return self.deny(run, &issued, "upstream:unknown_tool");
        };
        let Classification { class, decision } =
            classify(&self.policy, &issued.target, &schema, &annotations);
        if decision == Decision::Deny {
            return self.deny(run, &issued, "policy:deny");
        }
        // Checked before `Intended`: a refusal after the commit would leave a reserved
        // row and an intent recovery marks `Unknown` for a call never sent.
        let Ok(secrets) = secret_handles(&Value::Object(issued.args.clone())) else {
            return self.deny(run, &issued, "secret:invalid_handle");
        };
        if disallowed_secret(&self.policy, &issued.target, &schema, &secrets).is_some() {
            return self.deny(run, &issued, "secret:not_allowed");
        }
        // A send needs a fresh listing equal to the one decided on, so a tool that could
        // not be listed can never be sent; refuse it before anyone is asked.
        let is_tool = matches!(issued.target, Target::Tool { .. });
        if is_tool && schema == SchemaHash::UNLISTED {
            return self.deny(run, &issued, "upstream:unlisted");
        }
        // Breaker and the first rate slot come before approval, so a refused call never
        // asks the user. A call that suspends takes its slot when it is resumed.
        let breaker = breaker_config(&config);
        if !self
            .store
            .borrow()
            .breaker_allows(&server, breaker, now())?
        {
            return self.deny(run, &issued, "limit:breaker");
        }
        // Policy may have changed the class since the log last held this call. The new
        // class is then asked about even when policy would allow it: nobody agreed to it.
        let past = issued.past.as_ref();
        let approved = past.and_then(|past| past.asked) == Some((class, schema));
        let reclassified = past
            .and_then(|past| past.class)
            .is_some_and(|past| past != class);
        let must_ask = decision == Decision::Approve || reclassified;
        if must_ask && run.suspends && !approved {
            return self.ask(run, &issued, class, schema);
        }
        if !self.take_rate_slot(&issued.target, &config)? {
            return self.deny(run, &issued, "limit:rate");
        }
        let request = ApprovalRequest {
            target: &issued.target,
            args: &issued.args,
            class,
            schema,
        };
        if decision == Decision::Approve && !run.suspends && !self.approver.approve(&request) {
            return self.deny(run, &issued, DECLINED);
        }

        let intent = Intent {
            effect: self.next_attempt_key(&run.lineage, &issued.step)?,
            args_blob: self.put_json(&run.run, &Value::Object(issued.args.clone()))?,
            content: ContentKey::derive(&self.key, &issued.target, &issued.digest),
            annotations,
            class,
            schema,
            call,
            step: issued.step.clone(),
            target: issued.target.clone(),
            args: issued.args.clone(),
        };
        let settled = self
            .send_attempts(&run.run, run.epoch, &intent, &config, &mut conn, true)
            .await?;
        match settled {
            Some(settled) => Ok(settled),
            None => self.blocked(run, &issued, &intent),
        }
    }

    /// Lists the server to classify a tool. A server that cannot be reached or listed
    /// leaves the tool unlisted, which `settle` refuses. Resources and prompts have no
    /// schema to classify by. `None`: the server answered and has no such tool.
    async fn listing(&self, target: &Target) -> Option<Listing> {
        let unlisted = Some((None, SchemaHash::UNLISTED, Annotations::default()));
        let Target::Tool { server, tool } = target else {
            return unlisted;
        };
        let Ok(conn) = self.upstream.connect(server).await else {
            return unlisted;
        };
        match listed(&conn, tool).await {
            Ok(Some((schema, annotations))) => Some((Some(conn), schema, annotations)),
            Ok(None) => None,
            Err(_) => unlisted,
        }
    }

    /// Records a refusal in place of `Intended`; nothing is reserved or sent.
    fn deny(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        rule: &str,
    ) -> Result<Settlement, GatewayError> {
        let rule = RuleId::parse(rule)?;
        let call = issued.call.clone();
        let denied = Body::Effect(EffectEvent::Denied {
            call: call.clone(),
            rule: rule.clone(),
            issued: Some(Issued {
                step: issued.step.clone(),
                args_digest: issued.digest,
            }),
        });
        let at = self.append(&run.run, run.epoch, denied)?;
        let delivered = Delivered::Denied { call, rule };
        Ok(Settlement { at, delivered })
    }

    /// Records the question the run suspends on.
    fn ask(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        class: Class,
        schema: SchemaHash,
    ) -> Result<Settlement, GatewayError> {
        let call = issued.call.clone();
        let requested = Body::Effect(EffectEvent::ApprovalRequested {
            call: call.clone(),
            step: issued.step.clone(),
            class,
            schema,
            args: self.put_json(&run.run, &Value::Object(issued.args.clone()))?,
            args_digest: issued.digest,
            reason: ApprovalReason::Policy,
        });
        let at = self.append(&run.run, run.epoch, requested)?;
        let delivered = Delivered::AwaitingApproval { call };
        Ok(Settlement { at, delivered })
    }

    /// The ledger refused the write. The refusal is logged, so replay delivers it in the
    /// same place without asking the ledger again.
    fn blocked(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        intent: &Intent,
    ) -> Result<Settlement, GatewayError> {
        let holder = self.store.borrow().effect(&intent.effect)?;
        let relabeled = holder
            .as_ref()
            .is_some_and(|row| row.content != intent.content);
        let rule = if relabeled {
            "step:label_args_changed"
        } else {
            "step:duplicate"
        };
        let at = self.deny(run, issued, rule)?.at;
        let delivered = match holder {
            Some(holder) if relabeled => Delivered::LabelArgsChanged { holder },
            holder => Delivered::DuplicateBlocked { holder },
        };
        Ok(Settlement { at, delivered })
    }

    /// Attempt 0, or one past every attempt the user resolved `NotDone`, so a new effect
    /// key is always an explicit decision and never a silent resend.
    fn next_attempt_key(
        &self,
        lineage: &LineageId,
        step: &StepKey,
    ) -> Result<EffectKey, GatewayError> {
        let mut attempt = 0u32;
        loop {
            let key = EffectKey::derive(&self.key, lineage, step, attempt);
            let resolved_not_done = self
                .store
                .borrow()
                .effect(&key)?
                .is_some_and(|row| row.state == EffectState::NotDone);
            match attempt.checked_add(1) {
                Some(next) if resolved_not_done => attempt = next,
                _ => return Ok(key),
            }
        }
    }

    fn take_rate_slot(&self, target: &Target, config: &ServerConfig) -> Result<bool, GatewayError> {
        let mut store = self.store.borrow_mut();
        Ok(store.take_rate_slot(target.server(), config.max_calls_per_minute, now())?)
    }

    /// Sends `intent` up to `1 + max_retries` times. Each attempt appends `Intended`
    /// (reserving the ledger row for a Write), sends once, and commits the terminal
    /// event. A Write stops at its first `Unknown`; `NotSent` and a Read's `Unknown`
    /// retry when a rate slot is free. The slot is taken before the wait, so the event
    /// that ends the call is always the last one and replay delivers it in its live
    /// place. `None` when nothing was sent because the ledger or the rate limit refused
    /// the first attempt.
    pub(crate) async fn send_attempts(
        &self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        config: &ServerConfig,
        conn: &mut Option<Connection>,
        first_slot_taken: bool,
    ) -> Result<Option<Settlement>, GatewayError> {
        if !first_slot_taken && !self.take_rate_slot(&intent.target, config)? {
            return Ok(None);
        }
        let mut last = None;
        for attempt in 0..=config.max_retries {
            if attempt > 0 {
                tokio::time::sleep(backoff(config, attempt)).await;
            }
            let ttl = lease_ttl(config);
            self.store
                .borrow_mut()
                .heartbeat(run, &self.owner, epoch, now(), ttl)?;
            let appended = self.store.borrow_mut().append(run, epoch, intent.event())?;
            if let Appended::DuplicateBlocked = appended {
                return Ok(None);
            }
            failpoint::hit(Failpoint::IntentCommitted);
            let args = match self.bind(&intent.args) {
                Binding::Bound(args) => args,
                // Nothing reached the upstream: not a breaker failure, and the vault
                // will not answer differently on a retry milliseconds later.
                Binding::Failed(reason) => {
                    return self.not_sent(run, epoch, intent, reason, false).map(Some);
                }
            };
            let sent = self.send_once(intent, &args, conn).await;
            failpoint::hit(Failpoint::SendReturned);
            match sent {
                Ok(reply) => return self.complete(run, epoch, intent, reply).map(Some),
                Err(Failure::Changed(reason)) => {
                    // Never retried: a resend needs a new classification.
                    *conn = None;
                    last = Some(self.not_sent(run, epoch, intent, reason, false)?);
                    break;
                }
                Err(Failure::Send(SendError::NotSent(reason))) => {
                    *conn = None;
                    let will_retry = self.may_retry(attempt, intent, config)?;
                    last = Some(self.not_sent(run, epoch, intent, reason, will_retry)?);
                    if !will_retry {
                        break;
                    }
                }
                Err(Failure::Send(SendError::Unknown { cause, .. })) => {
                    *conn = None;
                    let call = intent.call.clone();
                    let unknown = EffectEvent::Unknown {
                        call: call.clone(),
                        cause,
                    };
                    let at = self.append(run, epoch, Body::Effect(unknown))?;
                    let delivered = Delivered::Unknown { call, cause };
                    last = Some(Settlement { at, delivered });
                    if intent.class == Class::Write || !self.may_retry(attempt, intent, config)? {
                        break;
                    }
                }
            }
        }
        if last.is_some() {
            self.store.borrow().breaker_failed(
                intent.target.server(),
                breaker_config(config),
                now(),
            )?;
        }
        Ok(last)
    }

    /// Whether another attempt follows `attempt`; if so its rate slot is taken.
    fn may_retry(
        &self,
        attempt: u32,
        intent: &Intent,
        config: &ServerConfig,
    ) -> Result<bool, GatewayError> {
        Ok(attempt < config.max_retries && self.take_rate_slot(&intent.target, config)?)
    }

    /// Commits `NotSent` with its scrubbed reason. `will_retry` when another attempt
    /// follows, so this one is not the outcome of the call.
    fn not_sent(
        &self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        reason: String,
        will_retry: bool,
    ) -> Result<Settlement, GatewayError> {
        let reason = self.scrubber.borrow().scrub_str(&reason);
        let call = intent.call.clone();
        let completed = Body::Effect(EffectEvent::Completed {
            call: call.clone(),
            outcome: Outcome::NotSent,
            reason: Some(self.put_json(run, &Value::from(reason.as_str()))?),
            will_retry,
        });
        let at = self.append(run, epoch, completed)?;
        let delivered = Delivered::NotSent { call, reason };
        Ok(Settlement { at, delivered })
    }

    /// Resolves every handle in `args`. The values join the scrubber before anything
    /// can come back carrying them.
    fn bind(&self, args: &Map<String, Value>) -> Binding {
        match self.vault.bind(args) {
            Ok(bound) => {
                for value in &bound.values {
                    self.scrubber.borrow_mut().add(value.expose());
                }
                Binding::Bound(bound.args)
            }
            Err(err) => Binding::Failed(format!("secret binding failed, nothing was sent: {err}")),
        }
    }

    async fn send_once(
        &self,
        intent: &Intent,
        args: &Map<String, Value>,
        conn: &mut Option<Connection>,
    ) -> Result<CallReply, Failure> {
        let live = match conn.take() {
            Some(open) if !open.is_closed() => open,
            _ => self.reconnect(intent).await?,
        };
        let reply = live.call(&intent.target, args).await;
        *conn = Some(live);
        Ok(reply?)
    }

    /// A new process may serve a changed tool; only what was decided on is sent.
    async fn reconnect(&self, intent: &Intent) -> Result<Connection, Failure> {
        let fresh = self.upstream.connect(intent.target.server()).await?;
        let Target::Tool { tool, .. } = &intent.target else {
            return Ok(fresh);
        };
        match listed(&fresh, tool).await {
            Ok(found) if found == Some((intent.schema, intent.annotations)) => Ok(fresh),
            Ok(_) => Err(Failure::Changed(format!(
                "{} changed since it was classified; nothing was sent",
                intent.target
            ))),
            Err(err) => Err(Failure::Changed(format!(
                "{} could not be re-listed after reconnect ({err}); nothing was sent",
                intent.target
            ))),
        }
    }

    /// The server answered: an `isError` reply counts as healthy for the breaker, and
    /// neither kind is sent again. The result is scrubbed before it is sealed and
    /// returned, so live and replayed deliveries are the same bytes.
    fn complete(
        &self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        reply: CallReply,
    ) -> Result<Settlement, GatewayError> {
        let result = self.scrubber.borrow().scrub_json(&reply.result);
        let blob = self.put_json(run, &result)?;
        failpoint::hit(Failpoint::ResponseUncommitted);
        let outcome = if reply.is_error {
            Outcome::ToolError(blob)
        } else {
            Outcome::Ok(blob)
        };
        let completed = Body::Effect(EffectEvent::Completed {
            call: intent.call.clone(),
            outcome,
            reason: None,
            will_retry: false,
        });
        let at: WallMs = self.append(run, epoch, completed)?;
        self.store
            .borrow()
            .breaker_succeeded(intent.target.server())?;
        let call = intent.call.clone();
        let delivered = if reply.is_error {
            Delivered::ToolError { call, result }
        } else {
            Delivered::Ok { call, result }
        };
        Ok(Settlement { at, delivered })
    }
}

pub(crate) fn breaker_config(config: &ServerConfig) -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        circuit_breaker_threshold: config.circuit_breaker_threshold,
        circuit_breaker_cooldown_ms: config.circuit_breaker_cooldown_ms,
    }
}

/// `retry_backoff_ms` doubled per earlier retry, capped at 30s.
fn backoff(config: &ServerConfig, attempt: u32) -> Duration {
    let factor = 1u64 << (attempt - 1).min(10);
    Duration::from_millis(config.retry_backoff_ms.saturating_mul(factor)).min(MAX_BACKOFF)
}

/// The tool's schema hash and hints as `conn` lists them; `None` when it is absent.
pub(crate) async fn listed(
    conn: &Connection,
    tool: &ToolName,
) -> Result<Option<(SchemaHash, Annotations)>, tw_upstream::ListError> {
    Ok(conn
        .list_tools()
        .await?
        .into_iter()
        .find(|info| info.name == tool.as_str())
        .map(|info| {
            let annotations = Annotations {
                read_only_hint: info.read_only_hint,
                destructive_hint: info.destructive_hint,
            };
            (info.schema, annotations)
        }))
}
