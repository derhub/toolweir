//! `Gateway::invoke`: the ordered steps of one guarded call, and the send loop shared
//! with recovery. Arguments are logged and digested with secret handles in place; each
//! attempt binds the values after its `Intended` commits and only for its send.

use std::time::Duration;

use serde_json::{Map, Value};
use tw_model::{
    ArgsDigest, BlobRef, Body, CallId, Class, ContentKey, Decision, EffectEvent, EffectKey,
    LineageId, Outcome, RuleId, RunId, SchemaHash, ServerName, StepKey, Target, ToolName,
    canonical_json, secret_handles,
};
use tw_policy::{Annotations, Classification, classify, disallowed_secret};
use tw_store::{Appended, EffectState, Epoch};
use tw_upstream::{CallReply, Connection, SendError, ServerConfig};

use crate::failpoint::{self, Failpoint};
use crate::limits::CircuitBreakerConfig;
use crate::{
    ApprovalRequest, CallRequest, Delivered, Gateway, GatewayError, RunHandle, lease_ttl, now,
    random_hex,
};

/// Longest wait between two send attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// One write-ahead intent and what each of its sends needs.
pub(crate) struct Intent {
    pub(crate) call: CallId,
    pub(crate) step: StepKey,
    pub(crate) server: ServerName,
    pub(crate) tool: ToolName,
    pub(crate) class: Class,
    pub(crate) schema: SchemaHash,
    pub(crate) args_blob: BlobRef,
    pub(crate) args: Map<String, Value>,
    pub(crate) effect: EffectKey,
    pub(crate) content: ContentKey,
    /// The listed hints the decision used; a fresh connection must list the same.
    pub(crate) annotations: Annotations,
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
            target: Target::Tool {
                server: self.server.clone(),
                tool: self.tool.clone(),
            },
            class: self.class,
            schema: self.schema,
            args: self.args_blob,
            effect: self.effect,
            content: self.content,
        })
    }
}

impl Gateway {
    /// Runs one call: step key, classify, decide (deny, or a secret handle the policy
    /// does not allow for this tool, refuses), breaker and rate slot, approval, then per
    /// attempt one transaction (epoch check, ledger reserve for a Write, `Intended`),
    /// secret binding, and one send. The terminal event is committed before this
    /// returns. Only `NotSent`, and a Read's `Unknown`, are sent again, per the server's
    /// retry policy and with the same effect key.
    pub async fn invoke(
        &mut self,
        run: &mut RunHandle,
        request: CallRequest,
    ) -> Result<Delivered, GatewayError> {
        let CallRequest {
            server,
            tool,
            args,
            label,
        } = request;
        self.seed_scrubber()?;
        let config = self
            .upstream
            .server(&server)
            .cloned()
            .ok_or_else(|| GatewayError::UnknownServer(server.clone()))?;
        let target = Target::Tool {
            server: server.clone(),
            tool: tool.clone(),
        };
        let digest = ArgsDigest::compute(&self.key, &Value::Object(args.clone()));
        let step = run.steps.assign(&target, digest, label);
        let call = CallId::parse(format!("c-{}", random_hex(10)?))?;

        let (mut conn, schema, annotations) = self.catalog(&server, &tool).await?;
        let Classification { class, decision } =
            classify(&self.policy, &target, &schema, &annotations);
        if decision == Decision::Deny {
            return self.deny(run, call, "policy:deny");
        }
        // Checked before `Intended`: a refusal after the commit would leave a reserved
        // row and an intent recovery marks `Unknown` for a call never sent.
        let Ok(secrets) = secret_handles(&Value::Object(args.clone())) else {
            return self.deny(run, call, "secret:invalid_handle");
        };
        if disallowed_secret(&self.policy, &target, &schema, &secrets).is_some() {
            return self.deny(run, call, "secret:not_allowed");
        }
        // A send needs a fresh listing equal to the one decided on, so a tool that could
        // not be listed can never be sent; refuse it before anyone is asked.
        if schema == SchemaHash::UNLISTED {
            return self.deny(run, call, "upstream:unlisted");
        }
        // Breaker and the first rate slot come before approval, so a refused call never
        // asks the user.
        if self
            .breaker
            .check_allowed(&server, breaker_config(&config))
            .is_err()
        {
            return self.deny(run, call, "limit:breaker");
        }
        if self
            .rate
            .check_and_record(&server, config.max_calls_per_minute)
            .is_err()
        {
            return self.deny(run, call, "limit:rate");
        }
        let request = ApprovalRequest {
            target: &target,
            args: &args,
            class,
            schema,
        };
        if decision == Decision::Approve && !self.approver.approve(&request) {
            return self.deny(run, call, "approval:declined");
        }

        let effect = self.next_attempt_key(&run.lineage, &step)?;
        let args_blob = self.store.put_blob(
            &run.run,
            canonical_json(&Value::Object(args.clone())).as_bytes(),
        )?;
        let intent = Intent {
            content: ContentKey::derive(&self.key, &target, &digest),
            annotations,
            call: call.clone(),
            step,
            server,
            tool,
            class,
            schema,
            args_blob,
            args,
            effect,
        };
        let unsent = Delivered::NotSent {
            call,
            reason: "the rate limit refused the send".to_owned(),
        };
        self.send_attempts(
            &run.run, run.epoch, &intent, &config, &mut conn, true, unsent,
        )
        .await
    }

    /// Lists the server to classify the tool. A server that cannot be reached or listed
    /// leaves the tool unlisted, which `invoke` refuses.
    async fn catalog(
        &self,
        server: &ServerName,
        tool: &ToolName,
    ) -> Result<(Option<Connection>, SchemaHash, Annotations), GatewayError> {
        let unlisted = (None, SchemaHash::UNLISTED, Annotations::default());
        let Ok(conn) = self.upstream.connect(server).await else {
            return Ok(unlisted);
        };
        let Ok(listed) = listed(&conn, tool).await else {
            return Ok(unlisted);
        };
        let (schema, annotations) = listed.ok_or_else(|| GatewayError::UnknownTool {
            server: server.clone(),
            tool: tool.clone(),
        })?;
        Ok((Some(conn), schema, annotations))
    }

    /// Records a refusal in place of `Intended`; nothing is reserved or sent.
    fn deny(
        &mut self,
        run: &RunHandle,
        call: CallId,
        rule: &str,
    ) -> Result<Delivered, GatewayError> {
        let rule = RuleId::parse(rule)?;
        let denied = Body::Effect(EffectEvent::Denied {
            call: call.clone(),
            rule: rule.clone(),
        });
        let _ = self.store.append(&run.run, run.epoch, denied)?;
        Ok(Delivered::Denied { call, rule })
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
                .effect(&key)?
                .is_some_and(|row| row.state == EffectState::NotDone);
            match attempt.checked_add(1) {
                Some(next) if resolved_not_done => attempt = next,
                _ => return Ok(key),
            }
        }
    }

    /// Sends `intent` up to `1 + max_retries` times. Each attempt appends `Intended`
    /// (reserving the ledger row for a Write), sends once, and commits the terminal
    /// event. A Write stops at its first `Unknown`; `NotSent` and a Read's `Unknown`
    /// retry. `previous` is returned when the rate limit refuses the first attempt.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site per caller; a struct would only rename the arguments"
    )]
    pub(crate) async fn send_attempts(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        config: &ServerConfig,
        conn: &mut Option<Connection>,
        first_slot_taken: bool,
        previous: Delivered,
    ) -> Result<Delivered, GatewayError> {
        let mut last = previous;
        for attempt in 0..=config.max_retries {
            if attempt > 0 {
                tokio::time::sleep(backoff(config, attempt)).await;
            }
            let slot_taken = attempt == 0 && first_slot_taken;
            if !slot_taken
                && self
                    .rate
                    .check_and_record(&intent.server, config.max_calls_per_minute)
                    .is_err()
            {
                break;
            }
            self.store
                .heartbeat(run, &self.owner, epoch, now(), lease_ttl(config))?;
            if let Appended::DuplicateBlocked = self.store.append(run, epoch, intent.event())? {
                let holder = self.store.effect(&intent.effect)?;
                return Ok(match holder {
                    Some(row) if row.content != intent.content => {
                        Delivered::LabelArgsChanged { holder: row }
                    }
                    holder => Delivered::DuplicateBlocked { holder },
                });
            }
            failpoint::hit(Failpoint::IntentCommitted);
            let args = match self.bind(&intent.args) {
                Binding::Bound(args) => args,
                // Nothing reached the upstream: not a breaker failure, and the vault
                // will not answer differently on a retry milliseconds later.
                Binding::Failed(reason) => {
                    let completed = Body::Effect(EffectEvent::Completed {
                        call: intent.call.clone(),
                        outcome: Outcome::NotSent,
                    });
                    let _ = self.store.append(run, epoch, completed)?;
                    return Ok(Delivered::NotSent {
                        call: intent.call.clone(),
                        reason,
                    });
                }
            };
            let sent = self.send_once(intent, &args, conn).await;
            failpoint::hit(Failpoint::SendReturned);
            let call = intent.call.clone();
            match sent {
                Ok(reply) => return self.complete(run, epoch, intent, config, reply),
                Err(Failure::Changed(reason)) => {
                    // Never retried: a resend needs a new classification.
                    let completed = Body::Effect(EffectEvent::Completed {
                        call: call.clone(),
                        outcome: Outcome::NotSent,
                    });
                    let _ = self.store.append(run, epoch, completed)?;
                    *conn = None;
                    let reason = self.scrubber.scrub_str(&reason);
                    last = Delivered::NotSent { call, reason };
                    break;
                }
                Err(Failure::Send(SendError::NotSent(reason))) => {
                    let completed = Body::Effect(EffectEvent::Completed {
                        call: call.clone(),
                        outcome: Outcome::NotSent,
                    });
                    let _ = self.store.append(run, epoch, completed)?;
                    *conn = None;
                    let reason = self.scrubber.scrub_str(&reason);
                    last = Delivered::NotSent { call, reason };
                }
                Err(Failure::Send(SendError::Unknown { cause, .. })) => {
                    let unknown = Body::Effect(EffectEvent::Unknown {
                        call: call.clone(),
                        cause,
                    });
                    let _ = self.store.append(run, epoch, unknown)?;
                    *conn = None;
                    last = Delivered::Unknown { call, cause };
                    if intent.class == Class::Write {
                        break;
                    }
                }
            }
        }
        self.breaker
            .record_failure(&intent.server, breaker_config(config));
        Ok(last)
    }

    /// Resolves every handle in `args`. The values join the scrubber before anything
    /// can come back carrying them.
    fn bind(&mut self, args: &Map<String, Value>) -> Binding {
        match self.vault.bind(args) {
            Ok(bound) => {
                for value in &bound.values {
                    self.scrubber.add(value.expose());
                }
                Binding::Bound(bound.args)
            }
            Err(err) => Binding::Failed(
                self.scrubber
                    .scrub_str(&format!("secret binding failed, nothing was sent: {err}")),
            ),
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
            _ => {
                let fresh = self.upstream.connect(&intent.server).await?;
                // A new process may serve a changed tool; send only what was decided on.
                let expected = Some((intent.schema, intent.annotations));
                match listed(&fresh, &intent.tool).await {
                    Ok(found) if found == expected => fresh,
                    Ok(_) => {
                        return Err(Failure::Changed(format!(
                            "{}.{} changed since it was classified; nothing was sent",
                            intent.server, intent.tool
                        )));
                    }
                    Err(err) => {
                        return Err(Failure::Changed(format!(
                            "{}.{} could not be re-listed after reconnect ({err}); nothing was sent",
                            intent.server, intent.tool
                        )));
                    }
                }
            }
        };
        let reply = live.call(intent.tool.as_str(), args).await;
        *conn = Some(live);
        Ok(reply?)
    }

    /// The server answered: an `isError` reply counts as healthy for the breaker, and
    /// neither kind is sent again. The result is scrubbed before it is sealed and
    /// returned, so live and replayed deliveries are the same bytes.
    fn complete(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        config: &ServerConfig,
        reply: CallReply,
    ) -> Result<Delivered, GatewayError> {
        let result = self.scrubber.scrub_json(&reply.result);
        let blob = self
            .store
            .put_blob(run, canonical_json(&result).as_bytes())?;
        failpoint::hit(Failpoint::ResponseUncommitted);
        let outcome = if reply.is_error {
            Outcome::ToolError(blob)
        } else {
            Outcome::Ok(blob)
        };
        let completed = Body::Effect(EffectEvent::Completed {
            call: intent.call.clone(),
            outcome,
        });
        let _ = self.store.append(run, epoch, completed)?;
        self.breaker
            .record_success(&intent.server, breaker_config(config));
        let call = intent.call.clone();
        Ok(if reply.is_error {
            Delivered::ToolError { call, result }
        } else {
            Delivered::Ok { call, result }
        })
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
