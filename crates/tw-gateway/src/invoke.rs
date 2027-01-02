//! `Gateway::invoke`: the ordered steps of one guarded call, and the send loop shared
//! with recovery. Arguments are logged and digested with secret handles in place; each
//! attempt binds the values anew, only for its send. A write with an upstream key also logs
//! a keyed digest of the bound arguments and the server, which a resend must match.

use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tw_model::{
    ApprovalReason, ArgsDigest, BlobRef, Body, CallId, ChangedWrite, Class, ContentKey, Decision,
    EarlierSend, EffectEvent, EffectKey, Held, Issued, LineageId, Outcome, Replaced, ReviewHash,
    RuleId, RunId, SchemaHash, SendDigest, SentKey, ServerName, StepKey, Target, ToolName,
    UpstreamKey, WallMs, rounded_number, secret_handles,
};
use tw_policy::{Annotations, Classification, UpstreamKeySlot, classify, disallowed_secret};
use tw_secrets::REDACTED;
use tw_store::{Appended, CircuitBreakerConfig, EffectState, Epoch, RepeatCheck};
use tw_upstream::{CallReply, Connection, Endpoint, ListError, SendError, ServerConfig};

use crate::claimed::Claim;
use crate::failpoint::{self, Failpoint};
use crate::fork::{EndedAt, ForkMatch};
use crate::fs::ROOT_CHANGED;
use crate::history::{DECLINED, PastCall, PastState};
use crate::review::RunningScript;
use crate::{
    ApprovalRequest, CallRequest, Delivered, Gateway, GatewayError, RunHandle, Settlement,
    lease_ttl, now,
};

/// Longest wait between two send attempts.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Refuses a tool whose server could not be reached or listed.
pub(crate) const UNLISTED_RULE: &str = "upstream:unlisted";
/// Refuses a call to a server that wants a login; a run that suspends waits for one instead.
pub const NEEDS_AUTH_RULE: &str = "upstream:needs_auth";
/// Refuses a write that holds [`REDACTED`]: whoever built it never saw the text the marker
/// stands for, and the write would put the marker in its place.
pub const REDACTED_RULE: &str = "args:redacted";
/// Why [`REDACTED_RULE`] refused a write, for whoever made it.
pub const REDACTED_WHY: &str = "the arguments hold [REDACTED], which toolweir puts in results in the \
                                place of a secret or of a credential in servers.toml";
/// How long a write of another run with the same content needs approval to be sent again.
const REPEAT_WINDOW_MS: i64 = 7 * 24 * 60 * 60 * 1000;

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
    /// Added to the arguments of every send; not part of `args` or `content`.
    pub(crate) upstream_key: Option<SentKey>,
    /// The earlier send of the same content the user accepted.
    pub(crate) repeats: Option<EarlierSend>,
    /// Of a compensator: the run it reverses a write of. No send is logged once that run is
    /// no longer held.
    pub(crate) reverses: Option<HeldRun>,
    /// Of a file write, once it is known.
    pub(crate) replaces: Option<Replaced>,
    /// Of a file call: the only directory its root may lead to.
    pub(crate) directory: Option<PathBuf>,
    /// The review of the script that issued it, when `tw.run` started that.
    pub(crate) review: Option<ReviewHash>,
    /// That script, when only its review allows the call: neither policy nor the user does.
    /// The review is looked at again before every send.
    pub(crate) granted_by: Option<Rc<RunningScript>>,
}

/// A run and the epoch this process holds it under.
pub(crate) type HeldRun = (RunId, Epoch);

/// What a rollback fixed for a compensator before it is settled.
#[derive(Debug)]
pub(crate) struct Reversal {
    /// The write it reverses.
    pub(crate) of: EffectKey,
    pub(crate) attempt: u32,
    /// The run being rolled back.
    pub(crate) run: HeldRun,
}

/// A call that nothing known before asking anyone refuses, and what it is sent with.
pub(crate) struct Admitted<'a> {
    pub(crate) route: Route,
    pub(crate) schema: SchemaHash,
    pub(crate) annotations: Annotations,
    pub(crate) class: Class,
    pub(crate) decision: Decision,
    /// Of a file call: where its root leads.
    pub(crate) directory: Option<PathBuf>,
    pub(crate) slot: Option<&'a UpstreamKeySlot>,
}

/// What does an admitted call.
#[expect(
    clippy::large_enum_variant,
    reason = "matched once per call and never collected"
)]
pub(crate) enum Route {
    Server {
        server: ServerName,
        config: ServerConfig,
        conn: Option<Connection>,
    },
    /// The gateway itself.
    File,
}

/// What came of handing an intent to the send loop.
pub(crate) enum Sent {
    Settled(Settlement),
    /// The ledger, or the rate limit, refused the first attempt; nothing was sent.
    Blocked,
    /// Another run sent the same content; the user must accept that first.
    Repeats(EarlierSend),
}

/// A call with its identity fixed: position, step, and content.
#[derive(Debug)]
pub struct IssuedCall {
    pub(crate) call: CallId,
    pub(crate) target: Target,
    pub(crate) args: Map<String, Value>,
    pub(crate) step: StepKey,
    pub(crate) digest: ArgsDigest,
    reversal: Option<Reversal>,
    pub(crate) past: Option<PastCall>,
    /// What a call of a forked run has to do with its parent.
    fork: Option<ForkMatch>,
    ended_before: Option<EndedAt>,
    /// The script that issued it, when `tw.run` started that.
    by: Option<Rc<RunningScript>>,
}

impl IssuedCall {
    /// Whether an earlier process already recorded this call.
    pub fn in_log(&self) -> bool {
        self.past.is_some()
    }

    /// When the call a fork makes or takes over with this one ended before.
    pub fn ended_before(&self) -> Option<EndedAt> {
        self.ended_before
    }

    /// Whether a fork takes the outcome over, so that settling it sends nothing.
    pub fn is_reused(&self) -> bool {
        matches!(self.fork, Some(ForkMatch::Reuse(_)))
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

/// Per attempt: the arguments with secrets and upstream key bound, or why binding sent
/// nothing.
pub(crate) enum Binding {
    Bound {
        args: Map<String, Value>,
        /// Of a write with an upstream key, unless a proxy changes the arguments later or
        /// the server it goes to cannot be identified.
        digest: Option<SendDigest>,
    },
    Failed(String),
}

/// Why one attempt sent nothing or has no known outcome.
enum Failure {
    Send(SendError),
    /// A fresh connection did not list the tool as it was when the call was decided.
    Changed(String),
    /// The review that allowed the call does not count any more.
    Ungranted(String),
}

/// What the server lists for a target before a call to it is decided.
#[expect(
    clippy::large_enum_variant,
    reason = "matched once per call and never collected"
)]
pub(crate) enum Listing {
    /// Over this connection, if there is one yet.
    Found(Option<Connection>, SchemaHash, Annotations),
    /// The server answered and has no such tool.
    Absent,
    /// The server could not be reached or listed.
    Unlisted,
    NeedsAuth,
}

impl From<SendError> for Failure {
    fn from(err: SendError) -> Self {
        Self::Send(err)
    }
}

impl Intent {
    /// The `Intended` of one send, with the `digest` its binding gave.
    pub(crate) fn event(&self, digest: Option<SendDigest>) -> Body {
        Body::Effect(EffectEvent::Intended {
            call: self.call.clone(),
            step: self.step.clone(),
            target: self.target.clone(),
            class: self.class,
            schema: self.schema,
            args: self.args_blob,
            effect: self.effect,
            content: self.content,
            upstream_key: self
                .upstream_key
                .clone()
                .map(|sent| SentKey { digest, ..sent }),
            replaces: self.replaces,
            directory: self.directory.clone(),
            review: self.review,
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
        self.issue_by(run, request, None)
    }

    /// [`Self::issue`] for a call of the script `by`, which [`Self::issue_script`] started;
    /// only such a call gets what a review grants.
    pub fn issue_by(
        &self,
        run: &RunHandle,
        request: CallRequest,
        by: Option<&Rc<RunningScript>>,
    ) -> Result<Issue, GatewayError> {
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
        let content = ContentKey::derive(&self.key, &target, &digest);
        // Also for a call the log holds: it takes what it matched from the later ones.
        let plan = run.fork.as_ref();
        let script = by.map(|by| &by.script);
        let fork = plan.and_then(|plan| plan.borrow_mut().lookup(&step, &content, script));
        let ended_before = plan.and_then(|plan| plan.borrow_mut().take_ended(&step, &content));
        let diverged = || GatewayError::Diverged {
            run: run.run.clone(),
            call: call.clone(),
        };
        {
            let history = run.history.borrow();
            if history.wait(position).is_some() || history.script(position).is_some() {
                return Err(diverged());
            }
        }
        let past = run.history.borrow().call(position).cloned();
        if let Some(past) = &past {
            if past.step != step || past.content != content {
                return Err(diverged());
            }
            if past.state == PastState::Settled {
                if run.dry_run && run.history.borrow().succeeded(position) {
                    self.draft(run, &target, &args);
                }
                return Ok(Issue::Recorded);
            }
        }
        Ok(Issue::Pending(IssuedCall {
            call,
            target,
            args,
            step,
            digest,
            reversal: None,
            past,
            fork,
            ended_before,
            by: by.cloned(),
        }))
    }

    /// A compensator as the call `id` of a rollback, for [`Self::settle`].
    pub(crate) fn issue_compensation(
        &self,
        id: CallId,
        request: CallRequest,
        reversal: Reversal,
    ) -> IssuedCall {
        let CallRequest { target, args, .. } = request;
        IssuedCall {
            call: id,
            digest: ArgsDigest::compute(&self.key, &Value::Object(args.clone())),
            step: StepKey::Compensation {
                target: target.clone(),
                of: reversal.of,
            },
            target,
            args,
            reversal: Some(reversal),
            past: None,
            fork: None,
            ended_before: None,
            by: None,
        }
    }

    /// Runs one issued call: classify, decide (deny, or a secret handle the policy does not
    /// allow for this tool, or a write that holds the redaction marker, refuses; a review of the issuing script may allow what policy asks
    /// about), breaker, approval (also for a write another run sent within the last 7 days, or
    /// one that changes a write of the run forked from, or that an earlier fork was to send
    /// again, or that a fork of an unedited script makes and no run above it sent, or any call
    /// with content this run asked about before), rate slot, then per attempt secret binding,
    /// one transaction (epoch check, ledger reserve for a Write, `Intended`), a second look at
    /// the review when only that allowed the call, and one send. The terminal event is
    /// committed before this returns. Only `NotSent`, and a Read's `Unknown`, are sent again,
    /// per the server's retry policy and with the same effect key. A write whose effect key
    /// the ledger holds is refused before anyone is asked.
    ///
    /// A call the log left unknown or undecided returns that state again and sends
    /// nothing, unless it waits for an answer that another call of its tool got. So does a call a forked run keeps from its parent, and every write of a dry
    /// run once it has passed the checks that refuse a call without asking.
    pub async fn settle(
        &self,
        run: &RunHandle,
        issued: IssuedCall,
    ) -> Result<Settlement, GatewayError> {
        let call = issued.call.clone();
        let answer = self.claim_answer(run, &issued)?;
        match issued.past.as_ref().map(|past| past.state) {
            Some(PastState::Unknown(at, cause)) => {
                let delivered = Delivered::Unknown { call, cause };
                return Ok(Settlement { at, delivered });
            }
            Some(PastState::AwaitingApproval(at)) if answer.is_none() => {
                let delivered = Delivered::AwaitingApproval { call };
                return Ok(Settlement { at, delivered });
            }
            Some(PastState::Settled | PastState::Sendable | PastState::AwaitingApproval(_))
            | None => {}
        }
        // Before anything that could refuse the call: the user has said what becomes of it.
        if let Some((false, schema)) = answer {
            return self.dry_run(run, &issued, &schema);
        }
        if let Some(ForkMatch::Reuse(kept)) = &issued.fork {
            return self.reuse(run, &issued, kept);
        }
        let Admitted {
            route,
            schema,
            annotations,
            class,
            decision,
            directory,
            slot,
        } = match self.admit(&issued.target, &issued.args).await? {
            Ok(admitted) => admitted,
            Err(rule) => {
                let waits = run.suspends && rule == NEEDS_AUTH_RULE;
                return match issued.target.server().filter(|_| waits) {
                    Some(server) => Ok(self.needs_auth(&issued, server)),
                    None => self.deny(run, &issued, rule),
                };
            }
        };
        let claim = self.claim_of(run, &issued.target, &schema, &annotations);
        let (class, decision) = match claim {
            Claim::None => (class, decision),
            Claim::Unanswered => return self.ask_claimed(run, &issued, schema),
            Claim::Read => (Class::Read, Decision::Allow),
        };
        let by = issued.by.as_deref();
        let asked_by_policy = decision == Decision::Approve;
        let decision = self.lift(decision, by, class, &issued.target, &schema, &annotations)?;
        // Policy may have changed the class since the log last held this call. The new
        // class is then asked about even when policy would allow it: nobody agreed to it.
        let past = issued.past.as_ref();
        // What was approved or tried in one directory is not done in another.
        let before = past.and_then(|past| past.directory.as_ref());
        if before.is_some_and(|before| Some(before) != directory.as_ref()) {
            return self.deny(run, &issued, ROOT_CHANGED);
        }
        let approved = past.and_then(|past| past.asked) == Some((class, schema));
        let reclassified = past
            .and_then(|past| past.class)
            .is_some_and(|past| past != class);
        let changed = match &issued.fork {
            Some(ForkMatch::Changed { from, .. }) if class == Class::Write => Some(from),
            _ => None,
        };
        let content = ContentKey::derive(&self.key, &issued.target, &issued.digest);
        // The one rule every way to match a call goes through: once the run asked about some
        // content, neither policy nor a choice made earlier sends it without a new approval.
        let asked = run.history.borrow().asked(&content).cloned();
        let suspected_before = class == Class::Write
            && matches!(&issued.fork, Some(ForkMatch::Rerun { again: true, .. }));
        let asks_again = !approved && (asked.is_some() || suspected_before);
        let carried_over = match &issued.fork {
            Some(ForkMatch::CarriedOver(from)) if class == Class::Write => Some(from),
            Some(ForkMatch::Rerun { from, .. }) if class == Class::Write && asks_again => {
                Some(from)
            }
            _ => None,
        };
        let asked_before = matches!(
            &issued.fork,
            Some(ForkMatch::Changed { again: true, .. } | ForkMatch::Relabeled { again: true, .. })
        );
        if class == Class::Write && asked_before && !approved {
            // Being asked before gives the step no new attempt: one that was sent is refused.
            let effect = self.next_attempt_key(&run.lineage, &issued.step)?;
            if self.held(&effect)? {
                return self.blocked(run, &issued, &effect, &content);
            }
        }
        let reversal = issued.reversal.as_ref();
        let fixed = reversal
            .map(|reversal| reversal.attempt)
            .or(past.and_then(|past| past.attempt));
        let attempt = match (fixed, &issued.fork) {
            (Some(attempt), _) => Some(attempt),
            (None, Some(ForkMatch::Rerun { attempt, .. })) => Some(*attempt),
            // The ledger may hold the effect key of its step, sent by an earlier run.
            _ if changed.is_some() || carried_over.is_some() => {
                Some(self.first_free_attempt(&run.lineage, &issued.step)?)
            }
            _ => None,
        };
        let effect = match attempt {
            Some(attempt) => EffectKey::derive(&self.key, &run.lineage, &issued.step, attempt),
            None => self.next_attempt_key(&run.lineage, &issued.step)?,
        };
        // An approval would not send it.
        if class == Class::Write && self.held(&effect)? {
            return self.blocked(run, &issued, &effect, &content);
        }
        if run.dry_run && class == Class::Write {
            return self.dry_run(run, &issued, &schema);
        }
        let accepted = match (past.and_then(|past| past.repeats.clone()), &issued.fork) {
            // The user chose to repeat this send. One made since is asked about.
            (None, Some(ForkMatch::Rerun { from, .. })) => Some(from.clone()),
            (accepted, _) => accepted,
        };
        // Asked about here so one prompt covers policy and repeat; the append checks again.
        let repeats = match class {
            Class::Write => self
                .repeated(run, &issued.target, &content, accepted.as_ref())?
                .or_else(|| match &issued.fork {
                    Some(ForkMatch::Relabeled { from, .. }) if accepted.is_none() => {
                        Some(from.clone())
                    }
                    _ => None,
                })
                .or_else(|| asked.filter(|_| asks_again)?.repeats),
            Class::Read => None,
        };
        if let (Some(earlier), Some(attempt), false) = (changed, attempt, approved) {
            let reason = ApprovalReason::Changed(ChangedWrite {
                from: earlier.from.clone(),
                args: self.copy_args(&run.run, earlier)?,
                attempt,
            });
            return self.ask(run, &issued, (class, schema, directory), reason);
        }
        if let (Some(from), Some(attempt), false) = (carried_over, attempt, approved) {
            let from = from.clone();
            let reason = ApprovalReason::CarriedOver { from, attempt };
            return self.ask(run, &issued, (class, schema, directory), reason);
        }
        let strayed = class == Class::Write && matches!(&issued.fork, Some(ForkMatch::NotInParent));
        let must_ask = decision == Decision::Approve || reclassified || asks_again || strayed;
        if run.suspends && (repeats.is_some() || must_ask && !approved) {
            let reason = match repeats {
                Some(earlier) => ApprovalReason::Repeats(earlier),
                None if strayed => ApprovalReason::NotInParent,
                None => ApprovalReason::Policy,
            };
            return self.ask(run, &issued, (class, schema, directory), reason);
        }
        // Taken before approval, so a refused call never asks the user. A call that suspends
        // takes its slot when it is resumed.
        if let Route::Server { server, config, .. } = &route
            && !self.take_rate_slot((server, config))?
        {
            return self.deny(run, &issued, "limit:rate");
        }
        let request = ApprovalRequest {
            target: &issued.target,
            args: &issued.args,
            class,
            schema,
            directory: directory.as_deref(),
            repeats: repeats.as_ref(),
            carried_over: false,
            not_in_parent: false,
            claimed_read: false,
            changed: None,
        };
        let must_ask = decision == Decision::Approve || repeats.is_some();
        if must_ask && !run.suspends && !self.approver.approve(&request) {
            return self.deny(run, &issued, DECLINED);
        }
        // Someone who was asked agreed to the call whatever becomes of the review.
        let only_granted = asked_by_policy && !must_ask && !approved;

        let mut intent = Intent {
            effect,
            args_blob: self.put_json(&run.run, &Value::Object(issued.args.clone()))?,
            content,
            annotations,
            upstream_key: slot.map(|slot| SentKey {
                key: UpstreamKey::derive(&effect),
                arg: slot.arg.clone(),
                digest: None,
            }),
            repeats: repeats.clone().or(accepted),
            reverses: reversal.map(|reversal| reversal.run.clone()),
            class,
            schema,
            call,
            step: issued.step.clone(),
            target: issued.target.clone(),
            args: issued.args.clone(),
            replaces: None,
            directory: directory.clone(),
            review: by.map(|by| by.review),
            granted_by: issued.by.clone().filter(|_| only_granted),
        };
        let (server, config, mut conn) = match route {
            Route::Server {
                server,
                config,
                conn,
            } => (server, config, conn),
            Route::File => return self.touch(run, &issued, intent),
        };
        let to = (&server, &config);
        loop {
            let sent = self
                .send_attempts(&run.run, run.epoch, &intent, to, &mut conn, true)
                .await?;
            let earlier = match sent {
                Sent::Settled(settled) => return Ok(settled),
                Sent::Blocked => {
                    return self.blocked(run, &issued, &intent.effect, &intent.content);
                }
                Sent::Repeats(earlier) => earlier,
            };
            // Another run sent the same content since the check above.
            if run.suspends {
                let reason = ApprovalReason::Repeats(earlier);
                return self.ask(run, &issued, (class, schema, directory), reason);
            }
            let request = ApprovalRequest {
                repeats: Some(&earlier),
                ..request
            };
            if !self.approver.approve(&request) {
                return self.deny(run, &issued, DECLINED);
            }
            intent.repeats = Some(earlier);
            intent.granted_by = None;
        }
    }

    /// Every check that refuses a call without asking anyone and takes nothing, so it can
    /// also be made ahead of the call; the refusal is the rule to deny it by.
    pub(crate) async fn admit(
        &self,
        target: &Target,
        args: &Map<String, Value>,
    ) -> Result<Result<Admitted<'_>, &'static str>, GatewayError> {
        self.seed_scrubber()?;
        // Also for a compensator, whose arguments come from what an upstream answered.
        if args.values().any(|arg| rounded_number(arg).is_some()) {
            return Ok(Err("args:rounded_number"));
        }
        let server = match target {
            Target::Fs { root, path } => return Ok(self.admit_file(root, path, args)),
            Target::Tool { server, .. }
            | Target::Resource { server, .. }
            | Target::Prompt { server, .. } => server,
        };
        let Some(config) = self.upstream.server(server).cloned() else {
            return Ok(Err("upstream:unknown_server"));
        };
        let unlisted = || (None, SchemaHash::UNLISTED, Annotations::default());
        let ((conn, schema, annotations), refusal) = match self.listing(target).await {
            Listing::Found(conn, schema, annotations) => ((conn, schema, annotations), None),
            Listing::Absent => return Ok(Err("upstream:unknown_tool")),
            Listing::Unlisted => (unlisted(), Some(UNLISTED_RULE)),
            Listing::NeedsAuth => (unlisted(), Some(NEEDS_AUTH_RULE)),
        };
        let Classification { class, decision } =
            classify(&self.policy, target, &schema, &annotations);
        if decision == Decision::Deny {
            return Ok(Err("policy:deny"));
        }
        // A send needs a fresh listing equal to the one decided on, so a tool that could
        // not be listed can never be sent. A denial holds for every schema; what follows
        // depends on the real one and would refuse for good a call that can be sent once
        // the server lists it.
        if let Some(rule) = refusal {
            return Ok(Err(rule));
        }
        if class == Class::Write && holds_marker(args) {
            return Ok(Err(REDACTED_RULE));
        }
        // Checked before `Intended`: a refusal after the commit would leave a reserved
        // row and an intent recovery marks `Unknown` for a call never sent.
        let Ok(secrets) = secret_handles(&Value::Object(args.clone())) else {
            return Ok(Err("secret:invalid_handle"));
        };
        if disallowed_secret(&self.policy, target, &schema, &secrets).is_some() {
            return Ok(Err("secret:not_allowed"));
        }
        let slot = self
            .policy
            .reviewed(target, &schema)
            .and_then(|entry| entry.upstream_key.as_ref())
            .filter(|_| class == Class::Write);
        // A key the caller chose would not be the one a retry repeats.
        if slot.is_some_and(|slot| !slot.fill(&mut args.clone(), "")) {
            return Ok(Err("upstream_key:slot_unusable"));
        }
        let breaker = breaker_config(&config);
        if !self.store.borrow().breaker_allows(server, breaker, now())? {
            return Ok(Err("limit:breaker"));
        }
        Ok(Ok(Admitted {
            route: Route::Server {
                server: server.clone(),
                config,
                conn,
            },
            schema,
            annotations,
            class,
            decision,
            directory: None,
            slot,
        }))
    }

    /// The send of another run the user must accept before this write is sent. `None` for a
    /// file, where writing the same again changes nothing.
    fn repeated(
        &self,
        run: &RunHandle,
        target: &Target,
        content: &ContentKey,
        accepted: Option<&EarlierSend>,
    ) -> Result<Option<EarlierSend>, GatewayError> {
        if matches!(target, Target::Fs { .. }) {
            return Ok(None);
        }
        Ok(self
            .store
            .borrow()
            .earlier_send(content, &run.run, repeat_check(accepted))?)
    }

    /// Whether the ledger would refuse a write with this effect key.
    fn held(&self, effect: &EffectKey) -> Result<bool, GatewayError> {
        let row = self.store.borrow().effect(effect)?;
        Ok(row.is_some_and(|row| row.state != EffectState::NotSent))
    }

    /// Records a write a dry run does not send, and gives the script the stand-in result
    /// policy names for the tool, or an empty one.
    fn dry_run(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        schema: &SchemaHash,
    ) -> Result<Settlement, GatewayError> {
        let stub = self
            .policy
            .reviewed(&issued.target, schema)
            .and_then(|entry| entry.dry_run.as_ref());
        let result = match stub {
            Some(stub) => {
                let stub = serde_json::to_value(&stub.result)?;
                json!({
                    "content": [{ "type": "text", "text": stub.to_string() }],
                    "structuredContent": stub,
                })
            }
            None if matches!(issued.target, Target::Fs { .. }) => Value::Null,
            None => json!({ "content": [] }),
        };
        // A declined claimed read gets here without `admit`, which loads the secrets otherwise.
        self.seed_scrubber()?;
        // Only ever shown, never sent; a script may have decoded a secret a server returned.
        let args = Value::Object(issued.args.clone());
        let args = self.scrubber.borrow().scrub_json(&args);
        let by = issued.by.as_deref();
        let reviewed = by.and_then(|by| by.record.compensator(&issued.target, schema));
        let held = Held {
            args: self.put_json(&run.run, &args)?,
            undo: self.known_undo(&issued.target, schema, reviewed),
        };
        let call = issued.call.clone();
        let completed = Body::Effect(EffectEvent::Completed {
            call: call.clone(),
            outcome: Outcome::DryRun(self.put_json(&run.run, &result)?),
            reason: None,
            will_retry: false,
            issued: Some(Issued {
                step: issued.step.clone(),
                args_digest: issued.digest,
            }),
            held: Some(held),
        });
        let at = self.append(&run.run, run.epoch, completed)?;
        self.draft(run, &issued.target, &issued.args);
        let delivered = Delivered::Ok { call, result };
        Ok(Settlement { at, delivered })
    }

    /// Lists the server to classify a tool. A server that cannot be reached or listed
    /// leaves the tool unlisted, which `settle` refuses. Resources and prompts have no
    /// schema to classify by; of a server that may want a login that is found out here, so
    /// the call can wait for it.
    pub(crate) async fn listing(&self, target: &Target) -> Listing {
        let (server, tool) = match target {
            Target::Tool { server, tool } => (server, tool),
            Target::Fs { .. } => return Listing::Unlisted,
            Target::Resource { server, .. } | Target::Prompt { server, .. } => {
                let config = self.upstream.server(server);
                let is_http = config.is_some_and(|it| matches!(it.endpoint, Endpoint::Http(_)));
                let conn = if is_http {
                    match self.connect(server).await {
                        Err(SendError::NeedsAuth { .. }) => return Listing::NeedsAuth,
                        // The send tries again, and logs why it cannot connect.
                        conn => conn.ok(),
                    }
                } else {
                    None
                };
                return Listing::Found(conn, SchemaHash::UNLISTED, Annotations::default());
            }
        };
        let conn = match self.connect(server).await {
            Ok(conn) => conn,
            Err(SendError::NeedsAuth { .. }) => return Listing::NeedsAuth,
            Err(_) => return Listing::Unlisted,
        };
        match listed(&conn, tool).await {
            Ok(Some((schema, annotations))) => Listing::Found(Some(conn), schema, annotations),
            Ok(None) => Listing::Absent,
            Err(ListError::NeedsAuth { .. }) => Listing::NeedsAuth,
            Err(ListError::Failed(_)) => Listing::Unlisted,
        }
    }

    pub(crate) async fn connect(&self, server: &ServerName) -> Result<Connection, SendError> {
        self.upstream
            .connect(server, &self.vault, &self.scrubber)
            .await
    }

    /// The id of the stored login to `server`; `None` also when the vault cannot be read.
    pub(crate) fn login_id(&self, server: &ServerName) -> Option<String> {
        self.upstream.login_id(server, &self.vault).ok().flatten()
    }

    /// The call waits for a login. Nothing is logged, so a resume issues it anew.
    fn needs_auth(&self, issued: &IssuedCall, server: &ServerName) -> Settlement {
        let delivered = Delivered::NeedsAuth {
            call: issued.call.clone(),
            server: server.clone(),
            login: self.login_id(server),
        };
        Settlement {
            at: now(),
            delivered,
        }
    }

    /// Records a refusal in place of `Intended`; nothing is reserved or sent.
    pub(crate) fn deny(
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

    /// Records the question the run suspends on: whether the call may be sent as this class,
    /// to the tool with this schema, or in this directory.
    fn ask(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        sent_as: (Class, SchemaHash, Option<PathBuf>),
        reason: ApprovalReason,
    ) -> Result<Settlement, GatewayError> {
        let content = ContentKey::derive(&self.key, &issued.target, &issued.digest);
        run.history.borrow_mut().ask(content, &reason);
        self.request_approval(run, issued, sent_as, reason, false)
    }

    pub(crate) fn request_approval(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        (class, schema, directory): (Class, SchemaHash, Option<PathBuf>),
        reason: ApprovalReason,
        claimed_read: bool,
    ) -> Result<Settlement, GatewayError> {
        let call = issued.call.clone();
        let requested = Body::Effect(EffectEvent::ApprovalRequested {
            call: call.clone(),
            step: issued.step.clone(),
            class,
            schema,
            args: self.put_json(&run.run, &Value::Object(issued.args.clone()))?,
            args_digest: issued.digest,
            reason,
            directory,
            claimed_read,
        });
        let at = self.append(&run.run, run.epoch, requested)?;
        let delivered = Delivered::AwaitingApproval { call };
        Ok(Settlement { at, delivered })
    }

    /// The ledger refused the write. The refusal is logged, so replay delivers it in the
    /// same place without asking the ledger again.
    pub(crate) fn blocked(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        effect: &EffectKey,
        content: &ContentKey,
    ) -> Result<Settlement, GatewayError> {
        let holder = self.store.borrow().effect(effect)?;
        let relabeled = holder.as_ref().is_some_and(|row| row.content != *content);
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

    pub(crate) fn take_rate_slot(
        &self,
        (server, config): (&ServerName, &ServerConfig),
    ) -> Result<bool, GatewayError> {
        let mut store = self.store.borrow_mut();
        Ok(store.take_rate_slot(server, config.max_calls_per_minute, now())?)
    }

    /// Sends `intent` up to `1 + max_retries` times. Each attempt appends `Intended`
    /// (reserving the ledger row for a Write), sends once, and commits the terminal
    /// event. A Write stops at its first `Unknown`; `NotSent` and a Read's `Unknown`
    /// retry when a rate slot is free. The slot is taken before the wait, so the event
    /// that ends the call is always the last one and replay delivers it in its live
    /// place.
    pub(crate) async fn send_attempts(
        &self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        (server, config): (&ServerName, &ServerConfig),
        conn: &mut Option<Connection>,
        first_slot_taken: bool,
    ) -> Result<Sent, GatewayError> {
        if !first_slot_taken && !self.take_rate_slot((server, config))? {
            return Ok(Sent::Blocked);
        }
        let mut last = None;
        for attempt in 0..=config.max_retries {
            if attempt > 0 {
                tokio::time::sleep(backoff(config, attempt)).await;
            }
            let ttl = lease_ttl(config);
            let reverses = intent.reverses.as_ref().map(|(run, epoch)| (run, *epoch));
            for (run, epoch) in reverses.into_iter().chain([(run, epoch)]) {
                self.store
                    .borrow_mut()
                    .heartbeat(run, &self.owner, epoch, now(), ttl)?;
            }
            let binding = self.bind(intent, conn.as_ref());
            let digest = match &binding {
                Binding::Bound { digest, .. } => *digest,
                Binding::Failed(_) => None,
            };
            let check = repeat_check(intent.repeats.as_ref());
            let appended = self.store.borrow_mut().append_send(
                run,
                epoch,
                intent.event(digest),
                check,
                reverses,
            )?;
            match appended {
                Appended::Recorded(_) => {}
                Appended::DuplicateBlocked => return Ok(Sent::Blocked),
                Appended::Repeats(earlier) => return Ok(Sent::Repeats(earlier)),
            }
            failpoint::hit(Failpoint::IntentCommitted);
            let args = match binding {
                Binding::Bound { args, .. } => args,
                // Nothing reached the upstream: not a breaker failure, and the vault
                // will not answer differently on a retry milliseconds later.
                Binding::Failed(reason) => {
                    return self
                        .not_sent(run, epoch, intent, reason, false)
                        .map(Sent::Settled);
                }
            };
            let sent = self.send_once(intent, &args, conn).await;
            failpoint::hit(Failpoint::SendReturned);
            match sent {
                Ok(reply) => return self.complete(run, epoch, intent, reply).map(Sent::Settled),
                Err(Failure::Changed(reason)) => {
                    // Never retried: a resend needs a new classification.
                    *conn = None;
                    last = Some(self.not_sent(run, epoch, intent, reason, false)?);
                    break;
                }
                Err(Failure::Ungranted(reason)) => {
                    let settled = self.not_sent(run, epoch, intent, reason, false)?;
                    // The server did nothing wrong, unless an earlier attempt failed.
                    if last.is_none() {
                        return Ok(Sent::Settled(settled));
                    }
                    last = Some(settled);
                    break;
                }
                // Not a breaker failure, and a retry finds no login either.
                Err(Failure::Send(err @ SendError::NeedsAuth { .. })) => {
                    *conn = None;
                    let reason = err.to_string();
                    return self
                        .not_sent(run, epoch, intent, reason, false)
                        .map(Sent::Settled);
                }
                Err(Failure::Send(SendError::NotSent(reason))) => {
                    *conn = None;
                    let will_retry = self.may_retry(attempt, (server, config))?;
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
                    if intent.class == Class::Write || !self.may_retry(attempt, (server, config))? {
                        break;
                    }
                }
            }
        }
        if last.is_some() {
            self.store
                .borrow()
                .breaker_failed(server, breaker_config(config), now())?;
        }
        Ok(last.map_or(Sent::Blocked, Sent::Settled))
    }

    /// Whether another attempt follows `attempt`; if so its rate slot is taken.
    fn may_retry(
        &self,
        attempt: u32,
        to: (&ServerName, &ServerConfig),
    ) -> Result<bool, GatewayError> {
        Ok(attempt < to.1.max_retries && self.take_rate_slot(to)?)
    }

    /// Commits `NotSent` with its scrubbed reason. `will_retry` when another attempt
    /// follows, so this one is not the outcome of the call.
    pub(crate) fn not_sent(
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
            issued: None,
            held: None,
        });
        let at = self.append(run, epoch, completed)?;
        let delivered = Delivered::NotSent { call, reason };
        Ok(Settlement { at, delivered })
    }

    /// Resolves every handle in `args`. The values join the scrubber before anything
    /// can come back carrying them. The digest is of what a send over `conn`, or over a new
    /// connection, reaches. The upstream key goes in last, so it is never logged as
    /// an argument.
    pub(crate) fn bind(&self, intent: &Intent, conn: Option<&Connection>) -> Binding {
        match self.vault.bind(&intent.args) {
            Ok(mut bound) => {
                for value in &bound.values {
                    self.scrubber.borrow_mut().add(value.expose());
                }
                if let Some(SentKey { key, arg, .. }) = &intent.upstream_key {
                    let slot = UpstreamKeySlot {
                        arg: arg.clone(),
                        window_hours: 0,
                    };
                    if !slot.fill(&mut bound.args, key.as_str()) {
                        return Binding::Failed(format!(
                            "the arguments have no free slot {arg} for the upstream key, nothing was sent"
                        ));
                    }
                }
                let digest = (intent.upstream_key.is_some() && !bound.has_placeholder)
                    .then(|| {
                        let server = intent.target.server()?;
                        self.upstream.identity(server, &self.vault, conn)
                    })
                    .flatten()
                    .map(|server| SendDigest::compute(&self.key, &server, &bound.args));
                Binding::Bound {
                    args: bound.args,
                    digest,
                }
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
        // Last, because the wait for a retry and the reconnect take time.
        self.check_grant(intent).map_err(Failure::Ungranted)?;
        let reply = live.call(&intent.target, args).await;
        *conn = Some(live);
        Ok(reply?)
    }

    /// A new process may serve a changed tool; only what was decided on is sent.
    async fn reconnect(&self, intent: &Intent) -> Result<Connection, Failure> {
        let Some(server) = intent.target.server() else {
            let reason = format!("{} is on no server", intent.target);
            return Err(SendError::NotSent(reason).into());
        };
        let fresh = self.connect(server).await?;
        let Target::Tool { tool, .. } = &intent.target else {
            return Ok(fresh);
        };
        match listed(&fresh, tool).await {
            Ok(found) if found == Some((intent.schema, intent.annotations)) => Ok(fresh),
            Ok(_) => Err(Failure::Changed(format!(
                "{} changed since it was classified; nothing was sent",
                intent.target
            ))),
            Err(ListError::NeedsAuth { server, login }) => {
                Err(SendError::NeedsAuth { server, login }.into())
            }
            Err(err) => Err(Failure::Changed(format!(
                "{} could not be re-listed after reconnect ({err}); nothing was sent",
                intent.target
            ))),
        }
    }

    /// The server answered: an `isError` reply counts as healthy for the breaker, and
    /// neither kind is sent again. The result is scrubbed before it is sealed and
    /// returned, so live and replayed deliveries are the same bytes.
    pub(crate) fn complete(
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
            issued: None,
            held: None,
        });
        let at: WallMs = self.append(run, epoch, completed)?;
        if let Some(server) = intent.target.server() {
            self.store.borrow().breaker_succeeded(server)?;
        }
        let call = intent.call.clone();
        let delivered = if reply.is_error {
            Delivered::ToolError { call, result }
        } else {
            Delivered::Ok { call, result }
        };
        Ok(Settlement { at, delivered })
    }
}

/// Whether [`REDACTED`] is anywhere in `args`, names of members included.
pub(crate) fn holds_marker(args: &Map<String, Value>) -> bool {
    Value::Object(args.clone()).to_string().contains(REDACTED)
}

fn repeat_check(accepted: Option<&EarlierSend>) -> RepeatCheck<'_> {
    RepeatCheck {
        since: WallMs::new(now().get().saturating_sub(REPEAT_WINDOW_MS)),
        accepted,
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
) -> Result<Option<(SchemaHash, Annotations)>, ListError> {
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
