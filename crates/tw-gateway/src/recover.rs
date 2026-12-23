//! Recovery at process start and user resolution of `Unknown` calls.

use std::collections::BTreeMap;

use tw_model::{
    Body, CallId, Class, EffectEvent, Event, Resolution, Resolver, RunId, Target, UnknownCause,
};
use tw_store::{Epoch, StoreError};

use crate::invoke::{Intent, listed};
use crate::{Delivered, Gateway, GatewayError, LEASE_MARGIN, now};
use tw_model::Decision;
use tw_policy::{classify, disallowed_secret};

/// A call recovery settled.
#[derive(Debug, Clone, PartialEq)]
pub struct Recovered {
    pub run: RunId,
    pub call: CallId,
    pub outcome: Delivered,
}

impl Gateway {
    /// Ends every `Intended` that has no terminal event as `Unknown(Crash)`, in runs
    /// whose lease holder is gone, then retries each such Read once per the server's
    /// retry policy with the same effect key. A Write stays `Unknown` until resolved.
    /// Runs a live process holds are left alone: their calls are in flight.
    pub async fn recover(&mut self) -> Result<Vec<Recovered>, GatewayError> {
        let mut by_run: BTreeMap<RunId, Vec<CallId>> = BTreeMap::new();
        for (run, call) in self.store.open_intents()? {
            by_run.entry(run).or_default().push(call);
        }
        let mut recovered = Vec::new();
        for (run, calls) in by_run {
            let Some(epoch) = self.claim(&run)? else {
                continue;
            };
            let events = self.store.read_run(&run)?;
            for call in calls {
                let crash = Body::Effect(EffectEvent::Unknown {
                    call: call.clone(),
                    cause: UnknownCause::Crash,
                });
                let _ = self.store.append(&run, epoch, crash)?;
                let unknown = Delivered::Unknown {
                    call: call.clone(),
                    cause: UnknownCause::Crash,
                };
                let outcome = self
                    .retry_read(&run, epoch, &events, &call, unknown)
                    .await?;
                recovered.push(Recovered {
                    run: run.clone(),
                    call,
                    outcome,
                });
            }
        }
        Ok(recovered)
    }

    /// Appends `Resolved { by: User }` for an `Unknown` call; any other state is refused
    /// naming the call.
    pub fn resolve(&mut self, run: &RunId, call: &CallId, done: bool) -> Result<(), GatewayError> {
        if self.store.read_run(run)?.is_empty() {
            return Err(StoreError::UnknownRun(run.clone()).into());
        }
        let epoch = self
            .claim(run)?
            .ok_or_else(|| GatewayError::RunBusy(run.clone()))?;
        let to = if done {
            Resolution::Done(self.store.put_blob(run, b"null")?)
        } else {
            Resolution::NotDone
        };
        let resolved = Body::Effect(EffectEvent::Resolved {
            call: call.clone(),
            to,
            by: Resolver::User,
        });
        let _ = self.store.append(run, epoch, resolved)?;
        Ok(())
    }

    /// Takes the run's lease, also from a holder whose process has exited. `None` when a
    /// live process holds it.
    fn claim(&mut self, run: &RunId) -> Result<Option<Epoch>, GatewayError> {
        let holder = match self.store.acquire(run, &self.owner, now(), LEASE_MARGIN) {
            Ok(epoch) => return Ok(Some(epoch)),
            Err(StoreError::LeaseHeld { owner, .. }) if holder_gone(&owner) => owner,
            Err(StoreError::LeaseHeld { .. }) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        match self
            .store
            .take_over(run, &self.owner, &holder, now(), LEASE_MARGIN)
        {
            Ok(epoch) => Ok(Some(epoch)),
            Err(StoreError::LeaseHeld { .. }) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    async fn retry_read(
        &mut self,
        run: &RunId,
        epoch: Epoch,
        events: &[Event],
        call: &CallId,
        unknown: Delivered,
    ) -> Result<Delivered, GatewayError> {
        let Some(mut intent) = self.last_intent(run, events, call)? else {
            return Ok(unknown);
        };
        let Some(config) = self.upstream.server(&intent.server).cloned() else {
            return Ok(unknown);
        };
        let breaker_open = self
            .breaker
            .check_allowed(&intent.server, crate::invoke::breaker_config(&config))
            .is_err();
        if intent.class != Class::Read || breaker_open {
            return Ok(unknown);
        }
        // Resend only what current policy still allows as a Read of the same tool.
        let Ok(conn) = self.upstream.connect(&intent.server).await else {
            return Ok(unknown);
        };
        let Ok(Some((schema, annotations))) = listed(&conn, &intent.tool).await else {
            return Ok(unknown);
        };
        let target = Target::Tool {
            server: intent.server.clone(),
            tool: intent.tool.clone(),
        };
        let now_classified = classify(&self.policy, &target, &schema, &annotations);
        let Ok(secrets) = tw_model::secret_handles(&serde_json::Value::Object(intent.args.clone()))
        else {
            return Ok(unknown);
        };
        let still_allowed_read = schema == intent.schema
            && now_classified.class == Class::Read
            && now_classified.decision == Decision::Allow
            && disallowed_secret(&self.policy, &target, &schema, &secrets).is_none();
        if !still_allowed_read {
            return Ok(unknown);
        }
        intent.annotations = annotations;
        // Only a resend can bring back upstream text; a secret that cannot be loaded for
        // scrubbing leaves the call Unknown instead of blocking the command.
        if self.seed_scrubber().is_err() {
            return Ok(unknown);
        }
        self.send_attempts(
            run,
            epoch,
            &intent,
            &config,
            &mut Some(conn),
            false,
            unknown,
        )
        .await
    }

    fn last_intent(
        &self,
        run: &RunId,
        events: &[Event],
        call: &CallId,
    ) -> Result<Option<Intent>, GatewayError> {
        let intended = events.iter().rev().find_map(|event| match &event.body {
            Body::Effect(intended @ EffectEvent::Intended { .. }) if intended.call() == call => {
                Some(intended)
            }
            _ => None,
        });
        let Some(EffectEvent::Intended {
            call,
            step,
            target: Target::Tool { server, tool },
            class,
            schema,
            args,
            effect,
            content,
        }) = intended
        else {
            return Ok(None);
        };
        let serde_json::Value::Object(arguments) = self.blob_json(run, *args)? else {
            return Ok(None);
        };
        Ok(Some(Intent {
            call: call.clone(),
            step: step.clone(),
            server: server.clone(),
            tool: tool.clone(),
            class: *class,
            schema: *schema,
            args_blob: *args,
            args: arguments,
            effect: *effect,
            content: *content,
            annotations: tw_policy::Annotations::default(),
        }))
    }
}

/// True when `owner` names another process of this host that has exited. An owner in
/// another form, this process, or a live (or unprobeable) pid counts as present, so the
/// lease then waits for expiry.
fn holder_gone(owner: &str) -> bool {
    let mut parts = owner.split(':');
    let pid = match (parts.next(), parts.next().map(str::parse::<u32>)) {
        (Some("tw"), Some(Ok(pid))) => pid,
        _ => return false,
    };
    pid != std::process::id() && process_exited(pid)
}

#[cfg(unix)]
fn process_exited(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 sends nothing; it only checks that the process exists.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn process_exited(_pid: u32) -> bool {
    false
}
