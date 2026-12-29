//! Recovery at process start of the calls a dead process left in flight, and run leases.

use std::collections::BTreeMap;

use tw_model::{
    Body, CallId, Class, Decision, EffectEvent, Event, Mode, RunId, Target, UnknownCause,
};
use tw_store::{Epoch, StoreError};

use crate::invoke::{Intent, Sent, breaker_config, listed};
use crate::{Delivered, Gateway, GatewayError, LEASE_MARGIN, now};
use tw_policy::{Annotations, classify, disallowed_secret};

/// A call recovery settled.
#[derive(Debug, Clone, PartialEq)]
pub struct Recovered {
    pub run: RunId,
    pub call: CallId,
    pub outcome: Delivered,
}

impl Gateway {
    /// Settles the open calls of every run whose lease holder is gone. Runs a live
    /// process holds are left alone: their calls are in flight.
    pub async fn recover(&self) -> Result<Vec<Recovered>, GatewayError> {
        let mut runs: Vec<RunId> = Vec::new();
        for (run, _) in self.store.borrow().open_intents()? {
            if runs.last() != Some(&run) {
                runs.push(run);
            }
        }
        let mut recovered = Vec::new();
        for run in runs {
            let Some(epoch) = self.claim(&run)? else {
                continue;
            };
            let settled = self.settle_open_intents(&run, epoch).await;
            recovered.extend(self.give_up(&run, epoch, settled)?);
        }
        Ok(recovered)
    }

    /// Ends every `Intended` of `run` that has no terminal event as `Unknown(Crash)`,
    /// then retries each such Read once per the server's retry policy with the same
    /// effect key. A Write stays `Unknown`; see [`Gateway::settle_unknowns`].
    pub(crate) async fn settle_open_intents(
        &self,
        run: &RunId,
        epoch: Epoch,
    ) -> Result<Vec<Recovered>, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        let mut open: BTreeMap<&CallId, bool> = BTreeMap::new();
        for event in &events {
            if let Body::Effect(effect) = &event.body {
                let intended = matches!(effect, EffectEvent::Intended { .. });
                open.insert(effect.call(), intended);
            }
        }
        let mut recovered = Vec::new();
        for (call, _) in open.into_iter().filter(|(_, open)| *open) {
            if self.is_stopping() {
                break;
            }
            let crash = Body::Effect(EffectEvent::Unknown {
                call: call.clone(),
                cause: UnknownCause::Crash,
            });
            self.append(run, epoch, crash)?;
            let outcome = self.retry_read(run, epoch, &events, call).await?;
            recovered.push(Recovered {
                run: run.clone(),
                call: call.clone(),
                outcome: outcome.unwrap_or_else(|| Delivered::Unknown {
                    call: call.clone(),
                    cause: UnknownCause::Crash,
                }),
            });
        }
        Ok(recovered)
    }

    /// Does `work` under the run's lease, which is given up also when `work` fails.
    pub(crate) fn holding<T>(
        &self,
        run: &RunId,
        work: impl FnOnce(Epoch) -> Result<T, GatewayError>,
    ) -> Result<T, GatewayError> {
        let epoch = self
            .claim(run)?
            .ok_or_else(|| GatewayError::RunBusy(run.clone()))?;
        self.give_up(run, epoch, work(epoch))
    }

    /// Gives up the lease after `done`. An error in `done` is what the caller needs, so
    /// it wins over a failed release; a lease that cannot be given up expires.
    pub(crate) fn give_up<T>(
        &self,
        run: &RunId,
        epoch: Epoch,
        done: Result<T, GatewayError>,
    ) -> Result<T, GatewayError> {
        let released = self.store.borrow_mut().release(run, &self.owner, epoch);
        let done = done?;
        released?;
        Ok(done)
    }

    /// Takes the run's lease, also from a holder whose process has exited. `None` when a
    /// live process holds it.
    pub(crate) fn claim(&self, run: &RunId) -> Result<Option<Epoch>, GatewayError> {
        let mut store = self.store.borrow_mut();
        let holder = match store.acquire(run, &self.owner, now(), LEASE_MARGIN) {
            Ok(epoch) => return Ok(Some(epoch)),
            Err(StoreError::LeaseHeld { owner, .. }) if holder_gone(&owner) => owner,
            Err(StoreError::LeaseHeld { .. }) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        match store.take_over(run, &self.owner, &holder, now(), LEASE_MARGIN) {
            Ok(epoch) => Ok(Some(epoch)),
            Err(StoreError::LeaseHeld { .. }) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// The outcome of resending a crashed Read; `None` when it was not resent and stays
    /// `Unknown`.
    async fn retry_read(
        &self,
        run: &RunId,
        epoch: Epoch,
        events: &[Event],
        call: &CallId,
    ) -> Result<Option<Delivered>, GatewayError> {
        let Some(mut intent) = self.last_intent(run, events, call)? else {
            return Ok(None);
        };
        let Some(server) = intent.target.server().cloned() else {
            // What a dry run would have written is known only to its replay.
            let dry_run = matches!(
                events.first().map(|event| &event.body),
                Some(Body::RunStarted {
                    mode: Mode::DryRun,
                    ..
                })
            );
            return if dry_run {
                Ok(None)
            } else {
                self.read_again(run, epoch, intent)
            };
        };
        let Some(config) = self.upstream.server(&server).cloned() else {
            return Ok(None);
        };
        let breaker = breaker_config(&config);
        let breaker_allows = self
            .store
            .borrow()
            .breaker_allows(&server, breaker, now())?;
        if intent.class != Class::Read || !breaker_allows {
            return Ok(None);
        }
        // Resend only what current policy still allows as a Read of the same tool.
        let Ok(conn) = self.connect(&server).await else {
            return Ok(None);
        };
        let (schema, annotations) = match &intent.target {
            Target::Tool { tool, .. } => match listed(&conn, tool).await {
                Ok(Some(listed)) => listed,
                _ => return Ok(None),
            },
            _ => (intent.schema, Annotations::default()),
        };
        let now_classified = classify(&self.policy, &intent.target, &schema, &annotations);
        let args = serde_json::Value::Object(intent.args.clone());
        let Ok(secrets) = tw_model::secret_handles(&args) else {
            return Ok(None);
        };
        let still_allowed_read = schema == intent.schema
            && now_classified.class == Class::Read
            && now_classified.decision == Decision::Allow
            && disallowed_secret(&self.policy, &intent.target, &schema, &secrets).is_none();
        if !still_allowed_read {
            return Ok(None);
        }
        intent.annotations = annotations;
        // Only a resend can bring back upstream text; a secret that cannot be loaded for
        // scrubbing leaves the call Unknown instead of blocking the command.
        if self.seed_scrubber().is_err() {
            return Ok(None);
        }
        let settled = self
            .send_attempts(
                run,
                epoch,
                &intent,
                (&server, &config),
                &mut Some(conn),
                false,
            )
            .await?;
        Ok(match settled {
            Sent::Settled(settled) => Some(settled.delivered),
            Sent::Blocked | Sent::Repeats(_) => None,
        })
    }

    pub(crate) fn last_intent(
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
            target,
            class,
            schema,
            args,
            effect,
            content,
            upstream_key,
            replaces,
            directory,
            review,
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
            target: target.clone(),
            class: *class,
            schema: *schema,
            args_blob: *args,
            args: arguments,
            effect: *effect,
            content: *content,
            upstream_key: upstream_key.clone(),
            repeats: None,
            reverses: None,
            replaces: *replaces,
            directory: directory.clone(),
            review: *review,
            granted_by: None,
            annotations: Annotations::default(),
        }))
    }
}

/// True when `owner` names another process of this host that has exited. An owner in
/// another form, this process, or a live (or unprobeable) pid counts as present, so the
/// lease then waits for expiry.
pub(crate) fn holder_gone(owner: &str) -> bool {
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
