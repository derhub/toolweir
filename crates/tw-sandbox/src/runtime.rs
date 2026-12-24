//! Drives one run: replays what its log holds, then issues live calls until the script
//! ends or the run has to wait for the user.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;

use futures_util::future::LocalBoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use serde_json::Value;
use tokio::time::{Interval, MissedTickBehavior, interval};
use tw_gateway::{
    Delivered, Gateway, GatewayError, HEARTBEAT, Issue, IssuedCall, RunHandle, Settlement,
};
use tw_model::Waiting;
use wasmtime::Module;

use crate::guest::{Guest, Input, State, Turn};
use crate::host_api::outcome_json;
use crate::{End, Report, Sandbox, SandboxError, Usage};

/// Calls of one run in flight at once; more wait in issue order.
const MAX_IN_FLIGHT: usize = 16;

/// How the script itself ended; the run ends once its calls have.
enum Ended {
    Done(Value),
    Failed(String),
}

struct Driver<'a> {
    sandbox: &'a Sandbox,
    gateway: &'a Gateway,
    run: &'a RunHandle,
    guest: Guest,
    beat: Interval,
    /// Requests issued so far, which is also the highest op id.
    issued: u32,
    /// Issued calls the log holds no outcome of, not started yet.
    queued: VecDeque<(u32, IssuedCall)>,
    in_flight: FuturesUnordered<LocalBoxFuture<'a, Result<(u32, Settlement), GatewayError>>>,
    /// Outcomes committed while the script was busy, in commit order.
    ready: VecDeque<(u32, Settlement)>,
    waiting: Option<Waiting>,
    ended: Option<Ended>,
    clock_ms: i64,
    usage: Usage,
}

/// Drives `run` until it ends or suspends. On an error or a panic the lease is given up, so
/// the run can be resumed at once.
pub(crate) async fn drive(
    sandbox: &Sandbox,
    gateway: &Gateway,
    run: &RunHandle,
    source: &str,
    module: Module,
) -> Result<Report, SandboxError> {
    // Unwind safe: the driver and its calls in flight are dropped with the panic, and
    // what the store committed is what a resume reads.
    let driven = AssertUnwindSafe(drive_to_end(sandbox, gateway, run, source, module))
        .catch_unwind()
        .await
        .unwrap_or(Err(SandboxError::Panicked));
    if driven.is_err() {
        // The error is what the caller needs; a lease that cannot be given up expires.
        let _ = gateway.release(run);
    }
    driven
}

async fn drive_to_end(
    sandbox: &Sandbox,
    gateway: &Gateway,
    run: &RunHandle,
    source: &str,
    module: Module,
) -> Result<Report, SandboxError> {
    let mut beat = interval(HEARTBEAT);
    beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let driver = Driver {
        sandbox,
        gateway,
        run,
        guest: Guest::spawn(sandbox.engine.clone(), module)?,
        beat,
        issued: 0,
        queued: VecDeque::new(),
        in_flight: FuturesUnordered::new(),
        ready: VecDeque::new(),
        waiting: None,
        ended: None,
        clock_ms: run.started_at.get(),
        usage: Usage::default(),
    };
    driver.run(source).await
}

impl Driver<'_> {
    async fn run(mut self, source: &str) -> Result<Report, SandboxError> {
        let start = Input::Start {
            source: source.to_owned(),
            seed: *self.run.seed.as_bytes(),
        };
        let matched = match self.replay(start).await {
            Err(SandboxError::Gateway(GatewayError::Diverged { .. })) => false,
            matched => matched?,
        };
        if !matched {
            self.gateway.finish_diverged(self.run)?;
            return Ok(self.report(End::Diverged));
        }
        self.live().await?;
        let end = self.end()?;
        Ok(self.report(end))
    }

    /// Starts the script and delivers every recorded outcome in commit order. `false`
    /// when the script does not issue the calls the log holds. No call is started here,
    /// so a run that diverged has sent nothing.
    async fn replay(&mut self, start: Input) -> Result<bool, SandboxError> {
        self.stretch(start).await?;
        while self.ended.is_none() {
            let Some((op, settlement)) = self.run.next_recorded() else {
                break;
            };
            if op > self.issued {
                return Ok(false);
            }
            self.deliver(op, settlement).await?;
        }
        Ok(!self.run.expects_calls())
    }

    /// Starts calls and delivers their outcomes until nothing is left to do, or a call
    /// needs the user. In that case nothing more is started or delivered, and the calls
    /// in flight are awaited, so a suspended run has no open intent.
    async fn live(&mut self) -> Result<(), SandboxError> {
        loop {
            if matches!(self.ended, Some(Ended::Failed(_))) {
                // A failed script sends nothing new, but what it had started is settled.
                self.queued.retain(|(_, call)| call.in_log());
            }
            if self.waiting.is_none() {
                self.start_queued();
                if self.ended.is_none()
                    && let Some((op, settlement)) = self.ready.pop_front()
                {
                    self.deliver(op, settlement).await?;
                    continue;
                }
            }
            if self.in_flight.is_empty() {
                return Ok(());
            }
            self.progress().await?;
        }
    }

    fn start_queued(&mut self) {
        let (gateway, run) = (self.gateway, self.run);
        while self.in_flight.len() < MAX_IN_FLIGHT
            && let Some((op, call)) = self.queued.pop_front()
        {
            self.in_flight.push(Box::pin(async move {
                Ok((op, gateway.settle(run, call).await?))
            }));
        }
    }

    async fn deliver(&mut self, op: u32, settlement: Settlement) -> Result<(), SandboxError> {
        // The wall clock can step back between two commits; a script never sees that.
        self.clock_ms = self.clock_ms.max(settlement.at.get());
        let Some(outcome) = outcome_json(settlement.delivered) else {
            return Ok(());
        };
        let outcome = outcome.to_string();
        self.stretch(Input::Settle { op, outcome }).await
    }

    /// Runs the script until it waits or ends, while calls in flight make progress.
    async fn stretch(&mut self, input: Input) -> Result<(), SandboxError> {
        // The log holds a later call of this script, so this stretch ran before.
        let replayed = self.run.expects_calls();
        self.guest.send(input, self.clock_ms, !replayed)?;
        let turn = loop {
            if let Some(turn) = self.progress_or_turn().await? {
                break turn;
            }
        };
        self.usage = turn.usage;
        if !replayed {
            turn.logs.iter().for_each(|line| (self.sandbox.log)(line));
        }
        for request in turn.requests {
            self.issued += 1;
            if let Issue::Pending(call) = self.gateway.issue(self.run, request)? {
                self.queued.push_back((self.issued, call));
            }
        }
        self.ended = match turn.state {
            State::Idle => None,
            State::Done(json) => {
                let result = serde_json::from_str(&json).map_err(GatewayError::from)?;
                Some(Ended::Done(result))
            }
            State::Failed(message) => Some(Ended::Failed(message)),
            State::TimedOut if replayed => {
                return Err(SandboxError::ReplayTimedOut(self.run.run.clone()));
            }
            State::TimedOut => Some(Ended::Failed(
                "the script ran too long without waiting for a call".to_owned(),
            )),
        };
        Ok(())
    }

    async fn progress_or_turn(&mut self) -> Result<Option<Turn>, SandboxError> {
        tokio::select! {
            turn = self.guest.turn() => return Ok(Some(turn?)),
            Some(settled) = self.in_flight.next() => self.settled(settled?),
            _ = self.beat.tick() => self.gateway.heartbeat(self.run)?,
        }
        Ok(None)
    }

    async fn progress(&mut self) -> Result<(), SandboxError> {
        tokio::select! {
            Some(settled) = self.in_flight.next() => self.settled(settled?),
            _ = self.beat.tick() => self.gateway.heartbeat(self.run)?,
        }
        Ok(())
    }

    fn settled(&mut self, (op, settlement): (u32, Settlement)) {
        let waiting = match &settlement.delivered {
            Delivered::AwaitingApproval { call } => Waiting::Approval(call.clone()),
            Delivered::Unknown { call, .. } => Waiting::Resolution(call.clone()),
            _ => return self.ready.push_back((op, settlement)),
        };
        self.waiting.get_or_insert(waiting);
    }

    /// Records how the run leaves this process.
    fn end(&mut self) -> Result<End, SandboxError> {
        if let Some(waiting) = self.waiting.take() {
            self.gateway.suspend(self.run, waiting.clone())?;
            return Ok(End::Suspended(waiting));
        }
        let ended = self.ended.take().unwrap_or_else(|| {
            Ended::Failed("the script waits on a promise that no call can settle".to_owned())
        });
        Ok(match ended {
            Ended::Done(result) => End::Completed(self.gateway.finish(self.run, Ok(&result))?),
            Ended::Failed(message) => {
                let message = self.gateway.finish(self.run, Err(&message))?;
                End::Failed(message.as_str().unwrap_or_default().to_owned())
            }
        })
    }

    fn report(&self, end: End) -> Report {
        Report {
            run: self.run.run.clone(),
            end,
            usage: self.usage,
        }
    }
}
