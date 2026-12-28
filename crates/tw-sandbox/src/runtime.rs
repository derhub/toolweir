//! Drives one run: replays what its log holds, then issues live calls until the script
//! ends or the run has to wait: for the user, a timer, or a signal.

use std::collections::{BTreeMap, VecDeque};
use std::panic::AssertUnwindSafe;

use futures_util::future::LocalBoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use serde_json::Value;
use tokio::time::{Interval, MissedTickBehavior, interval, sleep};
use tw_gateway::{
    Delivered, EndedAt, Gateway, GatewayError, HEARTBEAT, Issue, IssuedCall, IssuedWait, OpenWait,
    RunHandle, Settlement, waiting_for,
};
use tw_model::Waiting;
use wasmtime::Module;

use crate::guest::{Guest, Input, State, Turn};
use crate::host_api::{HostRequest, outcome_json};
use crate::{End, Report, Sandbox, SandboxError, Usage};

/// Calls of one run in flight at once; more wait in issue order.
const MAX_IN_FLIGHT: usize = 16;

/// How the script itself ended; the run ends once its calls have.
enum Ended {
    Done(Value),
    Failed(String),
}

/// What a fork takes over from the run it was forked from.
enum TakenOver {
    Call(Box<IssuedCall>),
    Wait(OpenWait),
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
    /// What a fork is still to take over, in the order it is to be delivered.
    taken_over: BTreeMap<EndedAt, (u32, TakenOver)>,
    /// The calls a fork makes again that have no outcome yet, and when they ended before.
    made_again: BTreeMap<u32, EndedAt>,
    in_flight: FuturesUnordered<LocalBoxFuture<'a, Result<(u32, Settlement), GatewayError>>>,
    /// Outcomes committed while the script was busy, in commit order.
    ready: VecDeque<(u32, Settlement)>,
    /// Sleeps and signals that have not ended, in issue order.
    open: Vec<(u32, OpenWait)>,
    /// The call the user has to decide.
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
        taken_over: BTreeMap::new(),
        made_again: BTreeMap::new(),
        in_flight: FuturesUnordered::new(),
        ready: VecDeque::new(),
        open: Vec::new(),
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

    /// Starts calls and delivers their outcomes until nothing is left to do but wait for a
    /// timer or a signal, or a call needs the user. In that case nothing more is started or
    /// delivered, and the calls in flight are awaited, so a suspended run has no open intent.
    async fn live(&mut self) -> Result<(), SandboxError> {
        loop {
            if self.ended.is_some() {
                // The script sees no order any more; its calls are only to be logged.
                let left = std::mem::take(&mut self.taken_over).into_values();
                self.queued.extend(left.filter_map(|(op, left)| match left {
                    TakenOver::Call(call) => Some((op, *call)),
                    TakenOver::Wait(_) => None,
                }));
            }
            if matches!(self.ended, Some(Ended::Failed(_))) {
                // A failed script sends nothing new, but what it had started is settled.
                self.queued.retain(|(_, call)| call.in_log());
            }
            if self.waiting.is_none() {
                if self.ended.is_none() && self.ready.is_empty() && self.take_over().await? {
                    if let Some((op, settlement)) = self.ready.pop_front() {
                        self.deliver(op, settlement).await?;
                    }
                    continue;
                }
                self.start_queued();
                if self.ended.is_none() && self.ready.is_empty() {
                    self.end_waits()?;
                }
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

    /// Settles what is next to be taken over; `false` when there is nothing, or a call made
    /// again has to have its outcome first. Only one, because what it leads to may come
    /// before the one after it.
    async fn take_over(&mut self) -> Result<bool, SandboxError> {
        let Some((next, _)) = self.taken_over.first_key_value() else {
            return Ok(false);
        };
        if self.made_again.values().any(|before| before < next) {
            return Ok(false);
        }
        match self.taken_over.pop_first() {
            Some((_, (op, TakenOver::Call(call)))) => {
                let settlement = self.gateway.settle(self.run, *call).await?;
                self.settled((op, settlement));
            }
            Some((_, (op, TakenOver::Wait(wait)))) => {
                match self.gateway.end_wait(self.run, &wait)? {
                    Some(settlement) => self.ready.push_back((op, settlement)),
                    // Its signal was delivered before; it waits for another one.
                    None => self.open.push((op, wait)),
                }
            }
            None => {}
        }
        Ok(true)
    }

    /// Starts calls in issue order. While there is something left to take over, only those
    /// that ended before it: no other may get ahead of it.
    fn start_queued(&mut self) {
        let (gateway, run) = (self.gateway, self.run);
        let until = self.taken_over.keys().next().copied();
        let is_next = |(_, call): &(u32, IssuedCall)| {
            until.is_none_or(|until| call.ended_before().is_some_and(|before| before < until))
        };
        while self.in_flight.len() < MAX_IN_FLIGHT
            && let Some(at) = self.queued.iter().position(is_next)
            && let Some((op, call)) = self.queued.remove(at)
        {
            self.in_flight.push(Box::pin(async move {
                Ok((op, gateway.settle(run, call).await?))
            }));
        }
    }

    /// Ends the waits whose time is over or whose signal is there, the earliest first. In a
    /// dry run that is one at a time: what it leads to comes before any later time.
    fn end_waits(&mut self) -> Result<(), SandboxError> {
        let (gateway, run) = (self.gateway, self.run);
        let idle = self.in_flight.is_empty();
        let mut due = Vec::new();
        for (op, wait) in &self.open {
            if let Some(at) = gateway.ends_at(run, wait, idle)? {
                due.push((at, *op));
            }
        }
        due.sort_unstable();
        if run.is_dry() {
            due.truncate(1);
        }
        for (_, op) in due {
            let Some(at) = self.open.iter().position(|(open, _)| *open == op) else {
                continue;
            };
            // `None` when an earlier wait took the signal.
            if let Some(settlement) = gateway.end_wait(run, &self.open[at].1)? {
                self.open.remove(at);
                self.ready.push_back((op, settlement));
            }
        }
        Ok(())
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
            match request {
                HostRequest::Call(call) => {
                    if let Issue::Pending(call) = self.gateway.issue(self.run, call)? {
                        self.enqueue(call);
                    }
                }
                HostRequest::Wait(wait) => {
                    if let IssuedWait::Open(wait) = self.gateway.issue_wait(self.run, &wait)? {
                        match wait.ended_before() {
                            Some(before) => {
                                let wait = (self.issued, TakenOver::Wait(wait));
                                self.taken_over.insert(before, wait);
                            }
                            None => self.open.push((self.issued, wait)),
                        }
                    }
                }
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

    fn enqueue(&mut self, call: IssuedCall) {
        let op = self.issued;
        if let Some(before) = call.ended_before() {
            if call.is_reused() {
                let call = TakenOver::Call(Box::new(call));
                self.taken_over.insert(before, (op, call));
                return;
            }
            self.made_again.insert(op, before);
        }
        self.queued.push_back((op, call));
    }

    async fn progress_or_turn(&mut self) -> Result<Option<Turn>, SandboxError> {
        tokio::select! {
            turn = self.guest.turn() => return Ok(Some(turn?)),
            Some(settled) = self.in_flight.next() => self.settled(settled?),
            _ = self.beat.tick() => self.gateway.heartbeat(self.run)?,
        }
        Ok(None)
    }

    /// Waits for a call in flight, the next timer, or the next heartbeat, after which the
    /// caller also looks for signals.
    async fn progress(&mut self) -> Result<(), SandboxError> {
        let timers = self.open.iter().filter_map(|(_, wait)| wait.time_left());
        let next = timers.min().unwrap_or(HEARTBEAT);
        tokio::select! {
            () = sleep(next), if self.ended.is_none() && self.waiting.is_none() => {}
            Some(settled) = self.in_flight.next() => self.settled(settled?),
            _ = self.beat.tick() => self.gateway.heartbeat(self.run)?,
        }
        Ok(())
    }

    fn settled(&mut self, (op, settlement): (u32, Settlement)) {
        self.made_again.remove(&op);
        let waiting = match &settlement.delivered {
            Delivered::AwaitingApproval { call } => Waiting::Approval(call.clone()),
            Delivered::Unknown { call, .. } => Waiting::Resolution(call.clone()),
            _ => return self.ready.push_back((op, settlement)),
        };
        self.waiting.get_or_insert(waiting);
    }

    /// Records how the run leaves this process.
    fn end(&mut self) -> Result<End, SandboxError> {
        let waits = || waiting_for(self.open.iter().map(|(_, wait)| wait));
        let waiting = self.waiting.take().or_else(|| match &self.ended {
            Some(_) => None,
            None => waits(),
        });
        if let Some(waiting) = waiting {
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
