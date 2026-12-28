//! Drives one run: replays what its log holds, then issues live calls until the script
//! ends or the run has to wait: for the user, a timer, or a signal.
//!
//! A script `tw.run` starts gets a guest of its own in the same run. The two share nothing, so
//! neither can make a call in the name of the other, and what a review grants stays with the
//! script it is of. What the guests do one after the other depends only on the order outcomes
//! are delivered in, which replay repeats.

use std::collections::{BTreeMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::rc::Rc;

use futures_util::future::LocalBoxFuture;
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use serde_json::{Value, json};
use tokio::time::{Interval, MissedTickBehavior, interval, sleep};
use tw_gateway::{
    Delivered, EndedAt, Gateway, GatewayError, HEARTBEAT, Issue, IssuedCall, IssuedScript,
    IssuedWait, OpenWait, RunHandle, RunningScript, ScriptRequest, Settlement, StartedScript,
    waiting_for,
};
use tw_model::{Waiting, large_integers_as_strings, unsafe_number};
use wasmtime::Module;

use crate::guest::{Guest, Input, MAX_CALLS, Refused, State, Turn};
use crate::host_api::{HostRequest, outcome_json, run_failed, run_refused, with_input};
use crate::{End, FUEL_BUDGET, Report, Sandbox, SandboxError, Usage};

/// Calls of one run in flight at once; more wait in issue order.
const MAX_IN_FLIGHT: usize = 16;
/// Scripts of one run that exist at once, the run's own included. Each has a thread and may
/// use the whole memory limit.
const MAX_SCRIPTS: usize = 8;
/// The run's own script. Any other is named by the op of the `tw.run` that started it.
const MAIN: u32 = 0;
const ROUNDED_RESULT: &str = "the script returned a number beyond 9007199254740991, which may already be rounded; return it as a string";

/// How the script itself ended; the run ends once its calls have.
enum Ended {
    Done(Value),
    Failed(String),
}

/// One script of the run that has not ended.
struct Script {
    guest: Guest,
    /// Set for a script `tw.run` started.
    reviewed: Option<Rc<RunningScript>>,
    /// Requests issued so far, which is also its highest op id.
    issued: u32,
}

/// Which request of which script an op of the run is. A guest counts its own from 1.
#[derive(Clone, Copy)]
struct Asked {
    script: u32,
    op: u32,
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
    module: Module,
    scripts: BTreeMap<u32, Script>,
    /// What is to be handed to the scripts next, in order.
    inputs: VecDeque<(u32, Input)>,
    beat: Interval,
    /// Who asked for each op of the run, in issue order from op 1.
    asked: Vec<Asked>,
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
        scripts: BTreeMap::from([(
            MAIN,
            Script {
                guest: Guest::spawn(sandbox.engine.clone(), module.clone())?,
                reviewed: None,
                issued: 0,
            },
        )]),
        module,
        inputs: VecDeque::new(),
        beat,
        asked: Vec::new(),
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
        self.inputs.push_back((MAIN, start));
        self.advance().await?;
        while self.ended.is_none() {
            let Some((op, settlement)) = self.run.next_recorded() else {
                break;
            };
            if self.asked_by(op).is_none() {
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
        self.answer(op, outcome);
        self.advance().await
    }

    fn asked_by(&self, op: u32) -> Option<Asked> {
        self.asked.get(op.checked_sub(1)? as usize).copied()
    }

    /// Hands `outcome` to the script that asked for `op`. All it learns passes here, live and on
    /// replay; only `input` comes with its source, from a request that held no such integer.
    fn answer(&mut self, op: u32, outcome: Value) {
        if let Some(Asked { script, op }) = self.asked_by(op) {
            let outcome = large_integers_as_strings(outcome).to_string();
            self.inputs
                .push_back((script, Input::Settle { op, outcome }));
        }
    }

    /// Runs the scripts until each waits for an outcome or the run's own has ended.
    async fn advance(&mut self) -> Result<(), SandboxError> {
        while self.ended.is_none()
            && let Some((script, input)) = self.inputs.pop_front()
        {
            // One that ended before its last calls did is told nothing more.
            if self.scripts.contains_key(&script) {
                self.stretch(script, input).await?;
            }
        }
        Ok(())
    }

    /// Runs one script until it waits or ends, while calls in flight make progress.
    async fn stretch(&mut self, script: u32, input: Input) -> Result<(), SandboxError> {
        // The log holds a later call of the run, so this stretch ran before.
        let replayed = self.run.expects_calls();
        let fuel = (!replayed).then(|| FUEL_BUDGET - self.usage.fuel);
        let running = self.scripts.get(&script).ok_or(SandboxError::GuestLost)?;
        running.guest.send(input, self.clock_ms, fuel)?;
        let turn = loop {
            if let Some(turn) = self.progress_or_turn(script).await? {
                break turn;
            }
        };
        self.usage = Usage {
            fuel: self.usage.fuel + turn.usage.fuel,
            memory_bytes: self.usage.memory_bytes.max(turn.usage.memory_bytes),
        };
        if !replayed {
            turn.logs.iter().for_each(|line| (self.sandbox.log)(line));
        }
        for request in turn.requests {
            if self.asked.len() == MAX_CALLS as usize {
                self.ended = Some(Ended::Failed(Refused::Calls.to_string()));
                return Ok(());
            }
            self.issue(script, request)?;
        }
        match turn.state {
            State::Idle => {}
            State::Done(json) => self.done(script, &json)?,
            State::Failed(message) if script == MAIN => self.ended = Some(Ended::Failed(message)),
            State::Failed(message) => self.script_failed(script, message),
            // Ends the run whichever script it was: a script told of it would not be told
            // again on replay, which has no such limit.
            State::Stopped(message) => self.ended = Some(Ended::Failed(message)),
            State::TimedOut if replayed => {
                return Err(SandboxError::ReplayTimedOut(self.run.run.clone()));
            }
            State::TimedOut => {
                let message = "the script ran too long without waiting for a call".to_owned();
                self.ended = Some(Ended::Failed(message));
            }
        }
        Ok(())
    }

    /// Takes the next request of `script`, which becomes the next op of the run.
    fn issue(&mut self, script: u32, request: HostRequest) -> Result<(), SandboxError> {
        let asker = self
            .scripts
            .get_mut(&script)
            .ok_or(SandboxError::GuestLost)?;
        asker.issued += 1;
        let by = asker.reviewed.clone();
        let op = asker.issued;
        self.asked.push(Asked { script, op });
        let op = self.asked.len() as u32;
        match request {
            HostRequest::Call(call) => {
                if let Issue::Pending(call) = self.gateway.issue_by(self.run, call, by.as_ref())? {
                    self.enqueue(op, call);
                }
            }
            HostRequest::Wait(wait) => {
                if let IssuedWait::Open(wait) = self.gateway.issue_wait(self.run, &wait)? {
                    match wait.ended_before() {
                        Some(before) => {
                            self.taken_over.insert(before, (op, TakenOver::Wait(wait)));
                        }
                        None => self.open.push((op, wait)),
                    }
                }
            }
            HostRequest::Run(request) => {
                let room = self.scripts.len() < MAX_SCRIPTS;
                let issued = self
                    .gateway
                    .issue_script(self.run, &request, by.as_deref(), room)?;
                match issued {
                    IssuedScript::Started(started) => self.spawn(op, &request, started)?,
                    IssuedScript::Refused(rule) => self.answer(op, run_refused(&rule)),
                }
            }
        }
        Ok(())
    }

    /// Gives the script the `tw.run` with op `op` started a guest of its own.
    fn spawn(
        &mut self,
        op: u32,
        request: &ScriptRequest,
        started: StartedScript,
    ) -> Result<(), SandboxError> {
        let script = Script {
            guest: Guest::spawn(self.sandbox.engine.clone(), self.module.clone())?,
            reviewed: Some(started.script),
            issued: 0,
        };
        self.scripts.insert(op, script);
        let start = Input::Start {
            source: with_input(&started.source, &request.input),
            seed: *started.seed.as_bytes(),
        };
        self.inputs.push_back((op, start));
        Ok(())
    }

    fn done(&mut self, script: u32, json: &str) -> Result<(), SandboxError> {
        let result = serde_json::from_str::<Value>(json);
        if result.as_ref().is_ok_and(|it| unsafe_number(it).is_some()) {
            match script {
                MAIN => self.ended = Some(Ended::Failed(ROUNDED_RESULT.to_owned())),
                _ => self.script_failed(script, ROUNDED_RESULT.to_owned()),
            }
            return Ok(());
        }
        if script == MAIN {
            self.ended = Some(Ended::Done(result.map_err(GatewayError::from)?));
            return Ok(());
        }
        match result {
            Ok(result) => {
                self.leave(script);
                self.answer(script, json!({ "ok": result }));
            }
            // Such as one nested too deep.
            Err(err) => self.script_failed(script, format!("its result cannot be read: {err}")),
        }
        Ok(())
    }

    /// Tells the script that ran `script` that it threw. Like the run's own, a failed script
    /// sends nothing new.
    fn script_failed(&mut self, script: u32, message: String) {
        let mut queued = std::mem::take(&mut self.queued);
        queued.retain(|(op, call)| {
            let keep = call.in_log() || !self.is_within(*op, script);
            if !keep {
                self.made_again.remove(op);
            }
            keep
        });
        self.queued = queued;
        self.leave(script);
        self.answer(script, run_failed(message));
    }

    /// Lets go of a script that ended and of those it still ran. Their waits end nothing any
    /// more: they must neither take a signal from another script nor wake the run.
    fn leave(&mut self, script: u32) {
        for (op, wait) in std::mem::take(&mut self.open) {
            if self.is_within(op, script) {
                self.run.leave_wait(wait);
            } else {
                self.open.push((op, wait));
            }
        }
        for (before, (op, next)) in std::mem::take(&mut self.taken_over) {
            match next {
                TakenOver::Wait(wait) if self.is_within(op, script) => self.run.leave_wait(wait),
                next => {
                    self.taken_over.insert(before, (op, next));
                }
            }
        }
        let mut scripts = std::mem::take(&mut self.scripts);
        scripts.retain(|op, _| *op != script && !self.is_within(*op, script));
        self.scripts = scripts;
    }

    /// Whether `script`, or one it ran, asked for `op`.
    fn is_within(&self, op: u32, script: u32) -> bool {
        let mut asker = self.asked_by(op);
        while let Some(asked) = asker {
            if asked.script == script {
                return true;
            }
            asker = self.asked_by(asked.script);
        }
        false
    }

    fn enqueue(&mut self, op: u32, call: IssuedCall) {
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

    async fn progress_or_turn(&mut self, script: u32) -> Result<Option<Turn>, SandboxError> {
        let running = self
            .scripts
            .get_mut(&script)
            .ok_or(SandboxError::GuestLost)?;
        tokio::select! {
            turn = running.guest.turn() => return Ok(Some(turn?)),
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
            Delivered::NeedsAuth {
                call,
                server,
                login,
            } => Waiting::Auth {
                call: call.clone(),
                server: server.clone(),
                login: login.clone(),
            },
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
