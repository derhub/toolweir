//! `tw.sleep` and `tw.signal`. A wait is logged when the script issues it, and ends once:
//! with the signal, or with its timer. Nothing here blocks: the driver asks whether a wait
//! can end, and suspends the run when only waits are left.

use serde_json::{Value, json};
use tw_model::{
    BlobRef, Body, CallId, Event, Mode, RunId, Seq, SignalId, SignalName, WaitEvent, Waiting,
    WallMs,
};
use tw_store::{Queued, Signal};

use crate::failpoint::{self, Failpoint};
use crate::fork::EndedAt;
use crate::{Delivered, Gateway, GatewayError, RunHandle, Settlement, now, random_hex};

/// One `tw.sleep(ms)` or `tw.signal(name, { timeoutMs })`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitRequest {
    Sleep {
        ms: u64,
    },
    Signal {
        name: SignalName,
        timeout_ms: Option<u64>,
    },
}

/// A wait as the log holds it.
#[derive(Debug, Clone)]
pub(crate) struct PastWait {
    pub(crate) request: WaitRequest,
    pub(crate) wake_at: Option<WallMs>,
    pub(crate) ended: bool,
}

/// How a wait the script issued goes on.
#[derive(Debug)]
pub enum IssuedWait {
    /// `RunHandle::next_recorded` yields how it ended.
    Recorded,
    /// To be passed to [`Gateway::end_wait`] until that ends it.
    Open(OpenWait),
}

#[derive(Debug)]
pub struct OpenWait {
    call: CallId,
    name: Option<SignalName>,
    wake_at: Option<WallMs>,
    /// How it ended in the run this one was forked from; it then ends without waiting.
    taken: Option<TakenEnd>,
    dry_run: bool,
}

/// How a wait of the run forked from ended.
#[derive(Debug, Clone)]
pub(crate) struct TakenEnd {
    ended: EndedAt,
    /// `None` when its timer ended it.
    signal: Option<TakenSignal>,
}

#[derive(Debug, Clone)]
struct TakenSignal {
    id: SignalId,
    held_by: RunId,
    payload: BlobRef,
}

/// What ends a wait.
enum Cause {
    Timer(WallMs),
    Signal(Signal),
}

/// A wait of the run a fork was made from.
#[derive(Debug)]
pub(crate) struct PlannedWait {
    request: WaitRequest,
    /// `None` when it had not ended by the fork point; the fork then waits itself.
    end: Option<TakenEnd>,
    claimed: bool,
}

impl WaitRequest {
    /// Whether the fork's wait `other` stands for this one. A signal counts whatever the
    /// script now sets as its timeout.
    fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Signal { name, .. }, Self::Signal { name: other, .. }) => name == other,
            _ => self == other,
        }
    }

    fn timeout_ms(&self) -> Option<u64> {
        match self {
            Self::Sleep { ms } => Some(*ms),
            Self::Signal { timeout_ms, .. } => *timeout_ms,
        }
    }
}

/// What a run with these open waits is suspended for: a signal when any waits for one, since
/// that takes someone to send it, else the timer that ends first.
pub fn waiting_for<'a>(waits: impl Iterator<Item = &'a OpenWait> + Clone) -> Option<Waiting> {
    let first = waits
        .clone()
        .filter_map(|wait| Some((wait.wake_at?, &wait.call)))
        .min_by_key(|(at, _)| *at);
    let signal = waits
        .clone()
        .find_map(|wait| Some((wait.name.clone()?, &wait.call)));
    match (signal, first) {
        (Some((name, call)), first) => Some(Waiting::Signal {
            call: call.clone(),
            name,
            wake_at: first.map(|(at, _)| at),
        }),
        (None, Some((wake_at, call))) => Some(Waiting::Timer {
            call: call.clone(),
            wake_at,
        }),
        (None, None) => None,
    }
}

impl OpenWait {
    /// When it ended in the run forked from, if this one takes that over.
    pub fn ended_before(&self) -> Option<EndedAt> {
        Some(self.taken.as_ref()?.ended)
    }

    /// How long until its timer ends it; `None` for a signal without a timeout, and in a dry
    /// run, where no time has to pass.
    pub fn time_left(&self) -> Option<std::time::Duration> {
        if self.dry_run {
            return None;
        }
        let left = self.wake_at?.get().saturating_sub(now().get());
        Some(std::time::Duration::from_millis(
            u64::try_from(left).unwrap_or(0),
        ))
    }
}

/// The waits a fork at `cut` of the run `events` are of can take over, in issue order.
pub(crate) fn planned_waits(run: &RunId, events: &[Event], cut: Seq) -> Vec<PlannedWait> {
    let mut waits: Vec<(&CallId, PlannedWait)> = Vec::new();
    for event in events.iter().filter(|event| event.seq <= cut) {
        let Body::Wait(wait) = &event.body else {
            continue;
        };
        let signal = match wait {
            WaitEvent::TimerSet { .. } | WaitEvent::SignalAwaited { .. } => {
                let Some(request) = requested(wait) else {
                    continue;
                };
                let planned = PlannedWait {
                    request,
                    end: None,
                    claimed: false,
                };
                waits.push((wait.call(), planned));
                continue;
            }
            WaitEvent::TimerFired { .. } => None,
            WaitEvent::SignalReceived {
                signal, payload, ..
            } => Some(TakenSignal {
                id: signal.clone(),
                held_by: run.clone(),
                payload: *payload,
            }),
        };
        if let Some((_, open)) = waits.iter_mut().find(|(call, _)| *call == wait.call()) {
            let ended = EndedAt::in_parent(event.seq);
            open.end = Some(TakenEnd { ended, signal });
        }
    }
    waits.into_iter().map(|(_, wait)| wait).collect()
}

/// The names of the signals the run `events` are of took after `cut`. A fork waits for those
/// again, so a later signal of the same name must not reach it first.
pub(crate) fn taken_after(events: &[Event], cut: Seq) -> Vec<SignalName> {
    let waits = || {
        events.iter().filter_map(|event| match &event.body {
            Body::Wait(wait) => Some((event.seq, wait)),
            _ => None,
        })
    };
    let received = waits()
        .filter(|(seq, wait)| *seq > cut && matches!(wait, WaitEvent::SignalReceived { .. }));
    received
        .filter_map(|(_, received)| {
            waits().find_map(|(_, wait)| match wait {
                WaitEvent::SignalAwaited { call, name, .. } if call == received.call() => {
                    Some(name.clone())
                }
                _ => None,
            })
        })
        .collect()
}

/// Takes the first free wait `request` stands for and returns how it ended. Depends only on
/// the order of issue, so a resumed fork takes the same.
pub(crate) fn take_planned(waits: &mut [PlannedWait], request: &WaitRequest) -> Option<TakenEnd> {
    let wait = waits
        .iter_mut()
        .find(|wait| !wait.claimed && wait.request.matches(request))?;
    wait.claimed = true;
    wait.end.clone()
}

/// What the script asked for, from the event that opens a wait.
pub(crate) fn requested(event: &WaitEvent) -> Option<WaitRequest> {
    match event {
        WaitEvent::TimerSet { ms, .. } => Some(WaitRequest::Sleep { ms: *ms }),
        WaitEvent::SignalAwaited {
            name, timeout_ms, ..
        } => Some(WaitRequest::Signal {
            name: name.clone(),
            timeout_ms: *timeout_ms,
        }),
        WaitEvent::TimerFired { .. } | WaitEvent::SignalReceived { .. } => None,
    }
}

impl Gateway {
    /// Logs the script's next wait, or matches it against the log: one that differs from
    /// what the log holds in this position is `Diverged`. In a dry run no signal comes and
    /// waits take no time, though the script's clock moves on; a fork takes over the waits
    /// that ended by the fork point.
    pub fn issue_wait(
        &self,
        run: &RunHandle,
        request: &WaitRequest,
    ) -> Result<IssuedWait, GatewayError> {
        let position = run.issued.get() + 1;
        run.issued.set(position);
        let call = CallId::parse(format!("c-{position}"))?;
        // Also for a wait the log holds: it takes what it matched from the later ones.
        let taken = run
            .fork
            .as_ref()
            .and_then(|plan| plan.borrow_mut().take_wait(request));
        let name = match request {
            WaitRequest::Sleep { .. } => None,
            WaitRequest::Signal { name, .. } => Some(name.clone()),
        };
        let past = {
            let history = run.history.borrow();
            let past = history.wait(position).cloned();
            // A wait is logged as it is issued, so one the log skips was never issued.
            let expected = past.as_ref().map_or_else(
                || position > history.last_position(),
                |past| past.request == *request,
            );
            if !expected {
                return Err(GatewayError::Diverged {
                    run: run.run.clone(),
                    call,
                });
            }
            past
        };
        if past.as_ref().is_some_and(|past| past.ended) {
            return Ok(IssuedWait::Recorded);
        }
        let wake_at = match past {
            Some(past) => past.wake_at,
            None => self.open_wait(run, &call, request, taken.as_ref())?,
        };
        Ok(IssuedWait::Open(OpenWait {
            call,
            name,
            wake_at,
            taken,
            dry_run: run.dry_run,
        }))
    }

    /// Logs a new wait and returns when its timer ends it.
    fn open_wait(
        &self,
        run: &RunHandle,
        call: &CallId,
        request: &WaitRequest,
        taken: Option<&TakenEnd>,
    ) -> Result<Option<WallMs>, GatewayError> {
        let after = |ms: u64| {
            let ms = i64::try_from(ms).unwrap_or(i64::MAX);
            WallMs::new(now().get().saturating_add(ms))
        };
        let wake_at = match (taken, request.timeout_ms()) {
            // It passed in the run forked from.
            (Some(TakenEnd { signal: None, .. }), _) => Some(now()),
            // Without a timer, nothing would end it in a dry run.
            (None, None) if run.dry_run => Some(now()),
            (_, ms) => ms.map(after),
        };
        let call = call.clone();
        let event = match (request, wake_at) {
            (WaitRequest::Sleep { ms }, wake_at) => WaitEvent::TimerSet {
                call,
                ms: *ms,
                wake_at: wake_at.unwrap_or_else(now),
            },
            (WaitRequest::Signal { name, timeout_ms }, wake_at) => WaitEvent::SignalAwaited {
                call,
                name: name.clone(),
                timeout_ms: *timeout_ms,
                wake_at,
            },
        };
        self.append(&run.run, run.epoch, Body::Wait(event))?;
        Ok(wake_at)
    }

    /// When `wait` could end, if it can now. The waits of one run are to be ended in this
    /// order, after those with an [`OpenWait::ended_before`]. `idle` says that no call is in
    /// flight, which is when time passes in a dry run.
    pub fn ends_at(
        &self,
        run: &RunHandle,
        wait: &OpenWait,
        idle: bool,
    ) -> Result<Option<WallMs>, GatewayError> {
        if wait.dry_run && !idle {
            return Ok(None);
        }
        Ok(self.cause(run, wait)?.map(|cause| match cause {
            Cause::Timer(at) => at,
            Cause::Signal(signal) => signal.at,
        }))
    }

    /// Ends `wait` when its signal has come or its time is over.
    pub fn end_wait(
        &self,
        run: &RunHandle,
        wait: &OpenWait,
    ) -> Result<Option<Settlement>, GatewayError> {
        let call = wait.call.clone();
        match self.cause(run, wait)? {
            None => Ok(None),
            Some(Cause::Signal(signal)) => {
                let received = WaitEvent::SignalReceived {
                    call: call.clone(),
                    signal: signal.id,
                    payload: signal.payload,
                };
                let at = self.append(&run.run, run.epoch, Body::Wait(received))?;
                let delivered = self.received(&run.run, call, Some(signal.payload))?;
                Ok(Some(Settlement { at, delivered }))
            }
            Some(Cause::Timer(wake_at)) => {
                let fired = WaitEvent::TimerFired { call: call.clone() };
                let at = self.append(&run.run, run.epoch, Body::Wait(fired))?;
                failpoint::hit(Failpoint::TimerFired);
                let delivered = match wait.name {
                    Some(_) => self.received(&run.run, call, None)?,
                    None => slept(call),
                };
                let at = at.max(wake_at);
                Ok(Some(Settlement { at, delivered }))
            }
        }
    }

    /// What ends `wait` now. A signal sent after the time was over does not count, even when
    /// no process ran to end the wait in between; it stays for a later wait.
    fn cause(&self, run: &RunHandle, wait: &OpenWait) -> Result<Option<Cause>, GatewayError> {
        let timer = wait.wake_at.map(Cause::Timer);
        let taken = wait.taken.as_ref().map(|taken| taken.signal.as_ref());
        if let Some(None) = taken {
            return Ok(timer);
        }
        if let (Some(Some(signal)), Some(name)) = (taken, &wait.name)
            && let Some(signal) = self.take_over_signal(run, name, signal)?
        {
            return Ok(Some(Cause::Signal(signal)));
        }
        if wait.dry_run {
            return Ok(timer);
        }
        let sent = match &wait.name {
            Some(name) => self
                .store
                .borrow()
                .next_signal(&run.run, name, wait.wake_at)?,
            None => None,
        };
        if let Some(signal) = sent {
            return Ok(Some(Cause::Signal(signal)));
        }
        Ok(timer.filter(|_| wait.wake_at.is_some_and(|until| until <= now())))
    }

    /// Copies a signal of the run forked from, unless a crash came after the copy. `None`
    /// when this run already got a signal of that id elsewhere, or one of another name; the
    /// wait is then for the next signal of its name.
    fn take_over_signal(
        &self,
        run: &RunHandle,
        name: &SignalName,
        signal: &TakenSignal,
    ) -> Result<Option<Signal>, GatewayError> {
        let bytes = self.blob_bytes(&signal.held_by, signal.payload)?;
        let mut store = self.store.borrow_mut();
        let _: Queued = store.put_signal(&run.run, &signal.id, name, &bytes)?;
        Ok(store.signal(&run.run, &signal.id, name)?)
    }

    /// What `tw.signal` settles with: a list of the payload, empty when none came in time,
    /// so a payload of `null` stays apart from a timeout.
    pub(crate) fn received(
        &self,
        run: &RunId,
        call: CallId,
        payload: Option<BlobRef>,
    ) -> Result<Delivered, GatewayError> {
        let payload = payload.map(|blob| self.blob_json(run, blob)).transpose()?;
        let result = Value::from_iter(payload);
        Ok(Delivered::Ok { call, result })
    }

    /// The signals sent to the parent of `fork` that neither of the two got to take.
    pub fn signals_left(&self, fork: &RunId) -> Result<Vec<(SignalId, SignalName)>, GatewayError> {
        let store = self.store.borrow();
        let events = store.read_run(fork)?;
        match events.first().map(|event| &event.body) {
            Some(Body::RunStarted {
                origin: Some(origin),
                mode: Mode::Live,
                ..
            }) => Ok(store.signals_left(&origin.parent, fork)?),
            // A dry run takes no signal.
            _ => Ok(Vec::new()),
        }
    }

    /// Sends a signal to an unfinished run, whoever holds it, under `id` or a new id. A
    /// signal of an id the run already has is dropped.
    pub fn signal(
        &self,
        run: &RunId,
        name: &SignalName,
        payload: &Value,
        id: Option<SignalId>,
    ) -> Result<(SignalId, Queued), GatewayError> {
        let id = match id {
            Some(id) => id,
            None => SignalId::parse(format!("s-{}", random_hex(10)?))?,
        };
        let payload = tw_model::canonical_json(payload);
        let mut store = self.store.borrow_mut();
        let queued = store.put_signal(run, &id, name, payload.as_bytes())?;
        Ok((id, queued))
    }
}

/// What `tw.sleep` settles with.
pub(crate) fn slept(call: CallId) -> Delivered {
    Delivered::Ok {
        call,
        result: json!(null),
    }
}
