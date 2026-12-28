//! Which runs go on by themselves, and which process sees to it. Of the processes that share
//! a store one holds the scheduler lease and wakes runs. That only avoids needless work: a
//! run is still driven by whoever claims its own lease.

use serde_json::Value;
use tw_model::{Body, EffectEvent, Event, RunEnd, RunId, Waiting};
use tw_store::Epoch;

use crate::recover::holder_gone;
use crate::{Gateway, GatewayError, now};

/// The lease row of the scheduler. A run id starts with `r-`, so no run has this one.
const SCHEDULER: &str = "scheduler";

/// Where a script run stands, for whoever wants it to go on.
#[derive(Debug, Clone, PartialEq)]
pub enum Standing {
    Completed(Value),
    Failed(String),
    Diverged,
    SupersededBy(RunId),
    /// A live process drives it.
    Running,
    /// Resuming it now would change nothing.
    Waits(Waiting),
    /// A resume takes it further.
    Ready,
}

impl Gateway {
    /// Takes or extends the scheduler lease; to be repeated every [`crate::HEARTBEAT`].
    /// `None` while another live process holds it.
    pub fn lead_scheduler(&self) -> Result<Option<Epoch>, GatewayError> {
        self.claim(&RunId::parse(SCHEDULER)?)
    }

    pub fn leave_scheduler(&self, epoch: Epoch) -> Result<(), GatewayError> {
        let mut store = self.store.borrow_mut();
        Ok(store.release(&RunId::parse(SCHEDULER)?, &self.owner, epoch)?)
    }

    /// Whether some process wakes runs.
    pub fn scheduler_runs(&self) -> Result<bool, GatewayError> {
        self.is_driven(&RunId::parse(SCHEDULER)?)
    }

    /// The runs a resume takes further without the user, the oldest first. A run that a live
    /// process drives is not among them.
    pub fn due_runs(&self) -> Result<Vec<RunId>, GatewayError> {
        let runs = self.store.borrow().runs_to_wake(now())?;
        Ok(runs
            .into_iter()
            .filter(|(_, owner)| owner.as_deref().is_none_or(holder_gone))
            .map(|(run, _)| run)
            .collect())
    }

    /// Reads where a script run stands. Changes nothing.
    pub fn standing(&self, run: &RunId) -> Result<Standing, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        self.recorded_start(run, &events)?;
        let end = events.iter().rev().find_map(|event| match &event.body {
            Body::Finished { end } => Some(end),
            _ => None,
        });
        match end {
            Some(RunEnd::Completed(blob)) => {
                return Ok(Standing::Completed(self.blob_json(run, *blob)?));
            }
            Some(RunEnd::Failed(blob)) => {
                let message = self.blob_json(run, *blob)?;
                let message = message.as_str().unwrap_or_default().to_owned();
                return Ok(Standing::Failed(message));
            }
            Some(RunEnd::Diverged) => return Ok(Standing::Diverged),
            Some(RunEnd::Superseded(by)) => return Ok(Standing::SupersededBy(by.clone())),
            None => {}
        }
        if self.is_driven(run)? {
            return Ok(Standing::Running);
        }
        let Some(waiting) = unanswered(&events) else {
            return Ok(Standing::Ready);
        };
        if let Waiting::Auth { server, login, .. } = waiting {
            let now = self.login_id(server);
            let config = self.upstream.server(server);
            // Its headers may have taken the place of the login, which then never comes.
            let needs_none = config.is_some_and(|config| !config.takes_login());
            if needs_none || now.is_some() && now != *login {
                return Ok(Standing::Ready);
            }
        }
        let by_itself = matches!(waiting, Waiting::Timer { .. } | Waiting::Signal { .. });
        if by_itself && self.due_runs()?.contains(run) {
            return Ok(Standing::Ready);
        }
        Ok(Standing::Waits(waiting.clone()))
    }

    /// Whether a live process holds the lease on `run`.
    fn is_driven(&self, run: &RunId) -> Result<bool, GatewayError> {
        let owner = self.store.borrow().lease_owner(run, now())?;
        Ok(owner.is_some_and(|owner| !holder_gone(&owner)))
    }
}

/// What the run is suspended for, unless the user has decided it since.
fn unanswered(events: &[Event]) -> Option<&Waiting> {
    let (at, waiting) =
        events
            .iter()
            .enumerate()
            .rev()
            .find_map(|(at, event)| match &event.body {
                Body::Suspended { waiting } => Some((at, Some(waiting))),
                Body::Resumed => Some((at, None)),
                _ => None,
            })?;
    let waiting = waiting?;
    let decided = events.iter().skip(at).any(|event| {
        matches!(
            &event.body,
            Body::Effect(EffectEvent::ApprovalDecided { call, .. } | EffectEvent::Resolved { call, .. })
                if call == waiting.call()
        )
    });
    (!decided).then_some(waiting)
}
