//! Starting, suspending, and resuming script runs. The driver that executes the script
//! lives in `tw-sandbox`; everything it needs from the log comes through here.

use std::cell::{Cell, RefCell};

use serde_json::Value;
use tw_model::{
    Body, Event, ForkOrigin, LineageId, MODEL_VERSION, Mode, ModuleHash, RunEnd, RunId, Seed,
    Waiting, WallMs,
};
use tw_store::{Epoch, StoreError};

use crate::{Gateway, GatewayError, OpenWait, RunHandle, Settlement, Start};

/// A run taken over for replay, with the script and guest module it recorded.
#[derive(Debug)]
pub struct ResumedRun {
    pub handle: RunHandle,
    pub source: String,
    pub module: Vec<u8>,
}

/// What `RunStarted` holds of a script run.
pub(crate) struct RecordedStart {
    pub(crate) lineage: LineageId,
    pub(crate) seed: Seed,
    pub(crate) mode: Mode,
    pub(crate) source: String,
    started_at: WallMs,
    runtime: ModuleHash,
    origin: Option<ForkOrigin>,
}

impl RunHandle {
    /// The next recorded outcome in commit order, with the issue position of its call.
    pub fn next_recorded(&self) -> Option<(u32, Settlement)> {
        self.history.borrow_mut().next_settled()
    }

    /// Whether no write is sent and no wait takes time.
    pub fn is_dry(&self) -> bool {
        self.dry_run
    }

    /// Calls and waits the log holds that the replayed script has not issued yet.
    pub fn expects_calls(&self) -> bool {
        self.history.borrow().last_position() > self.issued.get()
    }

    /// Notes that the script which issued `wait` has ended. A resumed run finds the wait open in
    /// its log and has to leave it again.
    pub fn leave_wait(&self, wait: OpenWait) {
        self.left.borrow_mut().push(wait.call);
    }
}

impl Gateway {
    /// Starts a run of `source` on the guest `module`, whose bytes are kept with the run
    /// so it resumes on the same engine.
    pub fn start_script(
        &self,
        source: &str,
        module: &[u8],
        mode: Mode,
    ) -> Result<RunHandle, GatewayError> {
        let start = Start {
            source,
            input: &Value::Null,
            module: Some(module),
            mode,
            fork: None,
            supersedes: None,
        };
        self.start(None, &start)
    }

    /// Takes over an unfinished script run: claims its lease, settles calls a dead
    /// holder left in flight, and loads its history for replay.
    pub async fn resume_script(&self, run: &RunId) -> Result<ResumedRun, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        self.unfinished_start(run, &events)?;
        let epoch = self
            .claim(run)?
            .ok_or_else(|| GatewayError::RunBusy(run.clone()))?;
        let resumed = self.load_for_replay(run, epoch).await;
        if resumed.is_err() {
            return self.give_up(run, epoch, resumed);
        }
        resumed
    }

    /// The work of [`Self::resume_script`] under the lease.
    async fn load_for_replay(&self, run: &RunId, epoch: Epoch) -> Result<ResumedRun, GatewayError> {
        self.settle_open_intents(run, epoch).await?;
        // Read again: only the holder of the epoch may append, so this is final.
        let events = self.store.borrow().read_run(run)?;
        let recorded = self.unfinished_start(run, &events)?;
        self.check_kept(run, &events)?;
        let module = self.store.borrow().module(&recorded.runtime)?;
        let module = module.ok_or_else(|| GatewayError::NotReplayable {
            run: run.clone(),
            reason: "its guest module is not in the store",
        })?;
        let fork = match &recorded.origin {
            Some(origin) => {
                let plan = self.fork_plan(origin)?.of_script(&recorded.source);
                self.check_plan(&plan)?;
                Some(RefCell::new(plan))
            }
            None => None,
        };
        let history = self.history(run, &events)?;
        let suspended = events
            .iter()
            .rev()
            .find_map(|event| match event.body {
                Body::Suspended { .. } => Some(true),
                Body::Resumed => Some(false),
                _ => None,
            })
            .unwrap_or(false);
        if suspended {
            self.append(run, epoch, Body::Resumed)?;
        }
        Ok(ResumedRun {
            handle: RunHandle {
                run: run.clone(),
                lineage: recorded.lineage,
                seed: recorded.seed,
                started_at: recorded.started_at,
                epoch,
                suspends: true,
                dry_run: recorded.mode == Mode::DryRun,
                fork,
                steps: RefCell::default(),
                issued: Cell::new(0),
                history: RefCell::new(history),
                drafts: RefCell::default(),
                left: RefCell::default(),
            },
            source: recorded.source,
            module,
        })
    }

    /// [`Self::recorded_start`] of a run that can still go on.
    fn unfinished_start(
        &self,
        run: &RunId,
        events: &[Event],
    ) -> Result<RecordedStart, GatewayError> {
        if is_finished(events) {
            return Err(GatewayError::Finished(run.clone()));
        }
        self.recorded_start(run, events)
    }

    /// How a script run started; refused when this version cannot match its log.
    pub(crate) fn recorded_start(
        &self,
        run: &RunId,
        events: &[Event],
    ) -> Result<RecordedStart, GatewayError> {
        let refuse = |reason| GatewayError::NotReplayable {
            run: run.clone(),
            reason,
        };
        let Some(first) = events.first() else {
            return Err(StoreError::UnknownRun(run.clone()).into());
        };
        if events.iter().any(|event| event.v != MODEL_VERSION) {
            return Err(refuse("another version of toolweir wrote it"));
        }
        let Body::RunStarted {
            runtime: Some(runtime),
            source: Some(source),
            seed,
            lineage,
            mode,
            origin,
            ..
        } = &first.body
        else {
            return Err(refuse("it is not a script run"));
        };
        let source = String::from_utf8(self.blob_bytes(run, *source)?)
            .map_err(|_| refuse("its script is not UTF-8"))?;
        Ok(RecordedStart {
            lineage: lineage.clone(),
            seed: *seed,
            mode: *mode,
            source,
            started_at: first.at,
            runtime: *runtime,
            origin: origin.clone(),
        })
    }

    /// Records what the run waits for, drops the waits it left, which would wake it for
    /// nothing, and gives up the lease. The caller has drained every call in flight.
    pub fn suspend(&self, run: &RunHandle, waiting: Waiting) -> Result<(), GatewayError> {
        self.store.borrow_mut().append_suspended(
            &run.run,
            run.epoch,
            waiting,
            &run.left.borrow(),
        )?;
        self.release(run)
    }

    /// Ends a run whose replay did not match its log.
    pub fn finish_diverged(&self, run: &RunHandle) -> Result<(), GatewayError> {
        let end = RunEnd::Diverged;
        self.append(&run.run, run.epoch, Body::Finished { end })?;
        self.release(run)
    }
}

pub(crate) fn is_finished(events: &[Event]) -> bool {
    events
        .iter()
        .any(|event| matches!(event.body, Body::Finished { .. }))
}
