//! Starting, suspending, and resuming script runs. The driver that executes the script
//! lives in `tw-sandbox`; everything it needs from the log comes through here.

use std::cell::{Cell, RefCell};

use serde_json::Value;
use tw_model::{Body, Event, LineageId, MODEL_VERSION, RunEnd, RunId, Seed, Waiting, WallMs};
use tw_store::{Epoch, StoreError};

use crate::{Gateway, GatewayError, RunHandle, Settlement, Start};

/// A run taken over for replay, with the script and guest module it recorded.
#[derive(Debug)]
pub struct ResumedRun {
    pub handle: RunHandle,
    pub source: String,
    pub module: Vec<u8>,
}

/// What `RunStarted` holds of a replayable run.
struct RecordedStart {
    lineage: LineageId,
    seed: Seed,
    started_at: WallMs,
    source: String,
    module: Vec<u8>,
}

impl RunHandle {
    /// The next recorded outcome in commit order, with the issue position of its call.
    pub fn next_recorded(&self) -> Option<(u32, Settlement)> {
        self.history.borrow_mut().next_settled()
    }

    /// Calls the log holds that the replayed script has not issued yet.
    pub fn expects_calls(&self) -> bool {
        self.history.borrow().last_position() > self.issued.get()
    }
}

impl Gateway {
    /// Starts a run of `source` on the guest `module`, whose bytes are kept with the run
    /// so it resumes on the same engine.
    pub fn start_script(&self, source: &str, module: &[u8]) -> Result<RunHandle, GatewayError> {
        let start = Start {
            source,
            input: &Value::Null,
            module: Some(module),
        };
        self.start(None, &start)
    }

    /// Takes over an unfinished script run: claims its lease, settles calls a dead
    /// holder left in flight, and loads its history for replay.
    pub async fn resume_script(&self, run: &RunId) -> Result<ResumedRun, GatewayError> {
        let events = self.store.borrow().read_run(run)?;
        self.recorded_start(run, &events)?;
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
        let recorded = self.recorded_start(run, &events)?;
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
                steps: RefCell::default(),
                issued: Cell::new(0),
                history: RefCell::new(history),
            },
            source: recorded.source,
            module: recorded.module,
        })
    }

    /// The start of an unfinished run, refused when the run cannot be replayed.
    fn recorded_start(&self, run: &RunId, events: &[Event]) -> Result<RecordedStart, GatewayError> {
        let refuse = |reason| GatewayError::NotReplayable {
            run: run.clone(),
            reason,
        };
        let Some(first) = events.first() else {
            return Err(StoreError::UnknownRun(run.clone()).into());
        };
        if events.iter().any(|event| event.v != MODEL_VERSION) {
            return Err(refuse("another version of tw wrote it"));
        }
        if events
            .iter()
            .any(|event| matches!(event.body, Body::Finished { .. }))
        {
            return Err(GatewayError::Finished(run.clone()));
        }
        let Body::RunStarted {
            runtime: Some(runtime),
            source: Some(source),
            seed,
            lineage,
            ..
        } = &first.body
        else {
            return Err(refuse("it is not a script run"));
        };
        let module = self.store.borrow().module(runtime)?;
        let module = module.ok_or_else(|| refuse("its guest module is not in the store"))?;
        let source = String::from_utf8(self.blob_bytes(run, *source)?)
            .map_err(|_| refuse("its script is not UTF-8"))?;
        Ok(RecordedStart {
            lineage: lineage.clone(),
            seed: *seed,
            started_at: first.at,
            source,
            module,
        })
    }

    /// Records that the run waits for the user and gives up the lease. The caller has
    /// drained every call in flight.
    pub fn suspend(&self, run: &RunHandle, waiting: Waiting) -> Result<(), GatewayError> {
        self.append(&run.run, run.epoch, Body::Suspended { waiting })?;
        self.release(run)
    }

    /// Ends a run whose replay did not match its log.
    pub fn finish_diverged(&self, run: &RunHandle) -> Result<(), GatewayError> {
        let end = RunEnd::Diverged;
        self.append(&run.run, run.epoch, Body::Finished { end })?;
        self.release(run)
    }
}
