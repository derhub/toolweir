//! Wakes sleeping runs, and purges old ones, while `toolweir mcp` serves. One thread holds the
//! scheduler lease, renews it, and looks for runs that are due; every other server on the
//! same store only tries to take the lease over. A due run is resumed like any other, under
//! its own lease.

use std::collections::HashMap;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::runtime::Handle;
use tw_gateway::{Gateway, HEARTBEAT};
use tw_model::RunId;

use crate::cli::{Paths, note, open_gateway};
use crate::purge;

/// How often the store is looked at for due runs.
const POLL: Duration = Duration::from_secs(1);
/// The pause after a wake failed; it doubles with every failure, up to 64 times this.
const RETRY: Duration = Duration::from_secs(60);

/// The runs being woken by this process, and those whose wake failed.
#[derive(Clone, Default)]
pub(crate) struct Wakes(Arc<Mutex<HashMap<RunId, Wake>>>);

#[derive(Default)]
struct Wake {
    failures: u32,
    /// `None` while the wake is under way.
    retry_at: Option<Instant>,
}

impl Wakes {
    /// Marks `run` as being woken; false when it is already, or failed too recently.
    fn begin(&self, run: &RunId, now: Instant) -> bool {
        let mut wakes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(wake) = wakes.get_mut(run) else {
            wakes.insert(run.clone(), Wake::default());
            return true;
        };
        if wake.retry_at.is_none_or(|at| now < at) {
            return false;
        }
        wake.retry_at = None;
        true
    }

    pub(crate) fn succeeded(&self, run: &RunId) {
        let mut wakes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        wakes.remove(run);
    }

    pub(crate) fn failed(&self, run: &RunId, now: Instant) {
        let mut wakes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let wake = wakes.entry(run.clone()).or_default();
        wake.retry_at = Some(now + RETRY * (1 << wake.failures.min(6)));
        wake.failures += 1;
    }
}

/// The scheduler thread of one server.
pub(crate) struct Scheduler {
    /// Dropped to stop the thread.
    stop: mpsc::Sender<()>,
    thread: JoinHandle<()>,
}

impl Scheduler {
    /// Calls `wake` on the caller's runtime for each due run.
    pub(crate) fn start<F>(
        paths: Paths,
        wakes: Wakes,
        wake: impl Fn(RunId) -> F + Send + 'static,
    ) -> Result<Self>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (stop, stopped) = mpsc::channel();
        let runtime = Handle::current();
        let start = move |run: RunId| {
            if wakes.begin(&run, Instant::now()) {
                runtime.spawn(wake(run));
            }
        };
        let thread = std::thread::Builder::new()
            .name("tw-wake".to_owned())
            .spawn(move || serve(&paths, &stopped, &start))?;
        Ok(Self { stop, thread })
    }

    /// Stops looking for due runs and gives up the lease. Wakes under way go on.
    pub(crate) fn stop(self) {
        drop(self.stop);
        // A panic there has been printed, and its lease expires.
        let _ = self.thread.join();
    }
}

/// Tends the schedule until told to stop, also when the store or the configuration cannot be
/// read for a while.
fn serve(paths: &Paths, stopped: &mpsc::Receiver<()>, start: &impl Fn(RunId)) {
    let mut noted = None;
    loop {
        let failed = match open_gateway(paths, false) {
            Ok(gateway) => tend(&gateway, stopped, start),
            Err(err) => Err(err),
        };
        let Err(err) = failed else {
            return;
        };
        let message = format!("{err:#}");
        if noted.as_ref() != Some(&message) {
            note(&format!("toolweir: cannot wake sleeping runs: {message}"));
            noted = Some(message);
        }
        if ended(stopped, HEARTBEAT) {
            return;
        }
    }
}

fn tend(gateway: &Gateway, stopped: &mpsc::Receiver<()>, start: &impl Fn(RunId)) -> Result<()> {
    let mut lease = gateway.lead_scheduler()?;
    let mut renewed = Instant::now();
    let mut purges = purge::Schedule::new();
    loop {
        if renewed.elapsed() >= HEARTBEAT {
            lease = gateway.lead_scheduler()?;
            renewed = Instant::now();
        }
        if lease.is_some() {
            gateway.due_runs()?.into_iter().for_each(start);
            purges.tend(gateway, Instant::now());
        }
        if ended(stopped, POLL) {
            break;
        }
    }
    if let Some(epoch) = lease {
        gateway.leave_scheduler(epoch)?;
    }
    Ok(())
}

/// Waits `pause`; true when the server stops.
fn ended(stopped: &mpsc::Receiver<()>, pause: Duration) -> bool {
    stopped.recv_timeout(pause) != Err(RecvTimeoutError::Timeout)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_wake_is_retried_later_and_later() {
        let wakes = Wakes::default();
        let run = RunId::parse("r-1").unwrap();
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);

        assert!(wakes.begin(&run, start));
        assert!(!wakes.begin(&run, after(1_000_000)));
        wakes.failed(&run, start);
        assert!(!wakes.begin(&run, after(59)));
        assert!(wakes.begin(&run, after(60)));
        wakes.failed(&run, after(60));
        assert!(!wakes.begin(&run, after(179)));
        assert!(wakes.begin(&run, after(180)));
        wakes.succeeded(&run);
        assert!(wakes.begin(&run, after(180)));
    }
}
