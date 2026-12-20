use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use boa_engine::job::{GenericJob, Job, JobExecutor, NativeAsyncJob, PromiseJob};
use boa_engine::{Context, JsResult, JsValue};

/// Custom `boa_engine::job::JobExecutor` that bridges ECMAScript promises and
/// `NativeAsyncJob` futures onto the active Tokio runtime.
#[derive(Default)]
pub struct TokioJobExecutor {
    promise_jobs: RefCell<VecDeque<PromiseJob>>,
    async_jobs: RefCell<VecDeque<NativeAsyncJob>>,
    generic_jobs: RefCell<VecDeque<GenericJob>>,
    stop: Arc<AtomicBool>,
}

impl TokioJobExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancellation_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    fn clear(&self) {
        self.promise_jobs.borrow_mut().clear();
        self.async_jobs.borrow_mut().clear();
        self.generic_jobs.borrow_mut().clear();
    }

    fn drain_sync_jobs(&self, context: &RefCell<&mut Context>) -> JsResult<()> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                self.clear();
                return Ok(());
            }

            let next_promise = self.promise_jobs.borrow_mut().pop_front();
            if let Some(job) = next_promise {
                job.call(&mut context.borrow_mut())?;
                continue;
            }

            let next_generic = self.generic_jobs.borrow_mut().pop_front();
            if let Some(job) = next_generic {
                job.call(&mut context.borrow_mut())?;
                continue;
            }

            break;
        }
        Ok(())
    }
}

impl JobExecutor for TokioJobExecutor {
    fn enqueue_job(self: Rc<Self>, job: Job, _context: &mut Context) {
        match job {
            Job::PromiseJob(p) => self.promise_jobs.borrow_mut().push_back(p),
            Job::AsyncJob(a) => self.async_jobs.borrow_mut().push_back(a),
            Job::GenericJob(g) => self.generic_jobs.borrow_mut().push_back(g),
            // Timers and finalization callbacks are intentionally not scheduled in the sandbox.
            Job::TimeoutJob(_) | Job::IntervalJob(_) | Job::FinalizationRegistryCleanupJob(_) => {}
            _ => {}
        }
    }

    fn run_jobs(self: Rc<Self>, context: &mut Context) -> JsResult<()> {
        let cell = RefCell::new(context);
        self.drain_sync_jobs(&cell)
    }

    async fn run_jobs_async(self: Rc<Self>, context: &RefCell<&mut Context>) -> JsResult<()>
    where
        Self: Sized,
    {
        type BoxedJob<'a> = Pin<Box<dyn Future<Output = JsResult<JsValue>> + 'a>>;
        let mut active: Vec<BoxedJob<'_>> = Vec::new();

        loop {
            if self.stop.load(Ordering::Relaxed) {
                self.clear();
                return Ok(());
            }

            self.drain_sync_jobs(context)?;

            while let Some(job) = self.async_jobs.borrow_mut().pop_front() {
                active.push(Box::pin(job.call(context)));
            }

            if active.is_empty() {
                if self.promise_jobs.borrow().is_empty() && self.generic_jobs.borrow().is_empty() {
                    return Ok(());
                }
                continue;
            }

            // Poll all in-flight async host calls concurrently until at least one resolves.
            let completed = poll_fn(|cx| {
                if self.stop.load(Ordering::Relaxed) {
                    return Poll::Ready(None);
                }
                for idx in 0..active.len() {
                    if let Poll::Ready(res) = active[idx].as_mut().poll(cx) {
                        drop(active.swap_remove(idx));
                        return Poll::Ready(Some(res));
                    }
                }
                Poll::Pending
            })
            .await;

            match completed {
                Some(Ok(_)) => {}
                Some(Err(err)) => return Err(err),
                None => {
                    self.clear();
                    return Ok(());
                }
            }
        }
    }
}
