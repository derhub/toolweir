//! Runs scripts against a [`Gateway`]. A script lives in a wasm guest that has no I/O: it
//! submits effects and the host settles them, one at a time, in the order their outcomes
//! were committed. Everything a script can observe is in the run's log, so running it
//! again on the recorded outcomes ends in the same state, which is how a run resumes.

mod determinism;
mod guest;
mod host_api;
mod runtime;

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use thiserror::Error;
use tw_gateway::{Gateway, GatewayError};
use tw_model::{ModuleHash, RunId, Waiting};
use wasmtime::{Engine, Module};

pub use determinism::{FUEL_BUDGET, SCRIPT_MEMORY};

/// The guest module new runs use.
pub const GUEST_MODULE: &[u8] = include_bytes!(env!("TW_GUEST_MODULE"));

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error(transparent)]
    Gateway(#[from] GatewayError),
    #[error("script engine setup failed: {0:#}")]
    Engine(#[from] wasmtime::Error),
    #[error("cannot start a thread for the script: {0}")]
    Thread(#[from] std::io::Error),
    #[error("the script thread ended unexpectedly")]
    GuestLost,
    /// Something in this process panicked while it drove the run.
    #[error("the run stopped on an internal error in tw")]
    Panicked,
    /// The recorded part of a run took longer than any live stretch may. Nothing was
    /// sent and the run can be resumed again.
    #[error("replaying run {0} took too long on this machine; resume it again")]
    ReplayTimedOut(RunId),
    /// A new run had started when `source` stopped it. Its log holds what it sent, so it
    /// is to be resumed, not executed again.
    #[error("run {run} was interrupted: {source}")]
    Interrupted {
        run: RunId,
        source: Box<SandboxError>,
    },
}

/// How a run left this process.
#[derive(Debug, Clone, PartialEq)]
pub enum End {
    /// The script returned this value, scrubbed of secrets.
    Completed(serde_json::Value),
    /// The script threw, or was stopped at a limit.
    Failed(String),
    /// Every call in flight has ended and the run waits for the user.
    Suspended(Waiting),
    /// On resume the script did not repeat the calls in its log. Nothing was sent.
    Diverged,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub run: RunId,
    pub end: End,
    pub usage: Usage,
}

/// What the script used in this process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Fuel charged to the run; replayed stretches are free.
    pub fuel: u64,
    /// Size of the guest's linear memory, which never shrinks.
    pub memory_bytes: u64,
}

/// The engine and its compiled guest modules, shared by every run of a process.
pub struct Sandbox {
    engine: Engine,
    /// The module new runs use.
    current: Vec<u8>,
    compiled: Mutex<HashMap<ModuleHash, Module>>,
    /// Receives each `console` line of a live stretch. The text is the script's: escape
    /// it before a terminal shows it.
    log: fn(&str),
}

impl Sandbox {
    pub fn new(log: fn(&str)) -> Result<Self, SandboxError> {
        Self::with_module(GUEST_MODULE.to_vec(), log)
    }

    /// A sandbox whose new runs use `module` instead of the built-in one.
    pub fn with_module(module: Vec<u8>, log: fn(&str)) -> Result<Self, SandboxError> {
        Ok(Self {
            engine: determinism::engine()?,
            current: module,
            compiled: Mutex::default(),
            log,
        })
    }

    /// Runs `source` as a new run until it ends or suspends. Every error after the run
    /// has started is [`SandboxError::Interrupted`], which names it.
    pub async fn execute(&self, gateway: &Gateway, source: &str) -> Result<Report, SandboxError> {
        let module = self.compile(&self.current)?;
        let run = gateway.start_script(source, &self.current)?;
        runtime::drive(self, gateway, &run, source, module)
            .await
            .map_err(|err| SandboxError::Interrupted {
                run: run.run.clone(),
                source: Box::new(err),
            })
    }

    /// Replays an unfinished run on the module it recorded, then continues it live.
    pub async fn resume(&self, gateway: &Gateway, run: &RunId) -> Result<Report, SandboxError> {
        let resumed = gateway.resume_script(run).await?;
        let module = match self.compile(&resumed.module) {
            Ok(module) => module,
            Err(err) => {
                gateway.release(&resumed.handle)?;
                return Err(err);
            }
        };
        runtime::drive(self, gateway, &resumed.handle, &resumed.source, module).await
    }

    fn compile(&self, bytes: &[u8]) -> Result<Module, SandboxError> {
        let hash = ModuleHash::of(bytes);
        let mut compiled = self.compiled.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(module) = compiled.get(&hash) {
            return Ok(module.clone());
        }
        let module = Module::new(&self.engine, bytes)?;
        compiled.insert(hash, module.clone());
        Ok(module)
    }
}
