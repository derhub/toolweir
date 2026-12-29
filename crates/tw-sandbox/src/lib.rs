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

use serde_json::{Map, Value};
use thiserror::Error;
use tw_gateway::{ForkRequest, ForkedRun, Gateway, GatewayError, RunHandle};
use tw_model::{Mode, ModuleHash, RunId, Waiting};
use wasmtime::{Engine, Module};

use crate::guest::{Guest, Input, State};
use crate::host_api::with_input;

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
    #[error("the run stopped on an internal error in toolweir")]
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
    /// Every call in flight has ended and the run waits for the user, a timer, or a signal.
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
    /// Size of the largest linear memory of a guest, which never shrinks.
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
        self.start(gateway, source, Mode::Live).await
    }

    /// [`Self::execute`] that sends reads but no write: each write is recorded with a
    /// stand-in result.
    pub async fn dry_run(&self, gateway: &Gateway, source: &str) -> Result<Report, SandboxError> {
        self.start(gateway, source, Mode::DryRun).await
    }

    /// What keeps `source` from compiling as a reviewed script. It is not run.
    pub async fn syntax_error(&self, source: &str) -> Result<Option<String>, SandboxError> {
        let body = format!("\"use strict\"; {}\n", with_input(source, &Map::new()));
        // The guest runs a script that compiles the body, as it would to run it.
        let compile = format!("new (async () => {{}}).constructor({});", Value::from(body));
        let mut guest = Guest::spawn(self.engine.clone(), self.compile(&self.current)?)?;
        let input = Input::Start {
            source: compile,
            seed: [0; 32],
        };
        guest.send(input, 0, Some(FUEL_BUDGET))?;
        Ok(match guest.turn().await?.state {
            State::Done(_) | State::Idle => None,
            State::Failed(error) => Some(error.lines().next().unwrap_or_default().to_owned()),
            State::Stopped(reason) => Some(reason),
            State::TimedOut => Some("compiling it took too long".to_owned()),
        })
    }

    async fn start(
        &self,
        gateway: &Gateway,
        source: &str,
        mode: Mode,
    ) -> Result<Report, SandboxError> {
        let module = self.compile(&self.current)?;
        let run = gateway.start_script(source, &self.current, mode)?;
        self.drive_new(gateway, &run, source, module).await
    }

    /// Forks a run, whichever module it recorded, and runs the fork on the module new runs
    /// use. Errors are as in [`Self::execute`].
    pub async fn fork(
        &self,
        gateway: &Gateway,
        request: &ForkRequest<'_>,
    ) -> Result<Report, SandboxError> {
        let module = self.compile(&self.current)?;
        let ForkedRun { handle, source } = gateway.fork_script(request, &self.current).await?;
        self.drive_new(gateway, &handle, &source, module).await
    }

    async fn drive_new(
        &self,
        gateway: &Gateway,
        run: &RunHandle,
        source: &str,
        module: Module,
    ) -> Result<Report, SandboxError> {
        runtime::drive(self, gateway, run, source, module)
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
