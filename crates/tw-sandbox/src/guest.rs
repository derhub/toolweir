//! One guest instance on a thread of its own. A script that computes never blocks the
//! calls in flight or the lease heartbeat, and the thread has the stack the limits need.

use std::sync::mpsc;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tw_gateway::CallRequest;
use wasmtime::{
    Caller, Engine, Extern, Instance, Linker, Memory, Module, Store, StoreLimits, Trap, TypedFunc,
};

use crate::determinism::{DEADLINE_TICKS, FUEL_BUDGET, SCRIPT_MEMORY, THREAD_STACK, memory_limits};
use crate::host_api::parse_request;
use crate::{SandboxError, Usage};

/// Requests and log lines one stretch may hand over, and the size of a result.
const MAX_PAYLOAD: usize = 8 << 20;
/// Calls one run may issue; each adds at least two events to its log.
const MAX_CALLS: u32 = 5_000;

/// What the script does next.
pub(crate) enum Input {
    Start { source: String, seed: [u8; 32] },
    Settle { op: u32, outcome: String },
}

struct Command {
    input: Input,
    clock_ms: i64,
    /// Whether the stretch counts against the fuel budget; replay does not.
    charged: bool,
}

/// What one stretch of the script produced.
#[derive(Debug)]
pub(crate) struct Turn {
    /// In issue order; the n-th request of a run has op id n.
    pub(crate) requests: Vec<CallRequest>,
    pub(crate) logs: Vec<String>,
    pub(crate) state: State,
    pub(crate) usage: Usage,
}

#[derive(Debug)]
pub(crate) enum State {
    /// Every job ran; the script waits for an outcome.
    Idle,
    Done(String),
    Failed(String),
    /// Stopped by the wall clock, which says nothing about the script itself.
    TimedOut,
}

pub(crate) struct Guest {
    commands: mpsc::Sender<Command>,
    turns: UnboundedReceiver<Result<Turn, wasmtime::Error>>,
}

impl Guest {
    /// The thread ends when the `Guest` is dropped, at the latest after the stretch it
    /// is in.
    pub(crate) fn spawn(engine: Engine, module: Module) -> Result<Self, SandboxError> {
        let (commands, inbox) = mpsc::channel();
        let (outbox, turns) = unbounded_channel();
        std::thread::Builder::new()
            .name("tw-script".to_owned())
            .stack_size(THREAD_STACK)
            .spawn(move || serve(&engine, &module, &inbox, &outbox))?;
        Ok(Self { commands, turns })
    }

    /// Starts one stretch; [`Self::turn`] yields what it produced.
    pub(crate) fn send(
        &self,
        input: Input,
        clock_ms: i64,
        charged: bool,
    ) -> Result<(), SandboxError> {
        self.commands
            .send(Command {
                input,
                clock_ms,
                charged,
            })
            .map_err(|_| SandboxError::GuestLost)
    }

    pub(crate) async fn turn(&mut self) -> Result<Turn, SandboxError> {
        let turn = self.turns.recv().await.ok_or(SandboxError::GuestLost)?;
        Ok(turn?)
    }
}

/// Store data: what the imports collect during a stretch.
struct Host {
    limits: StoreLimits,
    clock_ms: i64,
    issued: u32,
    payload: usize,
    requests: Vec<CallRequest>,
    logs: Vec<String>,
}

/// A limit an import enforces. It ends the script like any other trap.
#[derive(Debug, thiserror::Error)]
enum Refused {
    #[error("the script handed over more than 8 MiB of requests and log lines at once")]
    Payload,
    #[error("the script issued more than 5000 calls")]
    Calls,
    #[error("the guest passed memory it does not own")]
    Bounds,
}

struct Vm {
    store: Store<Host>,
    memory: Memory,
    alloc: TypedFunc<u32, u32>,
    start: TypedFunc<(u32, u32, u32, u32), u32>,
    settle: TypedFunc<(u32, u32, u32), u32>,
    output: TypedFunc<(), u64>,
    fuel_left: u64,
}

fn serve(
    engine: &Engine,
    module: &Module,
    inbox: &mpsc::Receiver<Command>,
    outbox: &UnboundedSender<Result<Turn, wasmtime::Error>>,
) {
    let mut vm = match Vm::new(engine, module) {
        Ok(vm) => vm,
        Err(err) => {
            // The receiver is gone only when nobody waits for the script any more.
            let _ = outbox.send(Err(err));
            return;
        }
    };
    while let Ok(command) = inbox.recv() {
        if outbox.send(vm.stretch(command)).is_err() {
            return;
        }
    }
}

impl Vm {
    fn new(engine: &Engine, module: &Module) -> Result<Self, wasmtime::Error> {
        let mut store = Store::new(
            engine,
            Host {
                limits: memory_limits(),
                clock_ms: 0,
                issued: 0,
                payload: 0,
                requests: Vec::new(),
                logs: Vec::new(),
            },
        );
        store.limiter(|host| &mut host.limits);
        store.set_fuel(FUEL_BUDGET)?;
        store.set_epoch_deadline(DEADLINE_TICKS);
        let instance = linker(engine)?.instantiate(&mut store, module)?;
        Ok(Self {
            memory: memory(&instance, &mut store)?,
            alloc: instance.get_typed_func(&mut store, "tw_alloc")?,
            start: instance.get_typed_func(&mut store, "tw_start")?,
            settle: instance.get_typed_func(&mut store, "tw_settle")?,
            output: instance.get_typed_func(&mut store, "tw_output")?,
            store,
            fuel_left: FUEL_BUDGET,
        })
    }

    fn stretch(&mut self, command: Command) -> Result<Turn, wasmtime::Error> {
        let fuel = if command.charged {
            self.fuel_left
        } else {
            u64::MAX
        };
        self.store.set_fuel(fuel)?;
        self.store.set_epoch_deadline(DEADLINE_TICKS);
        let host = self.store.data_mut();
        host.clock_ms = command.clock_ms;
        host.payload = 0;
        let ran = self.run(command.input);
        if command.charged {
            self.fuel_left = self.store.get_fuel()?;
        }
        let host = self.store.data_mut();
        Ok(Turn {
            requests: std::mem::take(&mut host.requests),
            logs: std::mem::take(&mut host.logs),
            state: ran.unwrap_or_else(|err| stopped(&err)),
            usage: Usage {
                fuel: FUEL_BUDGET - self.fuel_left,
                memory_bytes: self.memory.data_size(&self.store) as u64,
            },
        })
    }

    fn run(&mut self, input: Input) -> Result<State, wasmtime::Error> {
        let status = match input {
            Input::Start { source, seed } => {
                let (source, source_len) = self.pass(source.as_bytes())?;
                let (seed, seed_len) = self.pass(&seed)?;
                let args = (source, source_len, seed, seed_len);
                self.start.call(&mut self.store, args)?
            }
            Input::Settle { op, outcome } => {
                let (outcome, len) = self.pass(outcome.as_bytes())?;
                self.settle.call(&mut self.store, (op, outcome, len))?
            }
        };
        // The statuses `guest/src/lib.rs` returns.
        match status {
            0 => Ok(State::Idle),
            1 => Ok(State::Done(self.text()?)),
            2 => Ok(State::Failed(self.text()?)),
            3 => Ok(State::Failed(format!(
                "out of memory: the script used more than {} MiB",
                SCRIPT_MEMORY >> 20
            ))),
            other => Err(wasmtime::Error::msg(format!(
                "the guest returned the unknown status {other}"
            ))),
        }
    }

    /// Copies `bytes` into a guest buffer the guest frees.
    fn pass(&mut self, bytes: &[u8]) -> Result<(u32, u32), wasmtime::Error> {
        let len = u32::try_from(bytes.len())?;
        let at = self.alloc.call(&mut self.store, len)?;
        self.memory.write(&mut self.store, at as usize, bytes)?;
        Ok((at, len))
    }

    fn text(&mut self) -> Result<String, wasmtime::Error> {
        let located = self.output.call(&mut self.store, ())?;
        let (at, len) = ((located >> 32) as usize, (located & 0xffff_ffff) as usize);
        if len > MAX_PAYLOAD {
            return Err(Refused::Payload.into());
        }
        let bytes = slice(self.memory.data(&self.store), at, len)?;
        Ok(std::str::from_utf8(bytes)?.to_owned())
    }
}

/// Every import the guest may have; a module that asks for more does not start.
fn linker(engine: &Engine) -> Result<Linker<Host>, wasmtime::Error> {
    let mut linker = Linker::new(engine);
    linker.func_wrap("tw", "tw_submit", submit)?;
    linker.func_wrap("tw", "tw_log", log)?;
    linker.func_wrap(
        "env",
        "__rquickjs_host_now_us",
        |caller: Caller<'_, Host>| caller.data().clock_ms as f64 * 1000.0,
    )?;
    Ok(linker)
}

/// Takes one effect request; returns its op id, or -1 when it is malformed.
fn submit(mut caller: Caller<'_, Host>, at: u32, len: u32) -> Result<i32, wasmtime::Error> {
    let bytes = received(&mut caller, at, len)?;
    let Some(request) = parse_request(&bytes) else {
        return Ok(-1);
    };
    let host = caller.data_mut();
    if host.issued == MAX_CALLS {
        return Err(Refused::Calls.into());
    }
    host.issued += 1;
    host.requests.push(request);
    Ok(i32::try_from(host.issued)?)
}

fn log(mut caller: Caller<'_, Host>, at: u32, len: u32) -> Result<(), wasmtime::Error> {
    let bytes = received(&mut caller, at, len)?;
    let line = String::from_utf8_lossy(&bytes).into_owned();
    caller.data_mut().logs.push(line);
    Ok(())
}

/// The guest bytes at `at..at + len`, counted against the stretch's payload cap.
fn received(caller: &mut Caller<'_, Host>, at: u32, len: u32) -> Result<Vec<u8>, wasmtime::Error> {
    let len = len as usize;
    // An empty line still costs the host an allocation.
    let payload = caller.data().payload.saturating_add(len.max(64));
    if payload > MAX_PAYLOAD {
        return Err(Refused::Payload.into());
    }
    caller.data_mut().payload = payload;
    let Some(Extern::Memory(memory)) = caller.get_export("memory") else {
        return Err(Refused::Bounds.into());
    };
    Ok(slice(memory.data(&caller), at as usize, len)?.to_vec())
}

fn slice(memory: &[u8], at: usize, len: usize) -> Result<&[u8], Refused> {
    let end = at.checked_add(len).ok_or(Refused::Bounds)?;
    memory.get(at..end).ok_or(Refused::Bounds)
}

fn memory(instance: &Instance, store: &mut Store<Host>) -> Result<Memory, wasmtime::Error> {
    instance
        .get_memory(store, "memory")
        .ok_or_else(|| wasmtime::Error::msg("the guest module exports no memory"))
}

/// How a trap ends the script, in words for the run's log.
fn stopped(err: &wasmtime::Error) -> State {
    if let Some(refused) = err.downcast_ref::<Refused>() {
        return State::Failed(refused.to_string());
    }
    match err.downcast_ref::<Trap>() {
        Some(Trap::Interrupt) => State::TimedOut,
        Some(Trap::OutOfFuel) => State::Failed("the script used up its CPU budget".to_owned()),
        Some(trap) => State::Failed(format!("the script engine stopped: {trap}")),
        None => State::Failed(format!("the script engine stopped: {}", err.root_cause())),
    }
}
