//! The engine settings and limits that make a script behave the same on every run.

use std::time::Duration;

use wasmtime::{Config, Engine, StoreLimits, StoreLimitsBuilder};

/// Fuel one run may burn in live stretches; a few seconds of CPU. Counted in wasm
/// instructions, so it does not depend on the speed of the machine.
pub const FUEL_BUDGET: u64 = 10_000_000_000;
/// The guest's own cap on the script heap (`guest/src/heap.rs`). Exceeding it fails the
/// run at the same allocation every time.
pub const SCRIPT_MEMORY: usize = 64 << 20;

/// Cap on the guest's linear memory: the script heap plus the engine's own buffers.
/// Growing past it traps.
const STORE_MEMORY: usize = 256 << 20;
/// QuickJS stops at 256 KiB of its own stack with a catchable error. The deepest native
/// recursion it reaches before that must fit here, or the guest traps instead.
const WASM_STACK: usize = 4 << 20;
/// Host stack of the thread a guest runs on; must hold `WASM_STACK` and the host calls.
pub(crate) const THREAD_STACK: usize = 8 << 20;

/// Wall-clock limit of one stretch between two host calls. Fuel normally ends a script
/// first; this bounds work fuel does not count, and replay, which is not charged.
const STRETCH_DEADLINE: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(50);
pub(crate) const DEADLINE_TICKS: u64 = (STRETCH_DEADLINE.as_millis() / TICK.as_millis()) as u64;

/// An engine and the thread that advances its epoch until the engine is dropped.
pub(crate) fn engine() -> Result<Engine, crate::SandboxError> {
    let mut config = Config::new();
    config
        // NaN bits would otherwise differ between CPUs.
        .cranelift_nan_canonicalization(true)
        .wasm_relaxed_simd(false)
        .consume_fuel(true)
        .epoch_interruption(true)
        // Checked against `max_wasm_stack` although no guest runs on an async stack.
        .async_stack_size(THREAD_STACK)
        .max_wasm_stack(WASM_STACK)
        // Registering it takes libunwind's process-wide pthread rwlock, which on macOS can
        // hang for good when a signal (SIGCHLD of an upstream) interrupts a contended wait.
        // Only native debuggers and profilers read it; traps and wasm backtraces do not.
        .native_unwind_info(false);
    let engine = Engine::new(&config)?;
    let weak = engine.weak();
    std::thread::Builder::new()
        .name("tw-epoch".to_owned())
        .spawn(move || {
            while let Some(engine) = weak.upgrade() {
                engine.increment_epoch();
                drop(engine);
                std::thread::sleep(TICK);
            }
        })?;
    Ok(engine)
}

pub(crate) fn memory_limits() -> StoreLimits {
    StoreLimitsBuilder::new()
        .memory_size(STORE_MEMORY)
        .trap_on_grow_failure(true)
        .build()
}
