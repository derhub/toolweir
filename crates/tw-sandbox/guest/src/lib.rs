//! The guest module: one script in one QuickJS context. The script submits effects and
//! control returns to the host; the host settles them later, one at a time. No import
//! blocks, and the module does no I/O of its own.
//!
//! The host calls `tw_start` once, then `tw_settle` per outcome. Each runs every ready
//! job and returns a status; for `DONE` and `FAILED`, `tw_output` locates the text.

mod heap;

use std::cell::{Cell, RefCell};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use rquickjs::{CatchResultExt, Context, Ctx, Function, Object, Persistent, Runtime};

/// The shadow stack is 1 MiB and QuickJS's own default equals it, which disables the check.
const STACK_LIMIT: usize = 256 << 10;

const IDLE: u32 = 0;
const DONE: u32 = 1;
const FAILED: u32 = 2;
const OUT_OF_MEMORY: u32 = 3;

#[link(wasm_import_module = "tw")]
unsafe extern "C" {
    /// Hands one effect request (JSON) to the host; returns its op id, -1 when the host
    /// refuses the request as malformed, or -2 when it holds a number that may be rounded.
    fn tw_submit(ptr: *const u8, len: usize) -> i32;
    fn tw_log(ptr: *const u8, len: usize);
}

struct Vm {
    /// Declared first so it is released before the runtime it points into.
    settle: Persistent<Function<'static>>,
    context: Context,
}

thread_local! {
    static VM: RefCell<Option<Vm>> = const { RefCell::new(None) };
    static OUTPUT: RefCell<Option<(u32, String)>> = const { RefCell::new(None) };
    static RNG: RefCell<Option<ChaCha20Rng>> = const { RefCell::new(None) };
    static LOCATED: Cell<u64> = const { Cell::new(0) };
}

/// A buffer the host fills and passes back to `tw_start` or `tw_settle`, which free it.
#[unsafe(no_mangle)]
pub extern "C" fn tw_alloc(len: usize) -> *mut u8 {
    Box::leak(vec![0u8; len].into_boxed_slice()).as_mut_ptr()
}

/// # Safety
/// `ptr` and `len` describe one `tw_alloc` buffer the host filled and never reuses.
unsafe fn take(ptr: *mut u8, len: usize) -> Vec<u8> {
    // SAFETY: per the contract above this is the boxed slice `tw_alloc` leaked.
    unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) }.into_vec()
}

/// Runs `script` as the body of an async function, seeding every random source.
///
/// # Safety
/// Both buffers come from `tw_alloc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tw_start(
    script: *mut u8,
    script_len: usize,
    seed: *mut u8,
    seed_len: usize,
) -> u32 {
    // SAFETY: the host passes two `tw_alloc` buffers.
    let (script, seed) = unsafe { (take(script, script_len), take(seed, seed_len)) };
    let (Ok(script), Ok(seed)) = (String::from_utf8(script), <[u8; 32]>::try_from(seed)) else {
        return fail("the host passed a malformed script or seed".to_owned());
    };
    RNG.set(Some(ChaCha20Rng::from_seed(seed)));
    match boot(script) {
        Ok(vm) => VM.set(Some(vm)),
        Err(message) => return fail(message),
    }
    run_jobs()
}

fn boot(script: String) -> Result<Vm, String> {
    let runtime = Runtime::new_with_alloc(heap::CappedAllocator::default())
        .map_err(|err| format!("engine setup failed: {err}"))?;
    runtime.set_max_stack_size(STACK_LIMIT);
    let context = Context::full(&runtime).map_err(|err| format!("engine setup failed: {err}"))?;
    let settle = context.with(|ctx| {
        install(&ctx, script)
            .catch(&ctx)
            .map_err(|err| format!("script start failed: {err}"))
    })?;
    Ok(Vm { settle, context })
}

fn install(ctx: &Ctx<'_>, script: String) -> rquickjs::Result<Persistent<Function<'static>>> {
    let setup: Function = ctx.eval(include_str!("prelude.js"))?;
    let hooks: Object = setup.call((
        Function::new(ctx.clone(), |request: String| {
            // SAFETY: the pointer and length are of a live string the host only reads.
            unsafe { tw_submit(request.as_ptr(), request.len()) }
        })?,
        Function::new(ctx.clone(), |line: String| {
            // SAFETY: as above.
            unsafe { tw_log(line.as_ptr(), line.len()) }
        })?,
        Function::new(ctx.clone(), |ok: bool, text: String| {
            OUTPUT.set(Some((if ok { DONE } else { FAILED }, text)));
        })?,
        // 53 random bits over 2^53: every double in [0, 1) with an even spacing.
        Function::new(ctx.clone(), || {
            (draw(ChaCha20Rng::next_u64) >> 11) as f64 / (1u64 << 53) as f64
        })?,
        Function::new(ctx.clone(), || draw(ChaCha20Rng::next_u32) & 0xff)?,
    ))?;
    hooks
        .get::<&str, Function>("start")?
        .call::<_, ()>((script,))?;
    let settle: Function = hooks.get("settle")?;
    Ok(Persistent::save(ctx, settle))
}

fn draw<T: Default>(next: impl FnOnce(&mut ChaCha20Rng) -> T) -> T {
    RNG.with_borrow_mut(|rng| rng.as_mut().map(next).unwrap_or_default())
}

/// Settles op `op` with `{"ok": value}` or `{"error": {name, message, result?}}`.
///
/// # Safety
/// The buffer comes from `tw_alloc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tw_settle(op: u32, outcome: *mut u8, len: usize) -> u32 {
    // SAFETY: the host passes one `tw_alloc` buffer.
    let Ok(outcome) = String::from_utf8(unsafe { take(outcome, len) }) else {
        return fail("the host passed a malformed outcome".to_owned());
    };
    let settled = VM.with_borrow(|vm| {
        let vm = vm.as_ref().ok_or("settle before start")?;
        vm.context.with(|ctx| {
            vm.settle
                .clone()
                .restore(&ctx)
                .and_then(|settle| settle.call::<_, ()>((op, outcome)))
                .catch(&ctx)
                .map_err(|err| format!("delivering a result failed: {err}"))
        })
    });
    match settled {
        Ok(()) => run_jobs(),
        Err(message) => fail(message),
    }
}

/// Runs until no job is ready.
fn run_jobs() -> u32 {
    VM.with_borrow(|vm| {
        let Some(vm) = vm.as_ref() else { return };
        vm.context.with(|ctx| {
            while let Err(err) = ctx.drain_jobs() {
                OUTPUT.set(Some((FAILED, format!("a promise job failed: {err:?}"))));
            }
        });
    });
    status()
}

fn fail(message: String) -> u32 {
    OUTPUT.set(Some((FAILED, message)));
    status()
}

fn status() -> u32 {
    if heap::exhausted() {
        return OUT_OF_MEMORY;
    }
    OUTPUT.with_borrow(|output| {
        let Some((status, text)) = output else {
            return IDLE;
        };
        LOCATED.set((text.as_ptr() as u64) << 32 | text.len() as u64);
        *status
    })
}

/// Address (high half) and length (low half) of the text behind `DONE` or `FAILED`.
#[unsafe(no_mangle)]
pub extern "C" fn tw_output() -> u64 {
    LOCATED.get()
}
