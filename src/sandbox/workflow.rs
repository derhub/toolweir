//! `toolweir.workflow(runId, body)`: journaled steps that survive suspension.
//!
//! Each `ctx.*` call takes the next seq synchronously and is checked against
//! the journal claimed at start. A step that cannot settle in this execute
//! (unresolved signal, future sleep, pending run step) or a journal mismatch
//! halts the run: the hook waits until no live `ctx.run` is in flight, then
//! sets the executor stop flag, so the context ends without running any user
//! `catch` or `finally`.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use boa_engine::js_string;
use boa_engine::object::ObjectInitializer;
use boa_engine::{Context, JsArgs, JsNativeError, JsResult, JsValue, NativeFunction, Source};
use serde_json::{Value, json};

use crate::config::SecretScrubber;
use crate::store::{
    Claim, JournalEntry, RunOutcome, StepKind, StepOutcome, StepStatus, Store, WaitingStep,
    WorkflowError, escape_control,
};

const PRELUDE: &str = include_str!("workflow.js");

const SECRET_IN_SCRIPT: &str =
    "workflow script contains a resolved secret value; reference secrets through server config";
const CALLED_TWICE: &str = "toolweir.workflow may be called once per execute";
const MAX_NAME_CHARS: usize = 128;
// Dry-run stubs journaled as step results would replay into every real run.
const DRY_RUN: &str = "toolweir.workflow is disabled in dry-run mode";

/// Refuses a run id or step name holding a resolved secret. Names are stored and
/// printed as given, and the error does not echo the value.
pub(crate) fn refuse_secret_name(
    scrubber: &SecretScrubber,
    what: &str,
    name: &str,
) -> Result<(), String> {
    if scrubber.scrub_str(name) != name {
        return Err(format!(
            "workflow {what} contains a resolved secret value; reference secrets through server config"
        ));
    }
    Ok(())
}

/// The naming rule a script's run id and step names must pass.
fn check_name(scrubber: &SecretScrubber, what: &str, name: &str) -> Result<(), String> {
    refuse_secret_name(scrubber, what, name)?;
    if name.chars().any(char::is_control) {
        return Err(format!(
            "workflow {what} must not contain control characters"
        ));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!(
            "workflow {what} must be at most {MAX_NAME_CHARS} characters"
        ));
    }
    Ok(())
}

/// What the workflow needs from the surrounding execute.
pub(crate) struct WorkflowConfig {
    pub store: Arc<Store>,
    pub scrubber: SecretScrubber,
    /// The whole `execute` code: the run script.
    pub script: String,
    pub lease_ms: u64,
    /// The executor stop flag.
    pub stop: Arc<AtomicBool>,
    pub dry_run: bool,
}

/// A step or body outcome as handed to a hook.
enum Outcome {
    Value(Value),
    /// The step or body threw; carries the message.
    Threw(String),
    /// The value has no JSON form; carries the conversion error.
    NotJson(String),
}

/// How an execute that claimed a run must end, beyond the script's own value.
pub(crate) enum Verdict {
    /// The run suspended; carries the execute result payload.
    Suspended(Value),
    /// Replay diverged from the journal; carries the error text.
    Diverged(String),
}

enum Halt {
    Suspend(WaitingStep),
    Diverge(String),
}

enum Phase {
    Running,
    Halting(Halt),
    Finished(RunOutcome),
}

struct ActiveRun {
    run_id: String,
    owner: String,
    /// The journal as claimed; live steps start at its length.
    journal: Vec<JournalEntry>,
    next_seq: u32,
    names: HashSet<String>,
    in_flight: usize,
    phase: Phase,
}

struct Inner {
    cfg: WorkflowConfig,
    started: bool,
    run: Option<ActiveRun>,
}

/// Handle on the workflow state of one execute.
pub(crate) struct Workflow(Rc<RefCell<Inner>>);

/// Sets `toolweir.workflow` on the existing `toolweir` global.
pub(crate) fn register(ctx: &mut Context, cfg: WorkflowConfig) -> JsResult<Workflow> {
    let inner = Rc::new(RefCell::new(Inner {
        cfg,
        started: false,
        run: None,
    }));

    let start = {
        let inner = Rc::clone(&inner);
        // SAFETY: the captured state holds no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let run_id = arg_string(args, 0, ctx)?;
                let result = inner.borrow_mut().start(&run_id);
                to_js(result, ctx)
            })
        }
    };
    let step = {
        let inner = Rc::clone(&inner);
        // SAFETY: the captured state holds no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let kind = match arg_string(args, 0, ctx)?.as_str() {
                    "run" => StepKind::Run,
                    "sleep" => StepKind::Sleep,
                    _ => StepKind::Signal,
                };
                let name = arg_string(args, 1, ctx)?;
                let ms = args.get_or_undefined(2).as_number().unwrap_or(0.0).max(0.0) as i64;
                let result = inner.borrow_mut().step(kind, &name, ms);
                to_js(result, ctx)
            })
        }
    };
    let settle = {
        let inner = Rc::clone(&inner);
        // SAFETY: the captured state holds no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let seq = args.get_or_undefined(0).as_number().unwrap_or(0.0) as u32;
                let outcome = arg_outcome(args, 1, ctx)?;
                let result = inner.borrow_mut().settle(seq, outcome);
                to_js(result, ctx)
            })
        }
    };
    let finish = {
        let inner = Rc::clone(&inner);
        // SAFETY: the captured state holds no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let outcome = arg_outcome(args, 0, ctx)?;
                let result = inner.borrow_mut().finish(outcome);
                to_js(result, ctx)
            })
        }
    };
    let hooks = ObjectInitializer::new(ctx)
        .function(start, js_string!("start"), 1)
        .function(step, js_string!("step"), 3)
        .function(settle, js_string!("settle"), 3)
        .function(finish, js_string!("finish"), 2)
        .build();

    let factory = ctx.eval(Source::from_bytes(PRELUDE))?;
    let factory = factory
        .as_callable()
        .ok_or_else(|| JsNativeError::typ().with_message("workflow prelude is not a function"))?;
    let workflow_fn = factory.call(&JsValue::undefined(), &[hooks.into()], ctx)?;
    let toolweir = ctx.global_object().get(js_string!("toolweir"), ctx)?;
    let toolweir = toolweir
        .as_object()
        .ok_or_else(|| JsNativeError::typ().with_message("toolweir global is missing"))?;
    toolweir.set(js_string!("workflow"), workflow_fn, true, ctx)?;
    Ok(Workflow(inner))
}

impl Workflow {
    /// Releases the claim this execute holds, if any, and reports how the
    /// execute must end. Safe on every exit path, including a timeout.
    pub(crate) fn release(&self) -> Result<Option<Verdict>, WorkflowError> {
        let mut inner = self.0.borrow_mut();
        let Some(run) = inner.run.take() else {
            return Ok(None);
        };
        let (outcome, verdict) = match run.phase {
            Phase::Running => (RunOutcome::Suspended, None),
            Phase::Halting(Halt::Suspend(waiting)) => (
                RunOutcome::Suspended,
                Some(Verdict::Suspended(json!({
                    "workflow": {
                        "run_id": run.run_id,
                        "status": "suspended",
                        "waiting": waiting,
                    }
                }))),
            ),
            Phase::Halting(Halt::Diverge(error)) => (
                RunOutcome::Failed(error.clone()),
                Some(Verdict::Diverged(error)),
            ),
            Phase::Finished(outcome) => (outcome, None),
        };
        // `false` means a cancel or a reclaim took the run; it keeps that state.
        inner
            .cfg
            .store
            .release_workflow(&run.run_id, &run.owner, &outcome)?;
        Ok(verdict)
    }
}

impl Inner {
    fn start(&mut self, run_id: &str) -> Result<Value, String> {
        if self.started {
            return Err(CALLED_TWICE.to_owned());
        }
        self.started = true;
        if self.cfg.dry_run {
            return Err(DRY_RUN.to_owned());
        }
        let script = &self.cfg.script;
        if self.cfg.scrubber.scrub_str(script) != *script {
            return Err(SECRET_IN_SCRIPT.to_owned());
        }
        check_name(&self.cfg.scrubber, "run id", run_id)?;
        let owner = new_owner();
        let claim = self
            .cfg
            .store
            .claim_workflow(run_id, script, &owner, self.cfg.lease_ms)
            .map_err(|e| e.to_string())?;
        match claim {
            Claim::Finished(value) => Ok(json!({ "finished": true, "value": value })),
            Claim::Run(journal) => {
                self.run = Some(ActiveRun {
                    run_id: run_id.to_owned(),
                    owner,
                    journal,
                    next_seq: 0,
                    names: HashSet::new(),
                    in_flight: 0,
                    phase: Phase::Running,
                });
                Ok(json!({ "finished": false }))
            }
        }
    }

    fn step(&mut self, kind: StepKind, name: &str, ms: i64) -> Result<Value, String> {
        let store = Arc::clone(&self.cfg.store);
        let stop = Arc::clone(&self.cfg.stop);
        let scrubber = self.cfg.scrubber.clone();
        let run = self.active()?;
        if !matches!(run.phase, Phase::Running) {
            return Ok(halt_action());
        }
        check_name(&scrubber, "step name", name)?;
        if run.names.contains(name) {
            return Err(WorkflowError::StepNameUsed {
                run_id: run.run_id.clone(),
                name: name.to_owned(),
            }
            .to_string());
        }
        let seq = run.next_seq;

        if let Some(entry) = run.journal.get(seq as usize) {
            if entry.kind != kind || entry.name != name {
                let error = format!(
                    "workflow run \"{}\" diverged at step {seq}: journal has {} \"{}\", script called {} \"{name}\"",
                    run.run_id,
                    entry.kind.as_str(),
                    entry.name,
                    kind.as_str(),
                );
                return Ok(run.halt(diverge(&scrubber, &error), &stop));
            }
            let entry = entry.clone();
            run.claim_name(name);
            return run.replay(&store, &entry, &stop);
        }

        let wake_at_ms = (kind == StepKind::Sleep).then(|| now_ms().saturating_add(ms));
        store
            .append_step(&run.run_id, &run.owner, seq, name, kind, wake_at_ms)
            .map_err(|e| e.to_string())?;
        run.claim_name(name);
        match kind {
            StepKind::Run => {
                run.in_flight += 1;
                Ok(json!({ "action": "live", "seq": seq }))
            }
            StepKind::Sleep | StepKind::Signal => {
                let entry = JournalEntry {
                    seq,
                    name: name.to_owned(),
                    kind,
                    status: StepStatus::Pending,
                    value: None,
                    error: None,
                    wake_at_ms,
                    updated_at_ms: now_ms(),
                };
                run.replay(&store, &entry, &stop)
            }
        }
    }

    /// Journals a live step's outcome. `Ok` is what the JS caller receives
    /// (value or thrown message); `Err` is thrown at the caller, as replay
    /// rethrows a `failed` step.
    fn settle(&mut self, seq: u32, outcome: Outcome) -> Result<Value, String> {
        let store = Arc::clone(&self.cfg.store);
        let stop = Arc::clone(&self.cfg.stop);
        let scrubber = self.cfg.scrubber.clone();
        let run = self.active()?;
        run.in_flight = run.in_flight.saturating_sub(1);
        let (outcome, released) = match outcome {
            Outcome::Value(value) => {
                let value = scrubber.scrub_json(&value);
                (StepOutcome::Done(value.clone()), Ok(value))
            }
            Outcome::Threw(message) => {
                let message = scrubber.scrub_str(&message);
                (
                    StepOutcome::Failed(message.clone()),
                    Ok(Value::String(message)),
                )
            }
            Outcome::NotJson(error) => {
                let message =
                    scrubber.scrub_str(&format!("workflow step result is not JSON: {error}"));
                (StepOutcome::Failed(message.clone()), Err(message))
            }
        };
        // `false` means `workflow resolve` settled the step while it ran; the
        // live result still goes to the caller.
        store
            .settle_step(&run.run_id, seq, &outcome)
            .map_err(|e| e.to_string())?;
        run.stop_if_idle(&stop);
        released
    }

    fn finish(&mut self, outcome: Outcome) -> Result<Value, String> {
        let stop = Arc::clone(&self.cfg.stop);
        let scrubber = self.cfg.scrubber.clone();
        let run = self.active()?;
        if !matches!(run.phase, Phase::Running) {
            return Ok(json!({ "release": false }));
        }
        let journaled = run.journal.len();
        if (run.next_seq as usize) < journaled {
            let error = format!(
                "workflow run \"{}\" diverged: body finished after {} of {journaled} journaled steps",
                run.run_id, run.next_seq,
            );
            run.halt(diverge(&scrubber, &error), &stop);
            return Ok(json!({ "release": false }));
        }
        let (outcome, released) = match outcome {
            Outcome::Value(value) => {
                let value = scrubber.scrub_json(&value);
                (
                    RunOutcome::Completed(value.clone()),
                    Ok(json!({ "release": true, "value": value })),
                )
            }
            Outcome::Threw(message) => (
                RunOutcome::Failed(scrubber.scrub_str(&message)),
                Ok(json!({ "release": true, "value": null })),
            ),
            Outcome::NotJson(error) => {
                let message = scrubber.scrub_str(&format!("workflow result is not JSON: {error}"));
                (RunOutcome::Failed(message.clone()), Err(message))
            }
        };
        run.phase = Phase::Finished(outcome);
        released
    }

    fn active(&mut self) -> Result<&mut ActiveRun, String> {
        self.run
            .as_mut()
            .ok_or_else(|| "workflow step called outside a claimed run".to_owned())
    }
}

impl ActiveRun {
    fn claim_name(&mut self, name: &str) {
        self.next_seq += 1;
        self.names.insert(name.to_owned());
    }

    /// The step result for a journaled `entry`.
    fn replay(
        &mut self,
        store: &Store,
        entry: &JournalEntry,
        stop: &AtomicBool,
    ) -> Result<Value, String> {
        match entry.status {
            StepStatus::Done => Ok(json!({ "action": "value", "value": entry.value })),
            StepStatus::Failed => Ok(json!({ "action": "error", "error": entry.error })),
            StepStatus::Pending => {
                let woke = entry.kind == StepKind::Sleep
                    && entry.wake_at_ms.is_some_and(|wake| wake <= now_ms());
                if !woke {
                    let waiting = WaitingStep {
                        seq: entry.seq,
                        kind: entry.kind,
                        name: entry.name.clone(),
                        wake_at_ms: entry.wake_at_ms,
                    };
                    return Ok(self.halt(Halt::Suspend(waiting), stop));
                }
                store
                    .settle_step(&self.run_id, entry.seq, &StepOutcome::Done(Value::Null))
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "action": "value", "value": null }))
            }
        }
    }

    fn halt(&mut self, halt: Halt, stop: &AtomicBool) -> Value {
        self.phase = Phase::Halting(halt);
        self.stop_if_idle(stop);
        halt_action()
    }

    /// Ends the context once halting and no live step can still journal.
    fn stop_if_idle(&self, stop: &AtomicBool) {
        if matches!(self.phase, Phase::Halting(_)) && self.in_flight == 0 {
            stop.store(true, Ordering::Relaxed);
        }
    }
}

/// A divergence halt. The message quotes journaled names, so it is scrubbed, then
/// escaped, before it is stored or returned.
fn diverge(scrubber: &SecretScrubber, error: &str) -> Halt {
    Halt::Diverge(escape_control(&scrubber.scrub_str(error)))
}

fn halt_action() -> Value {
    json!({ "action": "halt" })
}

fn arg_string(args: &[JsValue], index: usize, ctx: &mut Context) -> JsResult<String> {
    Ok(args
        .get_or_undefined(index)
        .to_string(ctx)?
        .to_std_string_escaped())
}

/// Reads `(ok, valueOrMessage)` from hook args `base` and `base + 1`.
fn arg_outcome(args: &[JsValue], base: usize, ctx: &mut Context) -> JsResult<Outcome> {
    let ok = args.get_or_undefined(base).to_boolean();
    let payload = args.get_or_undefined(base + 1);
    if !ok {
        return Ok(Outcome::Threw(
            payload.to_string(ctx)?.to_std_string_escaped(),
        ));
    }
    if payload.is_undefined() {
        return Ok(Outcome::Value(Value::Null));
    }
    // BigInt, cyclic objects, and Symbols have no JSON form.
    Ok(match payload.to_json(ctx) {
        Ok(value) => Outcome::Value(value.unwrap_or(Value::Null)),
        Err(error) => Outcome::NotJson(
            error
                .as_native()
                .map_or_else(|| error.to_string(), |native| native.message().to_owned()),
        ),
    })
}

fn to_js(result: Result<Value, String>, ctx: &mut Context) -> JsResult<JsValue> {
    match result {
        Ok(value) => JsValue::from_json(&value, ctx),
        Err(message) => Err(JsNativeError::error().with_message(message).into()),
    }
}

fn new_owner() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
