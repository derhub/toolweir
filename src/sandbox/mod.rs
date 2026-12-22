pub mod bridge;
pub mod executor;
mod guard;
pub mod workflow;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use boa_engine::builtins::promise::PromiseState;
use boa_engine::context::ContextBuilder;
use boa_engine::job::JobExecutor;
use boa_engine::object::builtins::JsPromise;
use boa_engine::vm::RuntimeLimits;
use boa_engine::{JsValue, Script, Source};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::config::{SandboxLimits, SecretScrubber};
use crate::promotion::{ApprovalGate, Promoter};
use crate::store::{PatternHint, ScriptOrigin, Store, load_active_scripts, verify_script_hash};
use crate::types::{AppPaths, ServerName};
use crate::upstream::{UpstreamCaller, UpstreamTool};
use bridge::{
    LogBuffer, McpBindingConfig, ToolweirBindingConfig, register_console, register_mcp_bindings,
    register_script_bindings, register_toolweir_bindings,
};
use executor::TokioJobExecutor;
use guard::CallGuard;
pub use guard::{ExecutionPolicies, ServerCallPolicy};
use workflow::{Verdict, Workflow, WorkflowConfig};

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox execution timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("JavaScript execution error: {0}")]
    JsException(String),
    #[error("JavaScript promise did not settle")]
    UnresolvedPromise,
    #[error(
        "sandbox result size ({actual_bytes} bytes) exceeds max_result_bytes ({max_bytes} bytes); filter or summarize the data in JavaScript before returning"
    )]
    ResultTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    #[error("{0}")]
    WorkflowDiverged(String),
    #[error("sandbox worker thread failed: {0}")]
    WorkerFailed(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecuteOutput {
    pub value: Value,
    pub logs: Vec<String>,
    pub calls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promotion_hint: Option<PatternHint>,
}

/// Executes LLM-written JavaScript inside a fresh, isolated `boa_engine::Context` per run.
pub struct Sandbox {
    paths: AppPaths,
    limits: SandboxLimits,
    scrubber: SecretScrubber,
    store: Arc<Store>,
    upstream: Arc<dyn UpstreamCaller>,
    promotion: Arc<Promoter>,
}

impl Sandbox {
    pub fn new(
        paths: AppPaths,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        store: Arc<Store>,
        upstream: Arc<dyn UpstreamCaller>,
        promotion: Arc<Promoter>,
    ) -> Self {
        Self {
            paths,
            limits,
            scrubber,
            store,
            upstream,
            promotion,
        }
    }

    pub async fn execute(
        &self,
        code: &str,
        tools: Vec<UpstreamTool>,
        gate: Arc<dyn ApprovalGate>,
    ) -> Result<ExecuteOutput, SandboxError> {
        self.execute_with_snapshot(
            code,
            self.limits.clone(),
            self.scrubber.clone(),
            Arc::clone(&self.upstream),
            ExecutionPolicies::default(),
            tools,
            gate,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_with_snapshot(
        &self,
        code: &str,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        upstream: Arc<dyn UpstreamCaller>,
        policies: ExecutionPolicies,
        tools: Vec<UpstreamTool>,
        gate: Arc<dyn ApprovalGate>,
    ) -> Result<ExecuteOutput, SandboxError> {
        // Load active scripts fresh from `scripts/` only (never `staging/`).
        let active_scripts = load_active_scripts(&self.paths)
            .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;
        if limits.verify_script_integrity {
            // Project scripts are pinned by `toolweir allow`, which hashes their bytes.
            for script in active_scripts
                .iter()
                .filter(|s| s.origin == ScriptOrigin::Global)
            {
                verify_script_hash(&self.paths, &script.manifest.name, &script.code)
                    .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;
            }
        }
        let available_servers: BTreeSet<ServerName> =
            tools.iter().map(|t| t.server.clone()).collect();
        let max_result_bytes = limits.max_result_bytes;
        let scrubber = scrubber.with_extra(upstream.secrets());

        let run_input = IsolatedRunInput {
            code: code.to_owned(),
            limits,
            tools,
            active_scripts,
            available_servers,
            upstream: Arc::clone(&upstream),
            policies: Arc::new(policies),
            scrubber: scrubber.clone(),
            store: Arc::clone(&self.store),
            promotion: Arc::clone(&self.promotion),
            gate,
        };
        let started = Instant::now();
        let handle = tokio::runtime::Handle::current();

        // `boa_engine::Context` is `!Send`; run each isolated context on a dedicated blocking
        // worker with a `LocalSet` driven by the caller's Tokio runtime handle.
        let run_result = tokio::task::spawn_blocking(move || {
            let local = tokio::task::LocalSet::new();
            handle.block_on(local.run_until(run_isolated_js(run_input)))
        })
        .await
        .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;

        let duration_ms = started.elapsed().as_millis() as u64;
        // Servers connected during the run may have brought new credentials.
        let scrubber = scrubber.with_extra(upstream.secrets());

        match run_result {
            Ok((raw_value, raw_logs, calls)) => {
                let value = scrubber.scrub_json(&raw_value);
                if let Err(err) = enforce_result_size_cap(&value, max_result_bytes) {
                    let msg = err.to_string();
                    self.log_execution(duration_ms, false, &calls, Some(&msg));
                    return Err(err);
                }
                let logs: Vec<String> = raw_logs
                    .into_iter()
                    .map(|line| scrubber.scrub_str(&line))
                    .collect();

                let promotion_hint = self
                    .store
                    .record_call_sequence(&calls, true)
                    .unwrap_or_else(|err| {
                        tracing::warn!(error = %err, "failed to record the call sequence");
                        None
                    });
                self.log_execution(duration_ms, true, &calls, None);

                Ok(ExecuteOutput {
                    value,
                    logs,
                    calls,
                    promotion_hint,
                })
            }
            Err(SandboxError::JsException(msg)) => {
                let scrubbed = scrubber.scrub_str(&msg);
                let err = SandboxError::JsException(scrubbed);
                let summary = err.to_string();
                self.log_execution(duration_ms, false, &[], Some(&summary));
                Err(err)
            }
            Err(other) => {
                let summary = scrubber.scrub_str(&other.to_string());
                self.log_execution(duration_ms, false, &[], Some(&summary));
                Err(other)
            }
        }
    }

    /// Telemetry is written after the run's side effects happened, so a failed write is
    /// reported and does not fail the run: a failure would invite the caller to repeat it.
    fn log_execution(
        &self,
        duration_ms: u64,
        succeeded: bool,
        calls: &[String],
        error_summary: Option<&str>,
    ) {
        if let Err(err) = self
            .store
            .record_execution(duration_ms, succeeded, calls, error_summary)
        {
            tracing::warn!(error = %err, "failed to record the execution");
        }
    }
}

fn enforce_result_size_cap(value: &Value, max_bytes: usize) -> Result<(), SandboxError> {
    let actual_bytes = serde_json::to_vec(value)
        .map(|v| v.len())
        .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;
    if actual_bytes > max_bytes {
        return Err(SandboxError::ResultTooLarge {
            actual_bytes,
            max_bytes,
        });
    }
    Ok(())
}

struct IsolatedRunInput {
    code: String,
    limits: SandboxLimits,
    tools: Vec<UpstreamTool>,
    active_scripts: Vec<crate::store::ScriptAsset>,
    available_servers: BTreeSet<ServerName>,
    upstream: Arc<dyn UpstreamCaller>,
    policies: Arc<ExecutionPolicies>,
    scrubber: SecretScrubber,
    store: Arc<Store>,
    promotion: Arc<Promoter>,
    gate: Arc<dyn ApprovalGate>,
}

async fn run_isolated_js(
    input: IsolatedRunInput,
) -> Result<(Value, Vec<String>, Vec<String>), SandboxError> {
    let executor = Rc::new(TokioJobExecutor::new());
    let cancel_token = executor.cancellation_token();
    let logs = Rc::new(RefCell::new(LogBuffer::new(input.limits.max_log_bytes)));
    let calls = Rc::new(RefCell::new(Vec::new()));

    let (mut ctx, workflow) = build_sandbox_context(
        &input,
        Rc::clone(&executor),
        Rc::clone(&logs),
        Rc::clone(&calls),
        Arc::clone(&cancel_token),
    )?;

    let driven = drive_js(&mut ctx, &input, executor, &cancel_token).await;
    // Workflow state wins over the promise: a halted run leaves it pending.
    let verdict = workflow
        .release()
        .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;
    match verdict {
        Some(Verdict::Diverged(error)) => return Err(SandboxError::WorkflowDiverged(error)),
        Some(Verdict::Suspended(payload)) if driven.is_ok() => {
            return Ok((payload, logs.borrow().lines.clone(), calls.borrow().clone()));
        }
        _ => {}
    }

    let final_val = extract_promise_value(&driven?, &mut ctx)?;
    Ok((
        final_val,
        logs.borrow().lines.clone(),
        calls.borrow().clone(),
    ))
}

/// VM cost units the first synchronous segment of the script runs between
/// yields to the runtime, which is where the timeout can fire.
const EVAL_BUDGET: u32 = 16_384;

/// Evaluates the user code and runs its jobs until they drain, the executor
/// stops, or the timeout fires. The timeout covers evaluation as well as jobs.
async fn drive_js(
    ctx: &mut boa_engine::Context,
    input: &IsolatedRunInput,
    executor: Rc<TokioJobExecutor>,
    cancel_token: &AtomicBool,
) -> Result<JsPromise, SandboxError> {
    // Wrap user code in an async IIFE so top-level `await` and `return` both work.
    let wrapped = format!("(async () => {{\n{}\n}})()", input.code);
    let script = Script::parse(Source::from_bytes(wrapped.as_bytes()), None, ctx)
        .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let timeout_dur = Duration::from_millis(input.limits.timeout_ms);
    let driven =
        tokio::time::timeout(timeout_dur, evaluate_and_run_jobs(ctx, &script, executor)).await;

    driven.unwrap_or_else(|_| {
        cancel_token.store(true, Ordering::Relaxed);
        Err(SandboxError::Timeout {
            timeout_ms: input.limits.timeout_ms,
        })
    })
}

/// Runs the script's first synchronous segment with budgeted yields, then its
/// jobs. Code that runs inside a job (after the first `await`) or inside a
/// native callback runs to completion without yielding; see
/// `docs/architecture.md`.
async fn evaluate_and_run_jobs(
    ctx: &mut boa_engine::Context,
    script: &Script,
    executor: Rc<TokioJobExecutor>,
) -> Result<JsPromise, SandboxError> {
    let eval_val = script
        .evaluate_async_with_budget(ctx, EVAL_BUDGET)
        .await
        .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let promise = JsPromise::from_object(
        eval_val
            .as_object()
            .ok_or(SandboxError::UnresolvedPromise)?,
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let ctx_cell = RefCell::new(ctx);
    executor
        .run_jobs_async(&ctx_cell)
        .await
        .map_err(|e| SandboxError::JsException(e.to_string()))?;
    Ok(promise)
}

fn build_sandbox_context(
    input: &IsolatedRunInput,
    executor: Rc<TokioJobExecutor>,
    logs: Rc<RefCell<LogBuffer>>,
    calls: Rc<RefCell<Vec<String>>>,
    stop: Arc<AtomicBool>,
) -> Result<(boa_engine::Context, Workflow), SandboxError> {
    let mut ctx = ContextBuilder::new()
        .job_executor(executor)
        .build()
        .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let mut rt_limits = RuntimeLimits::default();
    rt_limits.set_loop_iteration_limit(input.limits.max_loop_iterations);
    rt_limits.set_recursion_limit(input.limits.max_recursion_limit);
    rt_limits.set_stack_size_limit(input.limits.max_stack_size);
    ctx.set_runtime_limits(rt_limits);

    let concurrency = Arc::new(tokio::sync::Semaphore::new(
        input.limits.max_concurrent_calls.max(1),
    ));

    register_console(&mut ctx, logs).map_err(|e| SandboxError::JsException(e.to_string()))?;
    register_mcp_bindings(
        &mut ctx,
        &input.tools,
        McpBindingConfig {
            guard: Arc::new(CallGuard {
                policies: Arc::clone(&input.policies),
                caller: Arc::clone(&input.upstream),
                gate: Arc::clone(&input.gate),
                scrubber: input.scrubber.clone(),
                semaphore: concurrency,
                timeout_ms: input.limits.upstream_timeout_ms,
            }),
            call_log: Rc::clone(&calls),
        },
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;
    register_script_bindings(
        &mut ctx,
        &input.active_scripts,
        &input.available_servers,
        Rc::clone(&calls),
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;
    register_toolweir_bindings(
        &mut ctx,
        ToolweirBindingConfig {
            promotion: Arc::clone(&input.promotion),
            store: Arc::clone(&input.store),
            upstream: Arc::clone(&input.upstream),
            tools: Arc::new(input.tools.clone()),
            scrubber: input.scrubber.clone(),
            gate: Arc::clone(&input.gate),
            call_log: calls,
        },
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;
    bridge::register_web_helpers(&mut ctx).map_err(|e| SandboxError::JsException(e.to_string()))?;
    let workflow = workflow::register(
        &mut ctx,
        WorkflowConfig {
            store: Arc::clone(&input.store),
            scrubber: input.scrubber.clone(),
            script: input.code.clone(),
            lease_ms: input.limits.timeout_ms.saturating_add(5_000),
            stop,
            dry_run: input.policies.dry_run,
        },
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;

    Ok((ctx, workflow))
}

fn extract_promise_value(
    promise: &JsPromise,
    ctx: &mut boa_engine::Context,
) -> Result<Value, SandboxError> {
    match promise.state() {
        PromiseState::Fulfilled(v) => js_value_to_json(&v, ctx),
        PromiseState::Rejected(reason) => {
            let msg = reason
                .to_string(ctx)
                .map(|s| s.to_std_string_escaped())
                .unwrap_or_else(|_| "unhandled promise rejection".to_owned());
            Err(SandboxError::JsException(msg))
        }
        PromiseState::Pending => Err(SandboxError::UnresolvedPromise),
    }
}

fn js_value_to_json(val: &JsValue, ctx: &mut boa_engine::Context) -> Result<Value, SandboxError> {
    if val.is_undefined() {
        return Ok(Value::Null);
    }
    val.to_json(ctx)
        .map(|opt| opt.unwrap_or(Value::Null))
        .map_err(|e| SandboxError::JsException(e.to_string()))
}
