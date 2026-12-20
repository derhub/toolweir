pub mod bridge;
pub mod executor;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use boa_engine::builtins::promise::PromiseState;
use boa_engine::context::ContextBuilder;
use boa_engine::job::JobExecutor;
use boa_engine::object::builtins::JsPromise;
use boa_engine::vm::RuntimeLimits;
use boa_engine::{JsValue, Source};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::config::{SandboxLimits, SecretScrubber};
use crate::promotion::{ApprovalGate, PromotionService};
use crate::store::{PatternHint, Store, load_active_scripts};
use crate::types::{AppPaths, ServerName};
use crate::upstream::{UpstreamCaller, UpstreamTool};
use bridge::{
    LogBuffer, register_console, register_mcp_bindings, register_script_bindings,
    register_toolweir_bindings,
};
use executor::TokioJobExecutor;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox execution timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("JavaScript execution error: {0}")]
    JsException(String),
    #[error("JavaScript promise did not settle")]
    UnresolvedPromise,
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
    promotion: Arc<PromotionService>,
}

impl Sandbox {
    pub fn new(
        paths: AppPaths,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        store: Arc<Store>,
        upstream: Arc<dyn UpstreamCaller>,
        promotion: Arc<PromotionService>,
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
            tools,
            gate,
        )
        .await
    }

    pub async fn execute_with_snapshot(
        &self,
        code: &str,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        tools: Vec<UpstreamTool>,
        gate: Arc<dyn ApprovalGate>,
    ) -> Result<ExecuteOutput, SandboxError> {
        // Load active scripts fresh from `scripts/` only (never `staging/`).
        let active_scripts = load_active_scripts(&self.paths)
            .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;
        let available_servers: BTreeSet<ServerName> =
            tools.iter().map(|t| t.server.clone()).collect();

        let code = code.to_owned();
        let scrub_for_worker = scrubber.clone();
        let upstream = Arc::clone(&self.upstream);
        let promotion = Arc::clone(&self.promotion);
        let handle = tokio::runtime::Handle::current();

        // `boa_engine::Context` is `!Send`; run each isolated context on a dedicated blocking
        // worker with a `LocalSet` driven by the caller's Tokio runtime handle.
        let run_result = tokio::task::spawn_blocking(move || {
            let local = tokio::task::LocalSet::new();
            handle.block_on(local.run_until(async move {
                run_isolated_js(
                    &code,
                    &limits,
                    &tools,
                    &active_scripts,
                    &available_servers,
                    upstream,
                    scrub_for_worker,
                    promotion,
                    gate,
                )
                .await
            }))
        })
        .await
        .map_err(|e| SandboxError::WorkerFailed(e.to_string()))?;

        match run_result {
            Ok((raw_value, raw_logs, calls)) => {
                let value = scrubber.scrub_json(&raw_value);
                let logs: Vec<String> = raw_logs
                    .into_iter()
                    .map(|line| scrubber.scrub_str(&line))
                    .collect();

                let promotion_hint = self
                    .store
                    .record_call_sequence(&calls, true)
                    .ok()
                    .flatten();

                Ok(ExecuteOutput {
                    value,
                    logs,
                    calls,
                    promotion_hint,
                })
            }
            Err(err) => {
                let scrubbed_err = match err {
                    SandboxError::JsException(msg) => {
                        SandboxError::JsException(scrubber.scrub_str(&msg))
                    }
                    other => other,
                };
                Err(scrubbed_err)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_isolated_js(
    code: &str,
    limits: &SandboxLimits,
    tools: &[UpstreamTool],
    active_scripts: &[crate::store::ScriptAsset],
    available_servers: &BTreeSet<ServerName>,
    upstream: Arc<dyn UpstreamCaller>,
    scrubber: SecretScrubber,
    promotion: Arc<PromotionService>,
    gate: Arc<dyn ApprovalGate>,
) -> Result<(Value, Vec<String>, Vec<String>), SandboxError> {
    let executor = Rc::new(TokioJobExecutor::new());
    let cancel_token = executor.cancellation_token();

    let mut ctx = ContextBuilder::new()
        .job_executor(Rc::clone(&executor))
        .build()
        .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let mut rt_limits = RuntimeLimits::default();
    rt_limits.set_loop_iteration_limit(limits.max_loop_iterations);
    rt_limits.set_recursion_limit(limits.max_recursion_limit);
    rt_limits.set_stack_size_limit(limits.max_stack_size);
    ctx.set_runtime_limits(rt_limits);

    let logs = Rc::new(RefCell::new(LogBuffer::new(limits.max_log_bytes)));
    let calls = Rc::new(RefCell::new(Vec::new()));

    register_console(&mut ctx, Rc::clone(&logs))
        .map_err(|e| SandboxError::JsException(e.to_string()))?;
    register_mcp_bindings(
        &mut ctx,
        tools,
        upstream,
        scrubber,
        Rc::clone(&calls),
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;
    register_script_bindings(&mut ctx, active_scripts, available_servers, Rc::clone(&calls))
        .map_err(|e| SandboxError::JsException(e.to_string()))?;
    register_toolweir_bindings(&mut ctx, promotion, gate, Rc::clone(&calls))
        .map_err(|e| SandboxError::JsException(e.to_string()))?;

    // Wrap user code in an async IIFE so top-level `await` and `return` both work.
    let wrapped = format!("(async () => {{\n{code}\n}})()");
    let eval_val = ctx
        .eval(Source::from_bytes(wrapped.as_bytes()))
        .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let promise = JsPromise::from_object(
        eval_val
            .as_object()
            .ok_or(SandboxError::UnresolvedPromise)?,
    )
    .map_err(|e| SandboxError::JsException(e.to_string()))?;

    let timeout_dur = Duration::from_millis(limits.timeout_ms);
    let drive_res = {
        let ctx_cell = RefCell::new(&mut ctx);
        tokio::time::timeout(timeout_dur, Rc::clone(&executor).run_jobs_async(&ctx_cell)).await
    };

    match drive_res {
        Err(_) => {
            cancel_token.store(true, Ordering::Relaxed);
            return Err(SandboxError::Timeout {
                timeout_ms: limits.timeout_ms,
            });
        }
        Ok(Err(e)) => return Err(SandboxError::JsException(e.to_string())),
        Ok(Ok(())) => {}
    }

    let final_val = match promise.state() {
        PromiseState::Fulfilled(v) => js_value_to_json(&v, &mut ctx)?,
        PromiseState::Rejected(reason) => {
            let msg = reason
                .to_string(&mut ctx)
                .map(|s| s.to_std_string_escaped())
                .unwrap_or_else(|_| "unhandled promise rejection".to_owned());
            return Err(SandboxError::JsException(msg));
        }
        PromiseState::Pending => return Err(SandboxError::UnresolvedPromise),
    };

    let captured_logs = logs.borrow().lines.clone();
    let captured_calls = calls.borrow().clone();
    Ok((final_val, captured_logs, captured_calls))
}

fn js_value_to_json(val: &JsValue, ctx: &mut boa_engine::Context) -> Result<Value, SandboxError> {
    if val.is_undefined() {
        return Ok(Value::Null);
    }
    val.to_json(ctx)
        .map(|opt| opt.unwrap_or(Value::Null))
        .map_err(|e| SandboxError::JsException(e.to_string()))
}
