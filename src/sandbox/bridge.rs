use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use boa_engine::job::NativeAsyncJob;
use boa_engine::object::ObjectInitializer;
use boa_engine::object::builtins::JsPromise;
use boa_engine::property::Attribute;
use boa_engine::{
    Context, JsArgs, JsError, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source,
    js_string,
};
use serde_json::Value;

use crate::config::{CircuitBreakerConfig, RetryPolicy, SecretScrubber, ToolFilter};
use crate::promotion::{ApprovalDecision, ApprovalGate, Promoter, Proposal, ProposalKind};
use crate::store::{InputParamSpec, ScriptAsset, Store};
use crate::types::{AssetName, ServerName};
use crate::upstream::{
    CircuitBreaker, RateLimiter, ServerStatus, UpstreamCaller, UpstreamError, UpstreamTool,
};

/// Bounded in-memory log buffer for `console.log`/`warn`/`error`.
pub struct LogBuffer {
    pub lines: Vec<String>,
    used_bytes: usize,
    max_bytes: usize,
    truncated: bool,
}

impl LogBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            lines: Vec::new(),
            used_bytes: 0,
            max_bytes,
            truncated: false,
        }
    }

    pub fn push(&mut self, line: String) {
        if self.truncated {
            return;
        }
        if self.used_bytes + line.len() > self.max_bytes {
            self.truncated = true;
            self.lines.push("[log buffer limit reached]".to_owned());
            return;
        }
        self.used_bytes += line.len();
        self.lines.push(line);
    }
}

pub fn register_console(ctx: &mut Context, logs: Rc<RefCell<LogBuffer>>) -> JsResult<()> {
    let make_logger = |prefix: &'static str, buf: Rc<RefCell<LogBuffer>>| {
        // SAFETY: `Rc<RefCell<LogBuffer>>` holds no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let mut parts = Vec::with_capacity(args.len());
                for arg in args {
                    parts.push(format_js_arg(arg, ctx)?);
                }
                let msg = if prefix.is_empty() {
                    parts.join(" ")
                } else {
                    format!("{prefix} {}", parts.join(" "))
                };
                buf.borrow_mut().push(msg);
                Ok(JsValue::undefined())
            })
        }
    };

    let console = ObjectInitializer::new(ctx)
        .function(make_logger("", Rc::clone(&logs)), js_string!("log"), 0)
        .function(
            make_logger("[warn]", Rc::clone(&logs)),
            js_string!("warn"),
            0,
        )
        .function(make_logger("[error]", logs), js_string!("error"), 0)
        .build();

    ctx.register_global_property(js_string!("console"), console, Attribute::READONLY)
}

fn format_js_arg(val: &JsValue, ctx: &mut Context) -> JsResult<String> {
    if let Some(s) = val.as_string() {
        return Ok(s.to_std_string_escaped());
    }
    if val.is_object()
        && let Ok(Some(json)) = val.to_json(ctx)
        && let Ok(text) = serde_json::to_string(&json)
    {
        return Ok(text);
    }
    Ok(val.to_string(ctx)?.to_std_string_escaped())
}

pub struct McpBindingConfig {
    pub upstream: Arc<dyn UpstreamCaller>,
    pub scrubber: SecretScrubber,
    pub upstream_timeout_ms: u64,
    pub concurrency: Arc<Semaphore>,
    pub retry_policies: Arc<BTreeMap<ServerName, RetryPolicy>>,
    pub circuit_breakers: Arc<BTreeMap<ServerName, CircuitBreakerConfig>>,
    pub circuit_breaker: Arc<CircuitBreaker>,
    pub rate_limits: Arc<BTreeMap<ServerName, u32>>,
    pub rate_limiter: Arc<RateLimiter>,
    pub tool_filters: Arc<BTreeMap<ServerName, ToolFilter>>,
    pub dry_run: bool,
    pub gate: Arc<dyn ApprovalGate>,
    pub call_log: Rc<RefCell<Vec<String>>>,
}

pub fn register_mcp_bindings(
    ctx: &mut Context,
    tools: &[UpstreamTool],
    cfg: McpBindingConfig,
) -> JsResult<()> {
    let mut by_server: BTreeMap<ServerName, Vec<&UpstreamTool>> = BTreeMap::new();
    for tool in tools {
        by_server.entry(tool.server.clone()).or_default().push(tool);
    }

    let mut root_init = ObjectInitializer::new(ctx);
    for (server, server_tools) in by_server {
        let mut server_init = ObjectInitializer::new(root_init.context());
        for tool in server_tools {
            let func = build_mcp_tool_fn(server.clone(), tool.name.clone(), &cfg);
            server_init.function(func, JsString::from(tool.name.as_str()), 1);
        }
        let resources_obj = build_resources_object(server_init.context(), &server, &cfg);
        server_init.property(js_string!("$resources"), resources_obj, Attribute::READONLY);
        let prompts_obj = build_prompts_object(server_init.context(), &server, &cfg);
        server_init.property(js_string!("$prompts"), prompts_obj, Attribute::READONLY);

        let server_obj = server_init.build();
        root_init.property(
            JsString::from(server.as_str()),
            server_obj,
            Attribute::READONLY,
        );
    }

    let mcp_obj = root_init.build();
    ctx.register_global_property(js_string!("mcp"), mcp_obj, Attribute::READONLY)
}

fn build_resources_object(
    ctx: &mut Context,
    server: &ServerName,
    cfg: &McpBindingConfig,
) -> boa_engine::JsObject {
    let list_fn = {
        let srv = server.clone();
        let caller = Arc::clone(&cfg.upstream);
        let scrubber = cfg.scrubber.clone();
        let timeout_ms = cfg.upstream_timeout_ms;
        let sem = Arc::clone(&cfg.concurrency);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, _args, ctx| {
                call_log
                    .borrow_mut()
                    .push(format!("mcp.{srv}.$resources.list"));
                let (promise, resolvers) = JsPromise::new_pending(ctx);
                let srv = srv.clone();
                let caller = Arc::clone(&caller);
                let scrub = scrubber.clone();
                let sem = Arc::clone(&sem);
                ctx.enqueue_job(
                    NativeAsyncJob::new(async move |ctx_cell| {
                        let res = run_bounded_upstream(sem, timeout_ms, &scrub, async move {
                            caller.list_resources(&srv).await
                        })
                        .await;
                        let mut ctx_ref = ctx_cell.borrow_mut();
                        settle_js_result(&resolvers, res, &mut ctx_ref)?;
                        Ok(JsValue::undefined())
                    })
                    .into(),
                );
                Ok(promise.into())
            })
        }
    };

    let read_fn = {
        let srv = server.clone();
        let caller = Arc::clone(&cfg.upstream);
        let scrubber = cfg.scrubber.clone();
        let timeout_ms = cfg.upstream_timeout_ms;
        let sem = Arc::clone(&cfg.concurrency);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let uri = args
                    .get_or_undefined(0)
                    .to_string(ctx)?
                    .to_std_string_escaped();
                if uri.trim().is_empty() {
                    return Err(JsNativeError::typ()
                        .with_message("mcp.<server>.$resources.read(uri) requires a non-empty URI")
                        .into());
                }
                call_log
                    .borrow_mut()
                    .push(format!("mcp.{srv}.$resources.read"));
                let (promise, resolvers) = JsPromise::new_pending(ctx);
                let srv = srv.clone();
                let caller = Arc::clone(&caller);
                let scrub = scrubber.clone();
                let sem = Arc::clone(&sem);
                ctx.enqueue_job(
                    NativeAsyncJob::new(async move |ctx_cell| {
                        let res = run_bounded_upstream(sem, timeout_ms, &scrub, async move {
                            caller.read_resource(&srv, &uri).await
                        })
                        .await;
                        let mut ctx_ref = ctx_cell.borrow_mut();
                        settle_js_result(&resolvers, res, &mut ctx_ref)?;
                        Ok(JsValue::undefined())
                    })
                    .into(),
                );
                Ok(promise.into())
            })
        }
    };

    ObjectInitializer::new(ctx)
        .function(list_fn, js_string!("list"), 0)
        .function(read_fn, js_string!("read"), 1)
        .build()
}

fn build_prompts_object(
    ctx: &mut Context,
    server: &ServerName,
    cfg: &McpBindingConfig,
) -> boa_engine::JsObject {
    let list_fn = {
        let srv = server.clone();
        let caller = Arc::clone(&cfg.upstream);
        let scrubber = cfg.scrubber.clone();
        let timeout_ms = cfg.upstream_timeout_ms;
        let sem = Arc::clone(&cfg.concurrency);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, _args, ctx| {
                call_log
                    .borrow_mut()
                    .push(format!("mcp.{srv}.$prompts.list"));
                let (promise, resolvers) = JsPromise::new_pending(ctx);
                let srv = srv.clone();
                let caller = Arc::clone(&caller);
                let scrub = scrubber.clone();
                let sem = Arc::clone(&sem);
                ctx.enqueue_job(
                    NativeAsyncJob::new(async move |ctx_cell| {
                        let res = run_bounded_upstream(sem, timeout_ms, &scrub, async move {
                            caller.list_prompts(&srv).await
                        })
                        .await;
                        let mut ctx_ref = ctx_cell.borrow_mut();
                        settle_js_result(&resolvers, res, &mut ctx_ref)?;
                        Ok(JsValue::undefined())
                    })
                    .into(),
                );
                Ok(promise.into())
            })
        }
    };

    let get_fn = {
        let srv = server.clone();
        let caller = Arc::clone(&cfg.upstream);
        let scrubber = cfg.scrubber.clone();
        let timeout_ms = cfg.upstream_timeout_ms;
        let sem = Arc::clone(&cfg.concurrency);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let prompt_name = args
                    .get_or_undefined(0)
                    .to_string(ctx)?
                    .to_std_string_escaped();
                if prompt_name.trim().is_empty() {
                    return Err(JsNativeError::typ()
                        .with_message(
                            "mcp.<server>.$prompts.get(name, args?) requires a prompt name",
                        )
                        .into());
                }
                let prompt_args = js_to_json_or_empty_obj(args.get_or_undefined(1), ctx)?;
                call_log
                    .borrow_mut()
                    .push(format!("mcp.{srv}.$prompts.get"));
                let (promise, resolvers) = JsPromise::new_pending(ctx);
                let srv = srv.clone();
                let caller = Arc::clone(&caller);
                let scrub = scrubber.clone();
                let sem = Arc::clone(&sem);
                ctx.enqueue_job(
                    NativeAsyncJob::new(async move |ctx_cell| {
                        let res = run_bounded_upstream(sem, timeout_ms, &scrub, async move {
                            caller.get_prompt(&srv, &prompt_name, prompt_args).await
                        })
                        .await;
                        let mut ctx_ref = ctx_cell.borrow_mut();
                        settle_js_result(&resolvers, res, &mut ctx_ref)?;
                        Ok(JsValue::undefined())
                    })
                    .into(),
                );
                Ok(promise.into())
            })
        }
    };

    ObjectInitializer::new(ctx)
        .function(list_fn, js_string!("list"), 0)
        .function(get_fn, js_string!("get"), 2)
        .build()
}

async fn run_bounded_upstream<F>(
    semaphore: Arc<Semaphore>,
    timeout_ms: u64,
    scrubber: &SecretScrubber,
    fut: F,
) -> Result<Value, String>
where
    F: std::future::Future<Output = Result<Value, UpstreamError>>,
{
    let _permit = semaphore
        .acquire_owned()
        .await
        .map_err(|_| "upstream concurrency limiter closed".to_owned())?;
    let timed = tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await;
    match timed {
        Ok(Ok(val)) => Ok(scrubber.scrub_json(&val)),
        Ok(Err(err)) => Err(scrubber.scrub_str(&err.to_string())),
        Err(_) => Err(format!("upstream request timed out after {timeout_ms}ms")),
    }
}

fn build_mcp_tool_fn(
    server: ServerName,
    tool_name: String,
    cfg: &McpBindingConfig,
) -> NativeFunction {
    let upstream = Arc::clone(&cfg.upstream);
    let scrubber = cfg.scrubber.clone();
    let timeout_ms = cfg.upstream_timeout_ms;
    let concurrency = Arc::clone(&cfg.concurrency);
    let retry_policy = cfg.retry_policies.get(&server).copied().unwrap_or_default();
    let breaker_cfg = cfg
        .circuit_breakers
        .get(&server)
        .copied()
        .unwrap_or_default();
    let breaker = Arc::clone(&cfg.circuit_breaker);
    let max_per_min = cfg.rate_limits.get(&server).copied().unwrap_or(0);
    let rate_limiter = Arc::clone(&cfg.rate_limiter);
    let requires_confirmation = cfg
        .tool_filters
        .get(&server)
        .is_some_and(|f| f.requires_confirmation(&tool_name));
    let dry_run = cfg.dry_run;
    let gate = Arc::clone(&cfg.gate);
    let call_log = Rc::clone(&cfg.call_log);

    // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
    unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let json_args = js_to_json_or_empty_obj(args.get_or_undefined(0), ctx)?;
            call_log
                .borrow_mut()
                .push(format!("mcp.{server}.{tool_name}"));

            let (promise, resolvers) = JsPromise::new_pending(ctx);
            let call = UpstreamCallSpec {
                caller: Arc::clone(&upstream),
                semaphore: Arc::clone(&concurrency),
                timeout_ms,
                retry_policy,
                breaker_cfg,
                breaker: Arc::clone(&breaker),
                max_per_min,
                rate_limiter: Arc::clone(&rate_limiter),
                requires_confirmation,
                dry_run,
                gate: Arc::clone(&gate),
                server: server.clone(),
                tool_name: tool_name.clone(),
                args: json_args,
                scrubber: scrubber.clone(),
            };

            ctx.enqueue_job(
                NativeAsyncJob::new(async move |ctx_cell| {
                    let result = invoke_upstream_tool(call).await;
                    let mut ctx_ref = ctx_cell.borrow_mut();
                    settle_js_result(&resolvers, result, &mut ctx_ref)?;
                    Ok(JsValue::undefined())
                })
                .into(),
            );

            Ok(promise.into())
        })
    }
}

struct UpstreamCallSpec {
    caller: Arc<dyn UpstreamCaller>,
    semaphore: Arc<Semaphore>,
    timeout_ms: u64,
    retry_policy: RetryPolicy,
    breaker_cfg: CircuitBreakerConfig,
    breaker: Arc<CircuitBreaker>,
    max_per_min: u32,
    rate_limiter: Arc<RateLimiter>,
    requires_confirmation: bool,
    dry_run: bool,
    gate: Arc<dyn ApprovalGate>,
    server: ServerName,
    tool_name: String,
    args: Value,
    scrubber: SecretScrubber,
}

async fn invoke_upstream_tool(spec: UpstreamCallSpec) -> Result<Value, String> {
    if spec.dry_run {
        return Ok(serde_json::json!({
            "__dry_run": true,
            "server": spec.server.to_string(),
            "tool": spec.tool_name,
            "args": spec.scrubber.scrub_json(&spec.args),
        }));
    }

    if spec.requires_confirmation {
        let scrubbed_args = spec.scrubber.scrub_json(&spec.args);
        let decision = spec
            .gate
            .confirm_tool_call(&spec.server, &spec.tool_name, &scrubbed_args)
            .await
            .map_err(|e| {
                format!(
                    "approval gate failed for mcp.{}.{}: {e}",
                    spec.server, spec.tool_name
                )
            })?;
        match decision {
            ApprovalDecision::Approved => {}
            ApprovalDecision::Declined { reason } => {
                let detail = reason.unwrap_or_else(|| "declined by operator".to_owned());
                return Err(format!(
                    "upstream call mcp.{}.{} rejected: {detail}",
                    spec.server, spec.tool_name
                ));
            }
            ApprovalDecision::Deferred => {
                return Err(format!(
                    "upstream call mcp.{}.{} requires operator approval (deferred)",
                    spec.server, spec.tool_name
                ));
            }
        }
    }

    if let Err(remaining_ms) = spec.breaker.check_allowed(&spec.server, spec.breaker_cfg) {
        return Err(format!(
            "circuit breaker open for server '{}'; retry after {remaining_ms}ms",
            spec.server
        ));
    }

    if let Err(limit) = spec
        .rate_limiter
        .check_and_record(&spec.server, spec.max_per_min)
    {
        return Err(format!(
            "rate limit exceeded for server '{}' (max {limit} calls/min)",
            spec.server
        ));
    }

    let total_attempts = spec.retry_policy.max_retries.saturating_add(1);

    for attempt in 0..total_attempts {
        let _permit = Arc::clone(&spec.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| "upstream concurrency limiter closed".to_owned())?;

        let timeout_dur = Duration::from_millis(spec.timeout_ms);
        let timed = tokio::time::timeout(
            timeout_dur,
            spec.caller
                .call_tool(&spec.server, &spec.tool_name, spec.args.clone()),
        )
        .await;
        drop(_permit);

        let (err_msg, retryable) = match timed {
            Ok(Ok(val)) => {
                spec.breaker.record_success(&spec.server, spec.breaker_cfg);
                return Ok(spec.scrubber.scrub_json(&val));
            }
            Ok(Err(UpstreamError::UnknownServer(s))) => (
                spec.scrubber
                    .scrub_str(&UpstreamError::UnknownServer(s).to_string()),
                false,
            ),
            Ok(Err(err)) => (spec.scrubber.scrub_str(&err.to_string()), true),
            Err(_) => (
                format!(
                    "upstream call mcp.{}.{} timed out after {}ms",
                    spec.server, spec.tool_name, spec.timeout_ms
                ),
                true,
            ),
        };

        let has_more_attempts = attempt + 1 < total_attempts;
        if !retryable || !has_more_attempts {
            if retryable {
                spec.breaker.record_failure(&spec.server, spec.breaker_cfg);
            }
            return Err(err_msg);
        }

        let backoff_ms = spec
            .retry_policy
            .retry_backoff_ms
            .saturating_mul(1u64 << attempt.min(10))
            .min(30_000);
        if backoff_ms > 0 {
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }

    Err(format!(
        "upstream call mcp.{}.{} failed",
        spec.server, spec.tool_name
    ))
}

fn settle_js_result(
    resolvers: &boa_engine::builtins::promise::ResolvingFunctions,
    result: Result<Value, String>,
    ctx: &mut Context,
) -> JsResult<()> {
    match result {
        Ok(val) => {
            let js_val = JsValue::from_json(&val, ctx)?;
            resolvers
                .resolve
                .call(&JsValue::undefined(), &[js_val], ctx)?;
        }
        Err(msg) => {
            let js_err =
                JsError::from_opaque(JsValue::from(JsString::from(msg))).into_opaque(ctx)?;
            resolvers
                .reject
                .call(&JsValue::undefined(), &[js_err], ctx)?;
        }
    }
    Ok(())
}

pub fn register_script_bindings(
    ctx: &mut Context,
    active_scripts: &[ScriptAsset],
    available_servers: &BTreeSet<ServerName>,
    call_log: Rc<RefCell<Vec<String>>>,
) -> JsResult<()> {
    let mut scripts_init = ObjectInitializer::new(ctx);

    for script in active_scripts {
        let func = build_script_fn(script, available_servers, Rc::clone(&call_log));
        scripts_init.function(func, JsString::from(script.manifest.name.as_str()), 1);
    }

    let scripts_obj = scripts_init.build();
    ctx.register_global_property(js_string!("scripts"), scripts_obj, Attribute::READONLY)
}

fn build_script_fn(
    script: &ScriptAsset,
    available_servers: &BTreeSet<ServerName>,
    call_log: Rc<RefCell<Vec<String>>>,
) -> NativeFunction {
    let name = script.manifest.name.clone();
    let code = script.code.clone();
    let inputs = script.manifest.inputs.clone();
    let missing: Vec<String> = script
        .manifest
        .requires_mcp
        .iter()
        .filter(|s| !available_servers.contains(*s))
        .map(ToString::to_string)
        .collect();

    // SAFETY: captured Rust Strings and Rc<RefCell<Vec<String>>> hold no Boa GC-traceable values.
    unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            if !missing.is_empty() {
                return Err(JsNativeError::error()
                    .with_message(format!(
                        "scripts.{name} requires unavailable MCP server(s): {}",
                        missing.join(", ")
                    ))
                    .into());
            }

            let arg_json = js_to_json_or_empty_obj(args.get_or_undefined(0), ctx)?;
            if let Err(msg) = validate_script_inputs(name.as_str(), &inputs, &arg_json) {
                return Err(JsNativeError::typ().with_message(msg).into());
            }

            call_log.borrow_mut().push(format!("scripts.{name}"));

            let arg_literal = serde_json::to_string(&arg_json).map_err(|e| {
                JsNativeError::error().with_message(format!("serialize script args: {e}"))
            })?;

            // Execute script inside an async IIFE receiving `args`; supports both
            // `async function run(args) { ... }` and direct body returning a value.
            let wrapped = format!(
                "(async (args) => {{\n{code}\nif (typeof run === 'function') {{ return await run(args); }}\n}})({arg_literal})"
            );
            ctx.eval(Source::from_bytes(wrapped.as_bytes()))
        })
    }
}

pub fn validate_script_inputs(
    script_name: &str,
    inputs: &BTreeMap<String, InputParamSpec>,
    args: &Value,
) -> Result<(), String> {
    if inputs.is_empty() {
        return Ok(());
    }
    let obj = args.as_object().ok_or_else(|| {
        format!(
            "scripts.{script_name}: expected an arguments object, got {}",
            json_type_name(args)
        )
    })?;

    for (param, spec) in inputs {
        let val = obj.get(param);
        if val.is_none_or(Value::is_null) {
            if spec.required {
                return Err(format!(
                    "scripts.{script_name}: missing required input '{param}' (expected {})",
                    spec.param_type
                ));
            }
            continue;
        }
        let Some(present) = val else {
            continue;
        };
        if !matches_param_type(&spec.param_type, present) {
            return Err(format!(
                "scripts.{script_name}: input '{param}' expected {}, got {}",
                spec.param_type,
                json_type_name(present)
            ));
        }
    }
    Ok(())
}

fn matches_param_type(expected: &str, value: &Value) -> bool {
    match expected.trim().to_ascii_lowercase().as_str() {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" | "int" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" | "bool" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "any" | "" => true,
        _ => true,
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

pub struct ToolweirBindingConfig {
    pub promotion: Arc<Promoter>,
    pub store: Arc<Store>,
    pub upstream: Arc<dyn UpstreamCaller>,
    pub tools: Arc<Vec<UpstreamTool>>,
    pub scrubber: SecretScrubber,
    pub gate: Arc<dyn ApprovalGate>,
    pub call_log: Rc<RefCell<Vec<String>>>,
}

pub fn register_toolweir_bindings(ctx: &mut Context, cfg: ToolweirBindingConfig) -> JsResult<()> {
    let ToolweirBindingConfig {
        promotion,
        store,
        upstream,
        tools,
        scrubber,
        gate,
        call_log,
    } = cfg;
    // SAFETY: captured Rust Arcs and Rc hold no Boa GC-traceable values.
    let propose_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let spec_json = js_to_json_or_empty_obj(args.get_or_undefined(0), ctx)?;
            let proposal = parse_proposal_json(&spec_json).map_err(|msg| {
                JsNativeError::typ()
                    .with_message(format!("invalid toolweir.propose payload: {msg}"))
            })?;

            call_log
                .borrow_mut()
                .push(format!("toolweir.propose({})", proposal.name));

            let (promise, resolvers) = JsPromise::new_pending(ctx);
            let promo = Arc::clone(&promotion);
            let approval_gate = Arc::clone(&gate);

            ctx.enqueue_job(
                NativeAsyncJob::new(async move |ctx_cell| {
                    let result = promo
                        .submit(proposal, approval_gate.as_ref())
                        .await
                        .map(|res| serde_json::to_value(&res).unwrap_or(Value::Null))
                        .map_err(|err| err.to_string());
                    let mut ctx_ref = ctx_cell.borrow_mut();
                    settle_js_result(&resolvers, result, &mut ctx_ref)?;
                    Ok(JsValue::undefined())
                })
                .into(),
            );

            Ok(promise.into())
        })
    };

    let search_store = Arc::clone(&store);
    // SAFETY: captured Rust Arc holds no Boa GC-traceable values.
    let search_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let query = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let limit = args
                .get_or_undefined(1)
                .as_number()
                .map(|n| n.max(1.0) as usize)
                .unwrap_or(10);
            let hits = search_store
                .search(&query, limit)
                .map_err(|e| JsNativeError::error().with_message(format!("search failed: {e}")))?;
            let json = serde_json::to_value(&hits).unwrap_or(Value::Array(Vec::new()));
            JsValue::from_json(&json, ctx)
        })
    };

    // SAFETY: captured Rust Arc holds no Boa GC-traceable values.
    let status_fn = unsafe {
        NativeFunction::from_closure(move |_this, _args, ctx| {
            let (promise, resolvers) = JsPromise::new_pending(ctx);
            let caller = Arc::clone(&upstream);
            ctx.enqueue_job(
                NativeAsyncJob::new(async move |ctx_cell| {
                    let map = caller.statuses().await;
                    let mut servers = serde_json::Map::new();
                    for (name, st) in map {
                        let label = match st {
                            ServerStatus::Connected => "connected".to_owned(),
                            ServerStatus::Lazy => "lazy".to_owned(),
                            ServerStatus::Degraded(err) => format!("degraded: {err}"),
                        };
                        servers.insert(name.to_string(), Value::String(label));
                    }
                    let payload = serde_json::json!({ "servers": servers });
                    let mut ctx_ref = ctx_cell.borrow_mut();
                    settle_js_result(&resolvers, Ok(payload), &mut ctx_ref)?;
                    Ok(JsValue::undefined())
                })
                .into(),
            );
            Ok(promise.into())
        })
    };

    let sleep_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| {
        let ms = args
            .get_or_undefined(0)
            .as_number()
            .unwrap_or(0.0)
            .clamp(0.0, 30_000.0) as u64;
        let (promise, resolvers) = JsPromise::new_pending(ctx);
        ctx.enqueue_job(
            NativeAsyncJob::new(async move |ctx_cell| {
                if ms > 0 {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                let mut ctx_ref = ctx_cell.borrow_mut();
                resolvers.resolve.call(
                    &JsValue::undefined(),
                    &[JsValue::undefined()],
                    &mut ctx_ref,
                )?;
                Ok(JsValue::undefined())
            })
            .into(),
        );
        Ok(promise.into())
    });

    let describe_store = Arc::clone(&store);
    // SAFETY: captured Rust Arcs hold no Boa GC-traceable values.
    let describe_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let full = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let Some((srv, tool_name)) = full.split_once('.') else {
                return Err(JsNativeError::typ()
                    .with_message("toolweir.describe expects '<server>.<tool>'")
                    .into());
            };
            if let Some(found) = tools
                .iter()
                .find(|t| t.server.as_str() == srv && t.name == tool_name)
            {
                let json = serde_json::json!({
                    "server": found.server.as_str(),
                    "name": found.name,
                    "description": found.description,
                    "input_schema": found.input_schema,
                });
                return JsValue::from_json(&json, ctx);
            }
            match describe_store.describe_tool(srv, tool_name) {
                Ok(Some(rec)) => {
                    let json = serde_json::to_value(&rec).unwrap_or(Value::Null);
                    JsValue::from_json(&json, ctx)
                }
                Ok(None) => Ok(JsValue::null()),
                Err(e) => Err(JsNativeError::error()
                    .with_message(format!("describe failed: {e}"))
                    .into()),
            }
        })
    };

    let kv_obj = build_kv_object(ctx, store, scrubber);

    let toolweir_obj = ObjectInitializer::new(ctx)
        .function(propose_fn, js_string!("propose"), 1)
        .function(search_fn, js_string!("search"), 2)
        .function(describe_fn, js_string!("describe"), 1)
        .function(status_fn, js_string!("status"), 0)
        .function(sleep_fn, js_string!("sleep"), 1)
        .property(js_string!("kv"), kv_obj, Attribute::READONLY)
        .build();

    ctx.register_global_property(js_string!("toolweir"), toolweir_obj, Attribute::READONLY)
}

fn build_kv_object(
    ctx: &mut Context,
    store: Arc<Store>,
    scrubber: SecretScrubber,
) -> boa_engine::JsObject {
    let get_store = Arc::clone(&store);
    // SAFETY: captured Rust Arc holds no Boa GC-traceable values.
    let get_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let key = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let val = get_store
                .kv_get(&key)
                .map_err(|e| JsNativeError::error().with_message(format!("kv.get failed: {e}")))?;
            match val {
                Some(v) => JsValue::from_json(&v, ctx),
                None => Ok(JsValue::null()),
            }
        })
    };

    let set_store = Arc::clone(&store);
    // SAFETY: captured Rust Arc + SecretScrubber hold no Boa GC-traceable values.
    let set_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let key = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            if key.is_empty() || key.len() > 256 {
                return Err(JsNativeError::typ()
                    .with_message("kv.set key must be 1..=256 bytes")
                    .into());
            }
            let val = args
                .get_or_undefined(1)
                .to_json(ctx)?
                .unwrap_or(Value::Null);
            let scrubbed = scrubber.scrub_json(&val);
            let serialized_len = serde_json::to_vec(&scrubbed).map(|v| v.len()).unwrap_or(0);
            if serialized_len > 65_536 {
                return Err(JsNativeError::range()
                    .with_message("kv.set value exceeds 65536 bytes")
                    .into());
            }
            let ttl_secs = args
                .get_or_undefined(2)
                .as_number()
                .filter(|n| *n > 0.0)
                .map(|n| n as u64);
            set_store
                .kv_set(&key, &scrubbed, ttl_secs)
                .map_err(|e| JsNativeError::error().with_message(format!("kv.set failed: {e}")))?;
            Ok(JsValue::from(true))
        })
    };

    let del_store = Arc::clone(&store);
    // SAFETY: captured Rust Arc holds no Boa GC-traceable values.
    let del_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let key = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let removed = del_store.kv_delete(&key).map_err(|e| {
                JsNativeError::error().with_message(format!("kv.delete failed: {e}"))
            })?;
            Ok(JsValue::from(removed))
        })
    };

    let list_store = store;
    // SAFETY: captured Rust Arc holds no Boa GC-traceable values.
    let list_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let prefix_val = args.get_or_undefined(0);
            let prefix = if prefix_val.is_undefined() || prefix_val.is_null() {
                None
            } else {
                Some(prefix_val.to_string(ctx)?.to_std_string_escaped())
            };
            let limit = args
                .get_or_undefined(1)
                .as_number()
                .map(|n| n.max(1.0) as usize)
                .unwrap_or(100);
            let keys = list_store
                .kv_list(prefix.as_deref(), limit)
                .map_err(|e| JsNativeError::error().with_message(format!("kv.list failed: {e}")))?;
            let json = serde_json::to_value(&keys).unwrap_or(Value::Array(Vec::new()));
            JsValue::from_json(&json, ctx)
        })
    };

    ObjectInitializer::new(ctx)
        .function(get_fn, js_string!("get"), 1)
        .function(set_fn, js_string!("set"), 3)
        .function(del_fn, js_string!("delete"), 1)
        .function(list_fn, js_string!("list"), 2)
        .build()
}

pub fn register_web_helpers(ctx: &mut Context) -> JsResult<()> {
    let btoa_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| {
        let input = args
            .get_or_undefined(0)
            .to_string(ctx)?
            .to_std_string_escaped();
        Ok(JsValue::from(JsString::from(base64_encode(
            input.as_bytes(),
        ))))
    });
    let atob_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| {
        let input = args
            .get_or_undefined(0)
            .to_string(ctx)?
            .to_std_string_escaped();
        let bytes = base64_decode(&input).map_err(|msg| JsNativeError::typ().with_message(msg))?;
        let text = String::from_utf8(bytes)
            .map_err(|e| JsNativeError::typ().with_message(format!("invalid UTF-8: {e}")))?;
        Ok(JsValue::from(JsString::from(text)))
    });

    ctx.register_global_builtin_callable(js_string!("btoa"), 1, btoa_fn)?;
    ctx.register_global_builtin_callable(js_string!("atob"), 1, atob_fn)?;
    Ok(())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !cleaned.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                continue;
            }
            vals[idx] = match b {
                b'A'..=b'Z' => (b - b'A') as u32,
                b'a'..=b'z' => (b - b'a' + 26) as u32,
                b'0'..=b'9' => (b - b'0' + 52) as u32,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(format!("invalid base64 byte: {}", b as char)),
            };
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn js_to_json_or_empty_obj(val: &JsValue, ctx: &mut Context) -> JsResult<Value> {
    if val.is_undefined() || val.is_null() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    Ok(val.to_json(ctx)?.unwrap_or(Value::Null))
}

fn parse_proposal_json(spec: &Value) -> Result<Proposal, String> {
    let obj = spec
        .as_object()
        .ok_or_else(|| "expected an object argument".to_owned())?;

    let name_raw = required_str(obj, "name")?;
    let name = AssetName::parse(name_raw).map_err(|e| e.to_string())?;
    let description = required_str(obj, "description")?.to_owned();
    let kind = parse_proposal_kind(obj)?;
    let inputs = parse_proposal_inputs(obj)?;
    let requires_mcp = parse_requires_mcp(obj)?;

    Ok(Proposal {
        name,
        description,
        inputs,
        requires_mcp,
        kind,
    })
}

fn required_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
) -> Result<&'a str, String> {
    obj.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field '{field}'"))
}

fn parse_proposal_kind(obj: &serde_json::Map<String, Value>) -> Result<ProposalKind, String> {
    let kind_str = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string field 'kind' (script | skill | both)".to_owned())?;

    match kind_str {
        "script" => Ok(ProposalKind::Script {
            code: required_str(obj, "code")
                .map_err(|_| "kind 'script' requires string field 'code'".to_owned())?
                .to_owned(),
        }),
        "skill" => Ok(ProposalKind::Skill {
            instructions: required_str(obj, "instructions")
                .map_err(|_| "kind 'skill' requires string field 'instructions'".to_owned())?
                .to_owned(),
        }),
        "both" => Ok(ProposalKind::Both {
            code: required_str(obj, "code")
                .map_err(|_| "kind 'both' requires string field 'code'".to_owned())?
                .to_owned(),
            instructions: required_str(obj, "instructions")
                .map_err(|_| "kind 'both' requires string field 'instructions'".to_owned())?
                .to_owned(),
        }),
        other => Err(format!(
            "invalid kind {other:?}; expected 'script', 'skill', or 'both'"
        )),
    }
}

fn parse_proposal_inputs(
    obj: &serde_json::Map<String, Value>,
) -> Result<BTreeMap<String, InputParamSpec>, String> {
    match obj.get("inputs") {
        Some(v) => {
            serde_json::from_value(v.clone()).map_err(|e| format!("invalid 'inputs' schema: {e}"))
        }
        None => Ok(BTreeMap::new()),
    }
}

fn parse_requires_mcp(obj: &serde_json::Map<String, Value>) -> Result<Vec<ServerName>, String> {
    let Some(raw) = obj.get("requires_mcp") else {
        return Ok(Vec::new());
    };
    let Some(items) = raw.as_array() else {
        return Err("requires_mcp must be an array of server names".to_owned());
    };
    items
        .iter()
        .map(|item| {
            let s = item
                .as_str()
                .ok_or_else(|| "requires_mcp entries must be strings".to_owned())?;
            ServerName::parse(s).map_err(|e| e.to_string())
        })
        .collect()
}
