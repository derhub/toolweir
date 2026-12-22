use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use boa_engine::job::NativeAsyncJob;
use boa_engine::object::builtins::JsPromise;
use boa_engine::object::{FunctionObjectBuilder, ObjectInitializer};
use boa_engine::property::Attribute;
use boa_engine::{
    Context, JsArgs, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction,
    Source, js_string,
};
use serde_json::Value;

use super::guard::{CallGuard, UpstreamOp};
use crate::config::SecretScrubber;
use crate::promotion::{ApprovalGate, Promoter, Proposal, ProposalKind};
use crate::store::{InputParamSpec, ScriptAsset, Store};
use crate::types::{AssetName, ServerName};
use crate::upstream::{ServerStatus, UpstreamCaller, UpstreamTool};
use crate::validate::run_entry_body;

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
    // A value with no JSON form (cyclic, BigInt) is not an error: it falls back to the
    // JavaScript string conversion below.
    if val.is_object()
        && let Ok(Some(json)) = val.to_json(ctx)
        && let Ok(text) = serde_json::to_string(&json)
    {
        return Ok(text);
    }
    Ok(val.to_string(ctx)?.to_std_string_escaped())
}

pub struct McpBindingConfig {
    pub(crate) guard: Arc<CallGuard>,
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
        let guard = Arc::clone(&cfg.guard);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, _args, ctx| {
                Ok(enqueue_call(
                    &guard,
                    &call_log,
                    &srv,
                    UpstreamOp::ListResources,
                    ctx,
                ))
            })
        }
    };

    let read_fn = {
        let srv = server.clone();
        let guard = Arc::clone(&cfg.guard);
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
                let op = UpstreamOp::ReadResource { uri };
                Ok(enqueue_call(&guard, &call_log, &srv, op, ctx))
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
        let guard = Arc::clone(&cfg.guard);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, _args, ctx| {
                Ok(enqueue_call(
                    &guard,
                    &call_log,
                    &srv,
                    UpstreamOp::ListPrompts,
                    ctx,
                ))
            })
        }
    };

    let get_fn = {
        let srv = server.clone();
        let guard = Arc::clone(&cfg.guard);
        let call_log = Rc::clone(&cfg.call_log);
        // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
        unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                let name = args
                    .get_or_undefined(0)
                    .to_string(ctx)?
                    .to_std_string_escaped();
                if name.trim().is_empty() {
                    return Err(JsNativeError::typ()
                        .with_message(
                            "mcp.<server>.$prompts.get(name, args?) requires a prompt name",
                        )
                        .into());
                }
                let op = UpstreamOp::GetPrompt {
                    name,
                    args: js_to_json_or_empty_obj(args.get_or_undefined(1), ctx)?,
                };
                Ok(enqueue_call(&guard, &call_log, &srv, op, ctx))
            })
        }
    };

    ObjectInitializer::new(ctx)
        .function(list_fn, js_string!("list"), 0)
        .function(get_fn, js_string!("get"), 2)
        .build()
}

fn build_mcp_tool_fn(
    server: ServerName,
    tool_name: String,
    cfg: &McpBindingConfig,
) -> NativeFunction {
    let guard = Arc::clone(&cfg.guard);
    let call_log = Rc::clone(&cfg.call_log);

    // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
    unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let op = UpstreamOp::CallTool {
                tool: tool_name.clone(),
                args: js_to_json_or_empty_obj(args.get_or_undefined(0), ctx)?,
            };
            Ok(enqueue_call(&guard, &call_log, &server, op, ctx))
        })
    }
}

/// Logs the call and returns a promise settled by the guarded upstream request.
fn enqueue_call(
    guard: &Arc<CallGuard>,
    call_log: &RefCell<Vec<String>>,
    server: &ServerName,
    op: UpstreamOp,
    ctx: &mut Context,
) -> JsValue {
    call_log
        .borrow_mut()
        .push(format!("mcp.{server}.{}", op.label()));
    let (promise, resolvers) = JsPromise::new_pending(ctx);
    let guard = Arc::clone(guard);
    let server = server.clone();
    ctx.enqueue_job(
        NativeAsyncJob::new(async move |ctx_cell| {
            let result = guard.call(&server, op).await;
            let mut ctx_ref = ctx_cell.borrow_mut();
            settle_js_result(&resolvers, result, &mut ctx_ref)?;
            Ok(JsValue::undefined())
        })
        .into(),
    );
    promise.into()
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
    let wrap = ctx.eval(Source::from_bytes(SCRIPT_WRAPPER))?;
    let wrap = wrap
        .as_callable()
        .ok_or_else(|| JsNativeError::typ().with_message("script wrapper is not callable"))?;

    let mut bindings = Vec::with_capacity(active_scripts.len());
    for script in active_scripts {
        let name = JsString::from(script.manifest.name.as_str());
        let func = match compile_script_body(&script.code, ctx) {
            Ok(body) => {
                let enter = build_script_fn(script, available_servers, Rc::clone(&call_log), None)
                    .to_js_function(ctx.realm());
                wrap.call(
                    &JsValue::undefined(),
                    &[enter.into(), body.into(), name.clone().into()],
                    ctx,
                )?
            }
            // A script that does not compile keeps failing only when called.
            Err(err) => {
                let deferred = Some(err.to_string());
                FunctionObjectBuilder::new(
                    ctx.realm(),
                    build_script_fn(script, available_servers, Rc::clone(&call_log), deferred),
                )
                .name(name.clone())
                .length(1)
                .build()
                .into()
            }
        };
        bindings.push((name, func));
    }

    let mut scripts_init = ObjectInitializer::new(ctx);
    for (name, func) in bindings {
        scripts_init.property(name, func, Attribute::WRITABLE | Attribute::CONFIGURABLE);
    }
    let scripts_obj = scripts_init.build();
    ctx.register_global_property(js_string!("scripts"), scripts_obj, Attribute::READONLY)
}

/// Builds `scripts.<name>` as a JS function so the script body runs in the
/// caller's frame, under the caller's evaluation budget. A native function
/// would run it in a nested, unbudgeted VM loop that the timeout cannot stop.
const SCRIPT_WRAPPER: &str = r#"(enter, body, name) => {
    const call = function (args) { return body(enter(args)); };
    Object.defineProperty(call, "name", { value: name });
    return call;
}"#;

/// Compiles a script into `async function (args)` through the `AsyncFunction`
/// constructor, which parses the code as a function body on its own, so it
/// cannot close the function and run at registration.
fn compile_script_body(code: &str, ctx: &mut Context) -> JsResult<JsObject> {
    let body = run_entry_body(code);
    let ctor = ctx
        .intrinsics()
        .constructors()
        .async_function()
        .constructor();
    ctor.construct(
        &[js_string!("args").into(), JsString::from(body).into()],
        None,
        ctx,
    )
}

/// Native half of `scripts.<name>`: checks servers and inputs, records the
/// call, and returns the validated arguments for the compiled body. With
/// `compile_error` it throws that error instead, so a script that did not
/// compile fails at call time without any of its code being evaluated.
fn build_script_fn(
    script: &ScriptAsset,
    available_servers: &BTreeSet<ServerName>,
    call_log: Rc<RefCell<Vec<String>>>,
    compile_error: Option<String>,
) -> NativeFunction {
    let name = script.manifest.name.clone();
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

            match &compile_error {
                None => JsValue::from_json(&arg_json, ctx),
                Some(err) => Err(JsNativeError::syntax()
                    .with_message(format!("scripts.{name} does not compile: {err}"))
                    .into()),
            }
        })
    }
}

/// Reads the `kv.set` TTL argument: a positive number of seconds, or none for no expiry.
fn kv_ttl_secs(arg: &JsValue) -> JsResult<Option<u64>> {
    const MAX_TTL_SECS: u64 = i64::MAX as u64;
    let Some(secs) = arg.as_number().filter(|n| *n > 0.0) else {
        return Ok(None);
    };
    // `i64::MAX as f64` rounds up to 2^63, so `>=` rejects everything past i64::MAX.
    if secs >= MAX_TTL_SECS as f64 {
        return Err(JsNativeError::range()
            .with_message(format!("kv.set ttl_secs must be at most {MAX_TTL_SECS}"))
            .into());
    }
    Ok(Some(secs as u64))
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
                        .map_err(|err| err.to_string())
                        .and_then(|res| serde_json::to_value(&res).map_err(|err| err.to_string()));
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
            let json = serde_json::to_value(&hits)
                .map_err(|e| JsNativeError::error().with_message(format!("search failed: {e}")))?;
            JsValue::from_json(&json, ctx)
        })
    };

    let status_scrubber = scrubber.clone();
    // SAFETY: captured Rust Arc holds no Boa GC-traceable values.
    let status_fn = unsafe {
        NativeFunction::from_closure(move |_this, _args, ctx| {
            let (promise, resolvers) = JsPromise::new_pending(ctx);
            let caller = Arc::clone(&upstream);
            let scrubber = status_scrubber.clone();
            ctx.enqueue_job(
                NativeAsyncJob::new(async move |ctx_cell| {
                    let map = caller.statuses().await;
                    // The reason is upstream text the script could transform before returning.
                    let scrubber = scrubber.with_extra(caller.secrets());
                    let mut servers = serde_json::Map::new();
                    for (name, st) in map {
                        let label = match st {
                            ServerStatus::Connected => "connected".to_owned(),
                            ServerStatus::Lazy => "lazy".to_owned(),
                            ServerStatus::Degraded(err) => {
                                format!("degraded: {}", scrubber.scrub_str(&err))
                            }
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
                    let json = serde_json::to_value(&rec).map_err(|e| {
                        JsNativeError::error().with_message(format!("describe failed: {e}"))
                    })?;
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
            // The compact JSON of a `Value` cannot fail.
            let serialized_len = scrubbed.to_string().len();
            if serialized_len > 65_536 {
                return Err(JsNativeError::range()
                    .with_message("kv.set value exceeds 65536 bytes")
                    .into());
            }
            let ttl_secs = kv_ttl_secs(args.get_or_undefined(2))?;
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
            let json = serde_json::to_value(&keys)
                .map_err(|e| JsNativeError::error().with_message(format!("kv.list failed: {e}")))?;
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

fn base64_value(b: u8) -> Result<u32, String> {
    Ok(match b {
        b'A'..=b'Z' => (b - b'A') as u32,
        b'a'..=b'z' => (b - b'a' + 26) as u32,
        b'0'..=b'9' => (b - b'0' + 52) as u32,
        b'+' => 62,
        b'/' => 63,
        _ => return Err(format!("invalid base64 byte: {}", b as char)),
    })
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
            vals[idx] = base64_value(b)?;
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
