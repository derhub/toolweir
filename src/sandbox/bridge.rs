use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;

use boa_engine::job::NativeAsyncJob;
use boa_engine::object::ObjectInitializer;
use boa_engine::object::builtins::JsPromise;
use boa_engine::property::Attribute;
use boa_engine::{
    Context, JsArgs, JsError, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source,
    js_string,
};
use serde_json::Value;

use crate::config::SecretScrubber;
use crate::promotion::{ApprovalGate, PromotionService, Proposal, ProposalKind};
use crate::store::{InputParamSpec, ScriptAsset};
use crate::types::{AssetName, ServerName};
use crate::upstream::{UpstreamCaller, UpstreamTool};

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

pub fn register_mcp_bindings(
    ctx: &mut Context,
    tools: &[UpstreamTool],
    upstream: Arc<dyn UpstreamCaller>,
    scrubber: SecretScrubber,
    call_log: Rc<RefCell<Vec<String>>>,
) -> JsResult<()> {
    let mut by_server: BTreeMap<ServerName, Vec<&UpstreamTool>> = BTreeMap::new();
    for tool in tools {
        by_server.entry(tool.server.clone()).or_default().push(tool);
    }

    let mut root_init = ObjectInitializer::new(ctx);
    for (server, server_tools) in by_server {
        let mut server_init = ObjectInitializer::new(root_init.context());
        for tool in server_tools {
            let server_clone = server.clone();
            let tool_name = tool.name.clone();
            let upstream_clone = Arc::clone(&upstream);
            let scrubber_clone = scrubber.clone();
            let call_log_clone = Rc::clone(&call_log);

            // SAFETY: captured Rust Arc/Rc/String hold no Boa GC-traceable values.
            let func = unsafe {
                NativeFunction::from_closure(move |_this, args, ctx| {
                    let arg_val = args.get_or_undefined(0);
                    let json_args = js_to_json_or_empty_obj(arg_val, ctx)?;

                    let (promise, resolvers) = JsPromise::new_pending(ctx);
                    let srv = server_clone.clone();
                    let tname = tool_name.clone();
                    let caller = Arc::clone(&upstream_clone);
                    let scrub = scrubber_clone.clone();
                    call_log_clone
                        .borrow_mut()
                        .push(format!("mcp.{srv}.{tname}"));

                    ctx.enqueue_job(
                        NativeAsyncJob::new(async move |ctx_cell| {
                            let outcome = caller.call_tool(&srv, &tname, json_args).await;
                            let mut ctx_ref = ctx_cell.borrow_mut();
                            match outcome {
                                Ok(val) => {
                                    let scrubbed = scrub.scrub_json(&val);
                                    let js_val = JsValue::from_json(&scrubbed, &mut ctx_ref)?;
                                    resolvers.resolve.call(
                                        &JsValue::undefined(),
                                        &[js_val],
                                        &mut ctx_ref,
                                    )?;
                                }
                                Err(err) => {
                                    let scrubbed_msg = scrub.scrub_str(&err.to_string());
                                    let js_err = JsError::from_opaque(JsValue::from(
                                        JsString::from(scrubbed_msg),
                                    ))
                                    .into_opaque(&mut ctx_ref)?;
                                    resolvers.reject.call(
                                        &JsValue::undefined(),
                                        &[js_err],
                                        &mut ctx_ref,
                                    )?;
                                }
                            }
                            Ok(JsValue::undefined())
                        })
                        .into(),
                    );

                    Ok(promise.into())
                })
            };

            server_init.function(func, JsString::from(tool.name.as_str()), 1);
        }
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

pub fn register_script_bindings(
    ctx: &mut Context,
    active_scripts: &[ScriptAsset],
    available_servers: &BTreeSet<ServerName>,
    call_log: Rc<RefCell<Vec<String>>>,
) -> JsResult<()> {
    let mut scripts_init = ObjectInitializer::new(ctx);

    for script in active_scripts {
        let name = script.manifest.name.clone();
        let code = script.code.clone();
        let missing: Vec<String> = script
            .manifest
            .requires_mcp
            .iter()
            .filter(|s| !available_servers.contains(*s))
            .map(|s| s.to_string())
            .collect();
        let call_log_clone = Rc::clone(&call_log);

        // SAFETY: captured Rust Strings and Rc<RefCell<Vec<String>>> hold no Boa GC-traceable values.
        let func = unsafe {
            NativeFunction::from_closure(move |_this, args, ctx| {
                if !missing.is_empty() {
                    return Err(JsNativeError::error()
                        .with_message(format!(
                            "scripts.{name} requires unavailable MCP server(s): {}",
                            missing.join(", ")
                        ))
                        .into());
                }

                call_log_clone.borrow_mut().push(format!("scripts.{name}"));

                let arg_json = js_to_json_or_empty_obj(args.get_or_undefined(0), ctx)?;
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
        };

        scripts_init.function(func, JsString::from(script.manifest.name.as_str()), 1);
    }

    let scripts_obj = scripts_init.build();
    ctx.register_global_property(js_string!("scripts"), scripts_obj, Attribute::READONLY)
}

pub fn register_toolweir_bindings(
    ctx: &mut Context,
    promotion: Arc<PromotionService>,
    gate: Arc<dyn ApprovalGate>,
    call_log: Rc<RefCell<Vec<String>>>,
) -> JsResult<()> {
    // SAFETY: captured Rust Arcs and Rc hold no Boa GC-traceable values.
    let propose_fn = unsafe {
        NativeFunction::from_closure(move |_this, args, ctx| {
            let spec_val = args.get_or_undefined(0);
            let spec_json = js_to_json_or_empty_obj(spec_val, ctx)?;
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
                    let outcome = promo.submit(proposal, approval_gate.as_ref()).await;
                    let mut ctx_ref = ctx_cell.borrow_mut();
                    match outcome {
                        Ok(res) => {
                            let json = serde_json::to_value(&res).unwrap_or(Value::Null);
                            let js_val = JsValue::from_json(&json, &mut ctx_ref)?;
                            resolvers.resolve.call(
                                &JsValue::undefined(),
                                &[js_val],
                                &mut ctx_ref,
                            )?;
                        }
                        Err(err) => {
                            let js_err = JsError::from_opaque(JsValue::from(JsString::from(
                                err.to_string(),
                            )))
                            .into_opaque(&mut ctx_ref)?;
                            resolvers.reject.call(
                                &JsValue::undefined(),
                                &[js_err],
                                &mut ctx_ref,
                            )?;
                        }
                    }
                    Ok(JsValue::undefined())
                })
                .into(),
            );

            Ok(promise.into())
        })
    };

    let toolweir_obj = ObjectInitializer::new(ctx)
        .function(propose_fn, js_string!("propose"), 1)
        .build();

    ctx.register_global_property(js_string!("toolweir"), toolweir_obj, Attribute::READONLY)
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

    let name_raw = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string field 'name'".to_owned())?;
    let name = AssetName::parse(name_raw).map_err(|e| e.to_string())?;

    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string field 'description'".to_owned())?
        .to_owned();

    let kind_str = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string field 'kind' (script | skill | both)".to_owned())?;

    let kind = match kind_str {
        "script" => {
            let code = obj
                .get("code")
                .and_then(Value::as_str)
                .ok_or_else(|| "kind 'script' requires string field 'code'".to_owned())?
                .to_owned();
            ProposalKind::Script { code }
        }
        "skill" => {
            let instructions = obj
                .get("instructions")
                .and_then(Value::as_str)
                .ok_or_else(|| "kind 'skill' requires string field 'instructions'".to_owned())?
                .to_owned();
            ProposalKind::Skill { instructions }
        }
        "both" => {
            let code = obj
                .get("code")
                .and_then(Value::as_str)
                .ok_or_else(|| "kind 'both' requires string field 'code'".to_owned())?
                .to_owned();
            let instructions = obj
                .get("instructions")
                .and_then(Value::as_str)
                .ok_or_else(|| "kind 'both' requires string field 'instructions'".to_owned())?
                .to_owned();
            ProposalKind::Both { code, instructions }
        }
        other => {
            return Err(format!(
                "invalid kind {other:?}; expected 'script', 'skill', or 'both'"
            ));
        }
    };

    let inputs: BTreeMap<String, InputParamSpec> = match obj.get("inputs") {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| format!("invalid 'inputs' schema: {e}"))?,
        None => BTreeMap::new(),
    };

    let requires_mcp: Vec<ServerName> = match obj.get("requires_mcp") {
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| "requires_mcp entries must be strings".to_owned())?;
                out.push(ServerName::parse(s).map_err(|e| e.to_string())?);
            }
            out
        }
        None => Vec::new(),
        Some(_) => return Err("requires_mcp must be an array of server names".to_owned()),
    };

    Ok(Proposal {
        name,
        description,
        inputs,
        requires_mcp,
        kind,
    })
}
