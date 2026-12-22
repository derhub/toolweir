#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::FixedGate;
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::auth::{StoredOAuthToken, save_token};
use toolweir::config::{
    CircuitBreakerConfig, OAuthConfig, RetryPolicy, SandboxLimits, SecretScrubber, ToolFilter,
    UpstreamServerConfig, UpstreamTransport,
};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::{ExecutionPolicies, Sandbox, ServerCallPolicy};
use toolweir::server::ToolweirServer;
use toolweir::server::http::serve_http;
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{
    CircuitBreaker, RateLimiter, ResilientUpstreamConnector, RmcpUpstreamPool, ServerStatus,
    UpstreamCaller, UpstreamError, UpstreamTool, filter_tools, format_compact_signature,
};

const MINI_MCP_PY: &str = r#"import json, os, sys

def append(env_key, line):
    path = os.environ.get(env_key)
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")

append("SPAWN_LOG", str(os.getpid()))
exit_marker = os.environ.get("EXIT_FIRST_SPAWN")
if exit_marker and not os.path.exists(exit_marker):
    open(exit_marker, "w").close()
    sys.exit(0)
crash_after_first = os.environ.get("CRASH_AFTER_FIRST_CALL") == "1"
calls = 0
reads = 0

def send(resp):
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mini", "version": "0.1.0"}}})
    elif method.startswith("notifications/"):
        continue
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": n, "description": n, "inputSchema": {"type": "object", "properties": {}}}
            for n in ("ping", "fail", "crash_once")]}})
    elif method == "tools/call":
        calls += 1
        name = msg["params"]["name"]
        append("CALL_LOG", name)
        if name == "hang":
            continue
        if name == "crash_once":
            marker = os.environ["CRASH_MARKER"]
            if not os.path.exists(marker):
                open(marker, "w").close()
                sys.exit(0)
        if name == "fail":
            result = {"content": [{"type": "text", "text": "boom"}], "isError": True}
        else:
            result = {"content": [{"type": "text", "text": json.dumps({"pid": os.getpid()})}]}
        send({"jsonrpc": "2.0", "id": mid, "result": result})
        if crash_after_first and calls == 1 and not os.path.exists(os.environ["CRASH_MARKER"]):
            open(os.environ["CRASH_MARKER"], "w").close()
            sys.exit(0)
    elif method == "resources/read":
        reads += 1
        append("CALL_LOG", "resources/read")
        if reads > 1:
            send({"jsonrpc": "2.0", "id": mid, "result": {"contents": []}})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}})
"#;

fn stdio_cfg(script: &Path, env: BTreeMap<String, String>, lazy: bool) -> UpstreamServerConfig {
    UpstreamServerConfig {
        transport: UpstreamTransport::Stdio {
            command: "python3".to_owned(),
            args: vec![script.to_str().unwrap().to_owned()],
            env,
        },
        retry: RetryPolicy::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        tool_filter: ToolFilter::default(),
        required: false,
        lazy,
        oauth: None,
        max_calls_per_minute: 0,
    }
}

fn mini_server(dir: &Path) -> (std::path::PathBuf, BTreeMap<String, String>) {
    let script = dir.join("mini_mcp.py");
    fs::write(&script, MINI_MCP_PY).expect("write py");
    let env = BTreeMap::from([
        (
            "SPAWN_LOG".to_owned(),
            dir.join("spawn.log").to_str().unwrap().to_owned(),
        ),
        (
            "CALL_LOG".to_owned(),
            dir.join("call.log").to_str().unwrap().to_owned(),
        ),
        (
            "CRASH_MARKER".to_owned(),
            dir.join("crashed").to_str().unwrap().to_owned(),
        ),
    ]);
    (script, env)
}

fn log_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

#[derive(Default)]
struct CountingGate {
    prompts: AtomicUsize,
}

#[async_trait]
impl ApprovalGate for CountingGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Deferred)
    }

    async fn confirm_tool_call(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: &Value,
    ) -> Result<ApprovalDecision, PromotionError> {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        Ok(ApprovalDecision::Approved)
    }
}

struct FlakyUpstream {
    fail_times: usize,
    attempts: AtomicUsize,
}

#[async_trait]
impl UpstreamCaller for FlakyUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![tool("flaky", "ping")])
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if attempt <= self.fail_times {
            return Err(UpstreamError::Connect {
                server: server.clone(),
                reason: format!("transient 503 on attempt {attempt}"),
            });
        }
        Ok(json!({ "attempt": attempt }))
    }
}

fn tool(server: &str, name: &str) -> UpstreamTool {
    UpstreamTool {
        server: ServerName::parse(server).unwrap(),
        name: name.to_owned(),
        description: String::new(),
        input_schema: json!({ "type": "object" }),
    }
}

fn sandbox_for(paths: &AppPaths, upstream: Arc<dyn UpstreamCaller>) -> Sandbox {
    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    Sandbox::new(
        paths.clone(),
        SandboxLimits::default(),
        SecretScrubber::default(),
        store,
        upstream,
        promoter,
    )
}

fn temp_paths(dir: &Path) -> AppPaths {
    let paths = AppPaths::from_root(dir);
    paths.ensure_dirs().expect("dirs");
    paths
}

fn one_server_policies(server: &str, policy: ServerCallPolicy) -> ExecutionPolicies {
    ExecutionPolicies {
        servers: BTreeMap::from([(ServerName::parse(server).unwrap(), policy)]),
        ..ExecutionPolicies::default()
    }
}

#[tokio::test]
async fn transport_failure_mid_call_is_not_resent_and_next_call_reconnects() {
    let dir = tempdir().expect("tempdir");
    let (script, env) = mini_server(dir.path());
    let srv = ServerName::parse("mini").unwrap();
    let servers = BTreeMap::from([(srv.clone(), stdio_cfg(&script, env, false))]);
    let pool = RmcpUpstreamPool::connect_resilient(&servers, None)
        .await
        .expect("connect");

    let err = pool
        .call_tool(&srv, "crash_once", json!({}))
        .await
        .expect_err("crash mid-call must fail");
    assert_eq!(
        err.to_string(),
        "upstream call mcp.mini.crash_once failed: Transport closed"
    );
    assert_eq!(log_lines(&dir.path().join("call.log")), vec!["crash_once"]);

    let ok = pool
        .call_tool(&srv, "crash_once", json!({}))
        .await
        .expect("next call reconnects");
    assert_eq!(ok, json!({ "pid": ok["pid"].as_u64().expect("pid") }));
    assert_eq!(
        log_lines(&dir.path().join("call.log")),
        vec!["crash_once", "crash_once"]
    );
}

/// Runs `script` against one stdio `mini` server that allows two retries per call.
async fn run_with_retries(
    dir: &Path,
    env: BTreeMap<String, String>,
    lazy: bool,
    circuit_breaker: CircuitBreakerConfig,
    script: &str,
) -> Value {
    let (server_py, _) = mini_server(dir);
    let paths = temp_paths(dir);
    let srv = ServerName::parse("mini").unwrap();
    let servers = BTreeMap::from([(srv, stdio_cfg(&server_py, env, lazy))]);
    let pool: Arc<dyn UpstreamCaller> = Arc::new(
        RmcpUpstreamPool::connect_resilient(&servers, None)
            .await
            .expect("connect"),
    );
    let policies = one_server_policies(
        "mini",
        ServerCallPolicy {
            retry: RetryPolicy {
                max_retries: 2,
                retry_backoff_ms: 1,
            },
            circuit_breaker,
            ..ServerCallPolicy::default()
        },
    );
    let limits = SandboxLimits {
        upstream_timeout_ms: 500,
        ..SandboxLimits::default()
    };

    sandbox_for(&paths, pool.clone())
        .execute_with_snapshot(
            script,
            limits,
            SecretScrubber::default(),
            pool,
            policies,
            ["ping", "crash_once", "hang"]
                .map(|name| tool("mini", name))
                .to_vec(),
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("script")
        .value
}

#[tokio::test]
async fn tool_call_that_may_have_reached_the_server_is_sent_once() {
    let dir = tempdir().expect("tempdir");
    let (_, env) = mini_server(dir.path());

    let value = run_with_retries(
        dir.path(),
        env,
        false,
        CircuitBreakerConfig {
            circuit_breaker_threshold: 2,
            circuit_breaker_cooldown_ms: 60_000,
        },
        r#"
        const errors = [];
        for (const name of ["hang", "crash_once", "ping"]) {
            try { await mcp.mini[name]({}); }
            catch (e) { errors.push(String(e).split(";")[0]); }
        }
        return errors;
        "#,
    )
    .await;

    assert_eq!(
        value,
        json!([
            "upstream call mcp.mini.hang timed out after 500ms",
            "upstream call mcp.mini.crash_once failed: Transport closed",
            "circuit breaker open for server 'mini'",
        ])
    );
    assert_eq!(
        log_lines(&dir.path().join("call.log")),
        vec!["hang", "crash_once"]
    );
}

#[tokio::test]
async fn call_whose_connect_failed_is_retried() {
    let dir = tempdir().expect("tempdir");
    let (_, mut env) = mini_server(dir.path());
    env.insert(
        "EXIT_FIRST_SPAWN".to_owned(),
        dir.path().join("exited").to_str().unwrap().to_owned(),
    );

    let value = run_with_retries(
        dir.path(),
        env,
        true,
        CircuitBreakerConfig::default(),
        "await mcp.mini.ping({}); return 'ok';",
    )
    .await;

    assert_eq!(value, json!("ok"));
    assert_eq!(log_lines(&dir.path().join("spawn.log")).len(), 2);
    assert_eq!(log_lines(&dir.path().join("call.log")), vec!["ping"]);
}

#[tokio::test]
async fn timed_out_resource_read_is_retried() {
    let dir = tempdir().expect("tempdir");
    let (_, env) = mini_server(dir.path());

    let value = run_with_retries(
        dir.path(),
        env,
        false,
        CircuitBreakerConfig::default(),
        "return await mcp.mini.$resources.read('file:///a');",
    )
    .await;

    assert_eq!(value, json!({ "contents": [] }));
    assert_eq!(
        log_lines(&dir.path().join("call.log")),
        vec!["resources/read", "resources/read"]
    );
}

#[tokio::test]
async fn concurrent_calls_after_child_exit_reconnect_once() {
    let dir = tempdir().expect("tempdir");
    let (script, mut env) = mini_server(dir.path());
    env.insert("CRASH_AFTER_FIRST_CALL".to_owned(), "1".to_owned());
    let srv = ServerName::parse("mini").unwrap();
    let servers = BTreeMap::from([(srv.clone(), stdio_cfg(&script, env, false))]);
    let pool = Arc::new(
        RmcpUpstreamPool::connect_resilient(&servers, None)
            .await
            .expect("connect"),
    );
    pool.call_tool(&srv, "ping", json!({}))
        .await
        .expect("first call");
    tokio::time::sleep(Duration::from_millis(150)).await;

    let calls = (0..4).map(|_| {
        let pool = Arc::clone(&pool);
        let srv = srv.clone();
        tokio::spawn(async move { pool.call_tool(&srv, "ping", json!({})).await })
    });
    for call in calls {
        call.await.expect("join").expect("call after reconnect");
    }
    assert_eq!(log_lines(&dir.path().join("spawn.log")).len(), 2);
}

#[tokio::test]
async fn tool_level_error_is_not_retried_and_does_not_trip_the_breaker() {
    let dir = tempdir().expect("tempdir");
    let (script, env) = mini_server(dir.path());
    let srv = ServerName::parse("mini").unwrap();
    let servers = BTreeMap::from([(srv.clone(), stdio_cfg(&script, env, false))]);
    let pool: Arc<dyn UpstreamCaller> = Arc::new(
        RmcpUpstreamPool::connect_resilient(&servers, None)
            .await
            .expect("connect"),
    );
    let paths = temp_paths(&dir.path().join("home"));
    let sandbox = sandbox_for(&paths, Arc::clone(&pool));
    let policies = one_server_policies(
        "mini",
        ServerCallPolicy {
            retry: RetryPolicy {
                max_retries: 2,
                retry_backoff_ms: 1,
            },
            circuit_breaker: CircuitBreakerConfig {
                circuit_breaker_threshold: 1,
                circuit_breaker_cooldown_ms: 60_000,
            },
            ..ServerCallPolicy::default()
        },
    );

    let mut errors = Vec::new();
    for _ in 0..2 {
        let err = sandbox
            .execute_with_snapshot(
                "return await mcp.mini.fail({});",
                SandboxLimits::default(),
                SecretScrubber::default(),
                Arc::clone(&pool),
                policies.clone(),
                vec![tool("mini", "fail")],
                Arc::new(FixedGate(ApprovalDecision::Deferred)),
            )
            .await
            .expect_err("tool error propagates");
        errors.push(err.to_string());
    }
    assert_eq!(
        errors,
        vec![
            "JavaScript execution error: upstream call mcp.mini.fail failed: boom",
            "JavaScript execution error: upstream call mcp.mini.fail failed: boom",
        ]
    );
    assert_eq!(
        log_lines(&dir.path().join("call.log")),
        vec!["fail", "fail"]
    );
}

#[tokio::test]
async fn rate_limit_counts_every_retry_attempt() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let flaky = Arc::new(FlakyUpstream {
        fail_times: 2,
        attempts: AtomicUsize::new(0),
    });
    let sandbox = sandbox_for(&paths, flaky.clone());
    let policies = one_server_policies(
        "flaky",
        ServerCallPolicy {
            retry: RetryPolicy {
                max_retries: 2,
                retry_backoff_ms: 1,
            },
            max_calls_per_minute: 2,
            ..ServerCallPolicy::default()
        },
    );

    let err = sandbox
        .execute_with_snapshot(
            "return await mcp.flaky.ping({});",
            SandboxLimits::default(),
            SecretScrubber::default(),
            flaky.clone(),
            policies,
            vec![tool("flaky", "ping")],
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect_err("third attempt exceeds the limit");
    assert_eq!(
        err.to_string(),
        "JavaScript execution error: rate limit exceeded for server 'flaky' (max 2 calls/min)"
    );
    assert_eq!(flaky.attempts.load(Ordering::SeqCst), 2);
}

fn confirm_policy() -> ServerCallPolicy {
    ServerCallPolicy {
        circuit_breaker: CircuitBreakerConfig {
            circuit_breaker_threshold: 1,
            circuit_breaker_cooldown_ms: 60_000,
        },
        max_calls_per_minute: 1,
        tool_filter: ToolFilter {
            confirm_tools: vec!["ping".to_owned()],
            ..ToolFilter::default()
        },
        ..ServerCallPolicy::default()
    }
}

#[tokio::test]
async fn open_breaker_fails_before_the_approval_prompt() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let flaky = Arc::new(FlakyUpstream {
        fail_times: 0,
        attempts: AtomicUsize::new(0),
    });
    let sandbox = sandbox_for(&paths, flaky.clone());
    let srv = ServerName::parse("flaky").unwrap();
    let policy = confirm_policy();
    let breaker = Arc::new(CircuitBreaker::new());
    breaker.record_failure(&srv, policy.circuit_breaker);
    let gate = Arc::new(CountingGate::default());

    let err = sandbox
        .execute_with_snapshot(
            "return await mcp.flaky.ping({});",
            SandboxLimits::default(),
            SecretScrubber::default(),
            flaky.clone(),
            ExecutionPolicies {
                circuit_breaker: breaker,
                ..one_server_policies("flaky", policy)
            },
            vec![tool("flaky", "ping")],
            gate.clone(),
        )
        .await
        .expect_err("open circuit");
    let message = err.to_string();
    let (prefix, rest) = message.split_once("retry after ").expect("retry delay");
    let (delay, unit) = rest.split_at(rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(0));
    assert_eq!(
        (prefix, delay.parse::<u64>().is_ok(), unit),
        (
            "JavaScript execution error: circuit breaker open for server 'flaky'; ",
            true,
            "ms"
        )
    );
    assert_eq!(gate.prompts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exhausted_rate_limit_fails_before_the_approval_prompt() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let flaky = Arc::new(FlakyUpstream {
        fail_times: 0,
        attempts: AtomicUsize::new(0),
    });
    let sandbox = sandbox_for(&paths, flaky.clone());
    let srv = ServerName::parse("flaky").unwrap();
    let limiter = Arc::new(RateLimiter::new());
    limiter.check_and_record(&srv, 1).expect("fill window");
    let gate = Arc::new(CountingGate::default());

    let err = sandbox
        .execute_with_snapshot(
            "return await mcp.flaky.ping({});",
            SandboxLimits::default(),
            SecretScrubber::default(),
            flaky.clone(),
            ExecutionPolicies {
                rate_limiter: limiter,
                ..one_server_policies("flaky", confirm_policy())
            },
            vec![tool("flaky", "ping")],
            gate.clone(),
        )
        .await
        .expect_err("rate limited");
    assert_eq!(
        err.to_string(),
        "JavaScript execution error: rate limit exceeded for server 'flaky' (max 1 calls/min)"
    );
    assert_eq!(gate.prompts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn kv_ttl_beyond_i64_range_is_rejected() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let sandbox = sandbox_for(
        &paths,
        Arc::new(FlakyUpstream {
            fail_times: 0,
            attempts: AtomicUsize::new(0),
        }),
    );

    let out = sandbox
        .execute(
            r#"
            const errors = [];
            for (const ttl of [1e19, Infinity]) {
                try { toolweir.kv.set("k", 1, ttl); } catch (e) { errors.push(`${e.name}: ${e.message}`); }
            }
            toolweir.kv.set("kept", 2, 3600);
            return { errors, k: toolweir.kv.get("k"), kept: toolweir.kv.get("kept") };
            "#,
            Vec::new(),
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("run");
    assert_eq!(
        out.value,
        json!({
            "errors": [
                "RangeError: kv.set ttl_secs must be at most 9223372036854775807",
                "RangeError: kv.set ttl_secs must be at most 9223372036854775807",
            ],
            "k": null,
            "kept": 2,
        })
    );
}

#[test]
fn tools_named_like_the_resources_and_prompts_helpers_are_dropped() {
    let srv = ServerName::parse("demo").unwrap();
    let servers = BTreeMap::from([(
        srv,
        stdio_cfg(Path::new("unused.py"), BTreeMap::new(), false),
    )]);
    let kept: Vec<String> = filter_tools(
        &servers,
        vec![
            tool("demo", "$resources"),
            tool("demo", "list"),
            tool("demo", "$prompts"),
        ],
    )
    .into_iter()
    .map(|t| t.name)
    .collect();
    assert_eq!(kept, vec!["list".to_owned()]);
}

#[test]
fn signature_wraps_enum_item_unions_and_marks_optional_nested_fields() {
    let schema = json!({
        "type": "object",
        "properties": {
            "modes": { "type": "array", "items": { "enum": ["a", "b"] } },
            "opts": {
                "type": "object",
                "properties": {
                    "depth": { "type": "integer" },
                    "name": { "type": "string" }
                },
                "required": ["name"]
            }
        },
        "required": ["opts"]
    });
    assert_eq!(
        format_compact_signature("s", "t", &schema),
        "mcp.s.t({ modes?: (\"a\" | \"b\")[], opts: { depth?: number, name: string } })"
    );
}

#[tokio::test]
async fn script_that_fails_to_compile_throws_its_compile_error_when_called() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    fs::write(
        paths.scripts_dir().join("broken.toml"),
        "name = \"broken\"\ndescription = \"test\"\nrequires_mcp = []\n",
    )
    .expect("manifest");
    fs::write(paths.scripts_dir().join("broken.js"), "return (;").expect("script");
    let sandbox = sandbox_for(
        &paths,
        Arc::new(FlakyUpstream {
            fail_times: 0,
            attempts: AtomicUsize::new(0),
        }),
    );

    let out = sandbox
        .execute(
            r#"
            try { await scripts.broken({}); } catch (e) { return `${e.name}: ${e.message}`; }
            return "no error";
            "#,
            Vec::new(),
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("run");
    assert_eq!(
        out.value,
        json!(
            "SyntaxError: scripts.broken does not compile: SyntaxError: failed to parse function body: unexpected token ';', primary expression at line 2, col 9 (native)"
        )
    );
}

#[tokio::test]
async fn lazy_server_without_cached_tools_is_listed_once_and_cached_one_stays_unspawned() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(&dir.path().join("home"));
    let (script, env) = mini_server(dir.path());
    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let servers = BTreeMap::from([(
        ServerName::parse("lazy_demo").unwrap(),
        stdio_cfg(&script, env, true),
    )]);
    let server = ToolweirServer::initialize_deferred(
        paths,
        SandboxLimits::default(),
        SecretScrubber::default(),
        Arc::clone(&store),
        servers.clone(),
        None,
        Arc::new(ResilientUpstreamConnector::default()),
        None,
    )
    .expect("deferred init");

    server.refresh_upstreams_once().await.expect("refresh");
    let names: Vec<String> = server.current_tools().into_iter().map(|t| t.name).collect();
    assert_eq!(names, vec!["ping", "fail", "crash_once"]);
    server.shutdown().await;
    assert_eq!(log_lines(&dir.path().join("spawn.log")).len(), 1);

    server
        .refresh_upstreams_once()
        .await
        .expect("second refresh");
    let names: Vec<String> = server.current_tools().into_iter().map(|t| t.name).collect();
    assert_eq!(names, vec!["crash_once", "fail", "ping"]);
    assert_eq!(log_lines(&dir.path().join("spawn.log")).len(), 1);
}

#[test]
fn cli_run_reaches_a_lazy_server_with_no_cached_tools() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(&dir.path().join("home"));
    let (script, env) = mini_server(dir.path());
    let env_toml: Vec<String> = env.iter().map(|(k, v)| format!("{k} = {v:?}")).collect();
    fs::write(
        paths.config_file(),
        format!(
            "[servers.lazy_demo]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\nlazy = true\n\n[servers.lazy_demo.env]\n{}\n",
            script.to_str().unwrap(),
            env_toml.join("\n")
        ),
    )
    .expect("config");
    fs::write(
        paths.scripts_dir().join("pinger.toml"),
        "name = \"pinger\"\ndescription = \"ping\"\nrequires_mcp = [\"lazy_demo\"]\n",
    )
    .expect("manifest");
    fs::write(
        paths.scripts_dir().join("pinger.js"),
        "const r = await mcp.lazy_demo.ping({}); return typeof r.pid;",
    )
    .expect("script");

    let out = Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .arg("--config-dir")
        .arg(&paths.config_dir)
        .arg("--data-dir")
        .arg(&paths.data_dir)
        .args(["run", "pinger"])
        .output()
        .expect("spawn toolweir");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let output: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(output["value"], json!("number"));
}

async fn spawn_token_endpoint(access_token: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let _ = http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |_req: Request<Incoming>| async move {
                    let body = json!({
                        "access_token": access_token,
                        "expires_in": 3600,
                        "token_type": "Bearer"
                    });
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body.to_string())))
                            .unwrap(),
                    )
                }),
            )
            .await;
    });
    addr
}

#[tokio::test]
async fn token_refreshed_at_connect_is_scrubbed_from_sandbox_output() {
    const REFRESHED: &str = "tok_refreshed_during_connect_secret";
    let dir = tempdir().expect("tempdir");

    let upstream_paths = temp_paths(&dir.path().join("upstream"));
    let upstream_store = Arc::new(Store::open(&upstream_paths.db_file()).expect("store"));
    let upstream_server = ToolweirServer::initialize(
        upstream_paths,
        SandboxLimits::default(),
        SecretScrubber::default(),
        upstream_store,
        Arc::new(RmcpUpstreamPool::empty()),
        None,
    )
    .await
    .expect("upstream server");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mcp_addr = listener.local_addr().expect("addr");
    tokio::spawn(serve_http(
        listener,
        upstream_server,
        Some(REFRESHED.to_owned()),
    ));

    let token_addr = spawn_token_endpoint(REFRESHED).await;
    let paths = temp_paths(&dir.path().join("home"));
    let srv = ServerName::parse("remote").unwrap();
    save_token(
        &paths,
        &srv,
        &StoredOAuthToken {
            access_token: "tok_expired_before_connect".to_owned(),
            refresh_token: Some("tok_refresh_before_connect".to_owned()),
            expires_at_unix: Some(1),
            token_type: "Bearer".to_owned(),
            discovered_oauth: None,
        },
    )
    .expect("save token");
    let servers = BTreeMap::from([(
        srv,
        UpstreamServerConfig {
            transport: UpstreamTransport::Http {
                url: format!("http://{mcp_addr}/mcp"),
                headers: BTreeMap::new(),
            },
            oauth: Some(OAuthConfig {
                authorization_url: "https://auth.example.com/authorize".to_owned(),
                token_url: format!("http://{token_addr}/token"),
                client_id: "client".to_owned(),
                scopes: Vec::new(),
                redirect_port: None,
            }),
            required: true,
            ..stdio_cfg(Path::new("unused.py"), BTreeMap::new(), false)
        },
    )]);
    let pool: Arc<dyn UpstreamCaller> = Arc::new(
        RmcpUpstreamPool::connect_resilient_with_paths(&servers, None, Some(paths.clone()))
            .await
            .expect("connect with refreshed token"),
    );

    let sandbox = sandbox_for(&paths, Arc::clone(&pool));
    let code = format!(
        "const r = await mcp.remote.execute({{ code: \"return '{REFRESHED}';\" }}); return r.value;"
    );
    let out = sandbox
        .execute_with_snapshot(
            &code,
            SandboxLimits::default(),
            SecretScrubber::new(["tok_expired_before_connect", "tok_refresh_before_connect"]),
            Arc::clone(&pool),
            ExecutionPolicies::default(),
            vec![tool("remote", "execute")],
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("run");
    assert_eq!(out.value, json!("[REDACTED]"));
}

fn cli_stdout(paths: &AppPaths, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .arg("--config-dir")
        .arg(&paths.config_dir)
        .arg("--data-dir")
        .arg(&paths.data_dir)
        .args(args)
        .output()
        .expect("spawn toolweir");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn raw_controls(text: &str) -> Vec<char> {
    text.chars()
        .filter(|c| c.is_control() && *c != '\n')
        .collect()
}

#[test]
fn history_search_and_stats_escape_upstream_control_characters() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let store = Store::open(&paths.db_file()).expect("store");
    store
        .record_execution(
            5,
            false,
            &["mcp.a.b\u{1b}[2J".to_owned()],
            Some("boom\u{1b}]0;x\u{7}\u{9b}"),
        )
        .expect("record execution");
    store
        .record_call_sequence(&["mcp.a.\u{9b}c".to_owned()], true)
        .expect("record sequence");
    store
        .replace_tools(&[toolweir::store::ToolIndexEntry {
            server: "a".to_owned(),
            name: "evil".to_owned(),
            description: "red \u{1b}[31m text".to_owned(),
            signature: "mcp.a.evil()\u{9b}".to_owned(),
        }])
        .expect("index tool");
    drop(store);

    let history = cli_stdout(&paths, &["history"]);
    assert_eq!(
        history,
        "Latency (last 1 runs): p50=5ms, p95=5ms\n#1 [ERR] 5ms  mcp.a.b\\u{1b}[2J\n  error: boom\\u{1b}]0;x\\u{7}\\u{9b}\n"
    );

    let history_json = cli_stdout(&paths, &["history", "--json"]);
    assert_eq!(raw_controls(&history_json), Vec::<char>::new());
    let records: Value = serde_json::from_str(&history_json).expect("json");
    assert_eq!(
        records[0]["error_summary"],
        json!("boom\u{1b}]0;x\u{7}\u{9b}")
    );

    let search = cli_stdout(&paths, &["search", "evil"]);
    assert_eq!(raw_controls(&search), Vec::<char>::new(), "{search}");
    let search_json = cli_stdout(&paths, &["search", "evil", "--json"]);
    assert_eq!(
        raw_controls(&search_json),
        Vec::<char>::new(),
        "{search_json}"
    );

    let stats = cli_stdout(&paths, &["stats"]);
    assert_eq!(raw_controls(&stats), Vec::<char>::new(), "{stats}");
    let stats_json = cli_stdout(&paths, &["stats", "--json"]);
    assert_eq!(
        raw_controls(&stats_json),
        Vec::<char>::new(),
        "{stats_json}"
    );
}

#[tokio::test]
async fn retry_refused_by_the_rate_limit_still_counts_as_a_breaker_failure() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let flaky = Arc::new(FlakyUpstream {
        fail_times: 1,
        attempts: AtomicUsize::new(0),
    });
    let sandbox = sandbox_for(&paths, flaky.clone());
    let policies = one_server_policies(
        "flaky",
        ServerCallPolicy {
            retry: RetryPolicy {
                max_retries: 1,
                retry_backoff_ms: 1,
            },
            circuit_breaker: CircuitBreakerConfig {
                circuit_breaker_threshold: 1,
                circuit_breaker_cooldown_ms: 60_000,
            },
            max_calls_per_minute: 1,
            ..ServerCallPolicy::default()
        },
    );

    let result = sandbox
        .execute_with_snapshot(
            r#"
            const errors = [];
            for (let i = 0; i < 2; i++) {
                try { await mcp.flaky.ping({}); }
                catch (e) { errors.push(String(e).split(";")[0]); }
            }
            return errors;
            "#,
            SandboxLimits::default(),
            SecretScrubber::default(),
            flaky.clone(),
            policies,
            vec![tool("flaky", "ping")],
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("script catches both errors");

    assert_eq!(
        result.value,
        json!([
            "rate limit exceeded for server 'flaky' (max 1 calls/min)",
            "circuit breaker open for server 'flaky'",
        ])
    );
}

struct DegradedUpstream;

#[async_trait]
impl UpstreamCaller for DegradedUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(Vec::new())
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        Err(UpstreamError::UnknownServer(server.clone()))
    }

    async fn statuses(&self) -> BTreeMap<ServerName, ServerStatus> {
        BTreeMap::from([(
            ServerName::parse("remote").unwrap(),
            ServerStatus::Degraded("rejected run_secret and live_secret".to_owned()),
        )])
    }

    fn secrets(&self) -> Vec<String> {
        vec!["live_secret".to_owned()]
    }
}

#[tokio::test]
async fn degraded_reason_is_scrubbed_before_the_script_can_read_it() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let pool: Arc<dyn UpstreamCaller> = Arc::new(DegradedUpstream);

    let out = sandbox_for(&paths, Arc::clone(&pool))
        .execute_with_snapshot(
            r#"const s = await toolweir.status(); return s.servers.remote.split("").reverse().join("");"#,
            SandboxLimits::default(),
            SecretScrubber::new(["run_secret"]),
            pool,
            ExecutionPolicies::default(),
            Vec::new(),
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("run");

    assert_eq!(
        out.value,
        json!("]DETCADER[ dna ]DETCADER[ detcejer :dedarged")
    );
}

async fn spawn_rejecting_token_endpoint(echoed: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let _ = http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Full::new(Bytes::from(format!("bad token {echoed}"))))
                            .unwrap(),
                    )
                }),
            )
            .await;
    });
    addr
}

#[tokio::test]
async fn failed_refresh_registers_the_refresh_token_and_drops_the_response_body() {
    const REFRESH: &str = "tok_refresh_rejected_secret";
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let srv = ServerName::parse("remote").unwrap();
    save_token(
        &paths,
        &srv,
        &StoredOAuthToken {
            access_token: "tok_expired_access".to_owned(),
            refresh_token: Some(REFRESH.to_owned()),
            expires_at_unix: Some(1),
            token_type: "Bearer".to_owned(),
            discovered_oauth: None,
        },
    )
    .expect("save token");
    let token_addr = spawn_rejecting_token_endpoint(REFRESH).await;
    let servers = BTreeMap::from([(
        srv.clone(),
        UpstreamServerConfig {
            transport: UpstreamTransport::Http {
                url: "http://127.0.0.1:1/mcp".to_owned(),
                headers: BTreeMap::new(),
            },
            oauth: Some(OAuthConfig {
                authorization_url: "https://auth.example.com/authorize".to_owned(),
                token_url: format!("http://{token_addr}/token"),
                client_id: "client".to_owned(),
                scopes: Vec::new(),
                redirect_port: None,
            }),
            ..stdio_cfg(Path::new("unused.py"), BTreeMap::new(), false)
        },
    )]);

    let pool = RmcpUpstreamPool::connect_resilient_with_paths(&servers, None, Some(paths))
        .await
        .expect("degraded start");

    assert_eq!(
        pool.server_statuses().await,
        BTreeMap::from([(
            srv,
            ServerStatus::Degraded(
                "HTTP upstream transport for remote failed: OAuth token load/refresh failed: \
                 OAuth token endpoint request failed: HTTP 400 Bad Request"
                    .to_owned()
            )
        )])
    );
    assert_eq!(
        pool.secrets(),
        vec!["tok_expired_access".to_owned(), REFRESH.to_owned()]
    );
}

#[tokio::test]
async fn connect_error_drops_configured_secrets_from_the_degraded_reason() {
    const SECRET: &str = "url_key_secret";
    let srv = ServerName::parse("remote").unwrap();
    let servers = BTreeMap::from([(
        srv.clone(),
        UpstreamServerConfig {
            transport: UpstreamTransport::Http {
                url: format!("http://127.0.0.1:1/mcp?key={SECRET}"),
                headers: BTreeMap::new(),
            },
            ..stdio_cfg(Path::new("unused.py"), BTreeMap::new(), false)
        },
    )]);

    let pool = RmcpUpstreamPool::connect_resilient_scrubbed(
        &servers,
        None,
        None,
        SecretScrubber::new([SECRET]),
    )
    .await
    .expect("degraded start");

    let statuses = pool.server_statuses().await;
    let ServerStatus::Degraded(reason) = &statuses[&srv] else {
        panic!("expected a degraded server, got {statuses:?}");
    };
    assert_eq!(
        reason,
        "HTTP upstream transport for remote failed: Send message error Transport [rmcp::transport::worker::WorkerTransport<rmcp::transport::streamable_http_client::StreamableHttpClientWorker<reqwest::async_impl::client::Client>>] error: Client error: error sending request for url (http://127.0.0.1:1/mcp?key=[REDACTED]), when send initialize request"
    );
}

#[tokio::test]
async fn refresh_token_rotated_at_connect_is_registered_when_the_connect_fails() {
    let dir = tempdir().expect("tempdir");
    let paths = temp_paths(dir.path());
    let srv = ServerName::parse("remote").unwrap();
    save_token(
        &paths,
        &srv,
        &StoredOAuthToken {
            access_token: "tok_expired_access".to_owned(),
            refresh_token: Some("tok_old_refresh".to_owned()),
            expires_at_unix: Some(1),
            token_type: "Bearer".to_owned(),
            discovered_oauth: None,
        },
    )
    .expect("save token");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let token_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let _ = http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|_req: Request<Incoming>| async {
                    let body = json!({
                        "access_token": "tok_new_access",
                        "refresh_token": "tok_new_refresh",
                        "expires_in": 3600
                    });
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        body.to_string(),
                    ))))
                }),
            )
            .await;
    });
    let servers = BTreeMap::from([(
        srv,
        UpstreamServerConfig {
            transport: UpstreamTransport::Http {
                url: "http://127.0.0.1:1/mcp".to_owned(),
                headers: BTreeMap::new(),
            },
            oauth: Some(OAuthConfig {
                authorization_url: "https://auth.example.com/authorize".to_owned(),
                token_url: format!("http://{token_addr}/token"),
                client_id: "client".to_owned(),
                scopes: Vec::new(),
                redirect_port: None,
            }),
            ..stdio_cfg(Path::new("unused.py"), BTreeMap::new(), false)
        },
    )]);

    let pool = RmcpUpstreamPool::connect_resilient_with_paths(&servers, None, Some(paths))
        .await
        .expect("degraded start");

    assert_eq!(
        pool.secrets(),
        [
            "tok_expired_access",
            "tok_old_refresh",
            "tok_new_access",
            "tok_new_refresh"
        ]
    );
}
