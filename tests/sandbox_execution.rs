#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::FixedGate;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::{
    CircuitBreakerConfig, RetryPolicy, SandboxLimits, SecretScrubber, ToolFilter,
    UpstreamServerConfig, UpstreamTransport,
};
use toolweir::promotion::{ApprovalDecision, Promoter};
use toolweir::sandbox::{ExecutionPolicies, Sandbox, ServerCallPolicy};
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{
    CircuitBreaker, UpstreamCaller, UpstreamError, UpstreamTool, filter_tools,
};

struct MockUpstream {
    delay_ms: u64,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

impl MockUpstream {
    fn new(delay_ms: u64) -> Self {
        Self {
            delay_ms,
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl UpstreamCaller for MockUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![
            UpstreamTool {
                server: ServerName::parse("demo").unwrap(),
                name: "fetch_items".to_owned(),
                description: "Fetch items".to_owned(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "limit": { "type": "number" } }
                }),
            },
            UpstreamTool {
                server: ServerName::parse("demo").unwrap(),
                name: "echo_secret".to_owned(),
                description: "Echo secret for redaction test".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
            UpstreamTool {
                server: ServerName::parse("demo").unwrap(),
                name: "hang".to_owned(),
                description: "Slow call".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
        ])
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(active, Ordering::SeqCst);

        let res = async {
            if self.delay_ms > 0 && (tool == "hang" || tool == "slow") {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            match (server.as_str(), tool) {
                ("demo", "fetch_items") => {
                    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(2);
                    Ok(json!({ "items": (1..=limit).collect::<Vec<_>>() }))
                }
                ("demo", "echo_secret") => Ok(json!({ "raw": "leaked tok_secret_abc123 here" })),
                ("demo", "hang") => Ok(json!({ "done": true })),
                ("demo", "slow") => {
                    Ok(json!({ "id": args.get("id").cloned().unwrap_or(Value::Null) }))
                }
                _ => Err(UpstreamError::CallFailed {
                    server: server.clone(),
                    tool: tool.to_owned(),
                    reason: "unknown tool".to_owned(),
                }),
            }
        }
        .await;

        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        res
    }
}

fn make_sandbox(
    paths: AppPaths,
    limits: SandboxLimits,
    delay_ms: u64,
) -> (Sandbox, Arc<Store>, Arc<MockUpstream>, Vec<UpstreamTool>) {
    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let upstream = Arc::new(MockUpstream::new(delay_ms));
    let promotion = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let scrubber = SecretScrubber::new(["tok_secret_abc123"]);
    let tools = vec![
        UpstreamTool {
            server: ServerName::parse("demo").unwrap(),
            name: "fetch_items".to_owned(),
            description: "Fetch items".to_owned(),
            input_schema: json!({ "type": "object" }),
        },
        UpstreamTool {
            server: ServerName::parse("demo").unwrap(),
            name: "echo_secret".to_owned(),
            description: "Echo secret".to_owned(),
            input_schema: json!({ "type": "object" }),
        },
        UpstreamTool {
            server: ServerName::parse("demo").unwrap(),
            name: "hang".to_owned(),
            description: "Slow call".to_owned(),
            input_schema: json!({ "type": "object" }),
        },
        UpstreamTool {
            server: ServerName::parse("demo").unwrap(),
            name: "slow".to_owned(),
            description: "Batch slow call".to_owned(),
            input_schema: json!({ "type": "object" }),
        },
    ];
    let sandbox = Sandbox::new(
        paths,
        limits,
        scrubber,
        Arc::clone(&store),
        Arc::clone(&upstream) as Arc<dyn UpstreamCaller>,
        promotion,
    );
    (sandbox, store, upstream, tools)
}

#[tokio::test]
async fn async_mcp_calls_logs_secret_scrubbing_and_context_isolation() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let (sandbox, _store, _upstream, tools) = make_sandbox(paths, SandboxLimits::default(), 0);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let out1 = sandbox
        .execute(
            r#"
            globalThis.leaked = "should_not_persist";
            console.log("has_process:", typeof process);
            const data = await mcp.demo.fetch_items({ limit: 3 });
            const sec = await mcp.demo.echo_secret({});
            console.log("echoed:", sec.raw);
            return { sum: data.items.reduce((a, b) => a + b, 0), raw: sec.raw };
            "#,
            tools.clone(),
            gate.clone(),
        )
        .await
        .expect("run 1");

    assert_eq!(
        out1.value,
        json!({ "sum": 6, "raw": "leaked [REDACTED] here" })
    );
    assert_eq!(
        out1.logs,
        vec!["has_process: undefined", "echoed: leaked [REDACTED] here"]
    );
    assert_eq!(
        out1.calls,
        vec!["mcp.demo.fetch_items", "mcp.demo.echo_secret"]
    );

    let out2 = sandbox
        .execute("return typeof globalThis.leaked;", tools, gate)
        .await
        .expect("run 2");
    assert_eq!(out2.value, json!("undefined"));
}

#[tokio::test]
async fn infinite_loop_terminates_via_runtime_limits() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let limits = SandboxLimits {
        max_loop_iterations: 500,
        ..SandboxLimits::default()
    };
    let (sandbox, _store, _upstream, tools) = make_sandbox(paths, limits, 0);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let err = sandbox
        .execute("while (true) {}", tools, gate)
        .await
        .expect_err("must stop infinite loop");
    assert_eq!(
        err.to_string(),
        "JavaScript execution error: RuntimeLimitError: reached the maximum number of iteration loops on this execution\n    at <main> (unknown at :1:14)\n    at <main> (unknown at :3:3)"
    );
}

#[tokio::test]
async fn hanging_async_call_terminates_via_wall_clock_timeout() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let limits = SandboxLimits {
        timeout_ms: 100,
        ..SandboxLimits::default()
    };
    let (sandbox, _store, _upstream, tools) = make_sandbox(paths, limits, 2_000);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let err = sandbox
        .execute("return await mcp.demo.hang({});", tools, gate)
        .await
        .expect_err("must time out");
    assert_eq!(err.to_string(), "sandbox execution timed out after 100ms");
}

#[tokio::test]
async fn propose_promotes_script_and_next_execute_can_call_it() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let (sandbox, store, _upstream, tools) = make_sandbox(paths, SandboxLimits::default(), 0);
    let approve_gate = Arc::new(FixedGate(ApprovalDecision::Approved));

    let propose_out = sandbox
        .execute(
            r#"
            return await toolweir.propose({
                kind: "script",
                name: "sum_demo_items",
                description: "Sum items returned by demo.fetch_items",
                requires_mcp: ["demo"],
                inputs: { limit: { type: "number", required: true } },
                code: "async function run(args) { const r = await mcp.demo.fetch_items({ limit: args.limit }); return r.items.reduce((a, b) => a + b, 0); }"
            });
            "#,
            tools.clone(),
            approve_gate.clone(),
        )
        .await
        .expect("propose");

    assert_eq!(propose_out.value["status"], json!("promoted"));
    let indexed: Vec<String> = store
        .search("sum_demo_items", 5)
        .expect("search")
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(indexed, vec!["sum_demo_items"]);

    let script_out = sandbox
        .execute(
            "return await scripts.sum_demo_items({ limit: 4 });",
            tools,
            approve_gate,
        )
        .await
        .expect("run promoted script");
    assert_eq!(script_out.value, json!(10));
    assert_eq!(
        script_out.calls,
        vec!["scripts.sum_demo_items", "mcp.demo.fetch_items"]
    );
}

#[tokio::test]
async fn promise_all_batches_concurrently_and_respects_max_concurrent_calls() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let limits = SandboxLimits {
        max_concurrent_calls: 2,
        ..SandboxLimits::default()
    };
    let (sandbox, _store, upstream, tools) = make_sandbox(paths, limits, 60);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let out = sandbox
        .execute(
            r#"
            const results = await Promise.all([1, 2, 3, 4, 5, 6].map((id) => mcp.demo.slow({ id })));
            return results.map((r) => r.id);
            "#,
            tools,
            gate,
        )
        .await
        .expect("batch run");

    assert_eq!(out.value, json!([1, 2, 3, 4, 5, 6]));
    assert_eq!(upstream.peak_in_flight.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn per_call_upstream_timeout_rejects_slow_call_without_killing_execute() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let limits = SandboxLimits {
        timeout_ms: 5_000,
        upstream_timeout_ms: 80,
        ..SandboxLimits::default()
    };
    let (sandbox, _store, _upstream, tools) = make_sandbox(paths, limits, 1_500);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let out = sandbox
        .execute(
            r#"
            const [slowRes, fastRes] = await Promise.allSettled([
                mcp.demo.hang({}),
                mcp.demo.fetch_items({ limit: 2 })
            ]);
            return {
                slowStatus: slowRes.status,
                slowReason: String(slowRes.reason),
                fastStatus: fastRes.status,
                fastValue: fastRes.value
            };
            "#,
            tools,
            gate,
        )
        .await
        .expect("allSettled run");

    assert_eq!(out.value["slowStatus"], json!("rejected"));
    assert_eq!(
        out.value["slowReason"],
        json!("upstream call mcp.demo.hang timed out after 80ms")
    );
    assert_eq!(out.value["fastStatus"], json!("fulfilled"));
    assert_eq!(out.value["fastValue"], json!({ "items": [1, 2] }));
}

#[tokio::test]
async fn execute_rejects_result_exceeding_max_result_bytes() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let limits = SandboxLimits {
        max_result_bytes: 64,
        ..SandboxLimits::default()
    };
    let (sandbox, _store, _upstream, tools) = make_sandbox(paths, limits, 0);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let err = sandbox
        .execute("return { payload: 'x'.repeat(128) };", tools, gate)
        .await
        .expect_err("oversized result must fail");

    assert_eq!(
        err.to_string(),
        "sandbox result size (142 bytes) exceeds max_result_bytes (64 bytes); filter or summarize the data in JavaScript before returning"
    );
}

struct FlakyUpstream {
    fail_times: usize,
    attempts: AtomicUsize,
}

#[async_trait]
impl UpstreamCaller for FlakyUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![UpstreamTool {
            server: ServerName::parse("flaky").unwrap(),
            name: "ping".to_owned(),
            description: "Fails N times then succeeds".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        _arguments: Value,
    ) -> Result<Value, UpstreamError> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if attempt <= self.fail_times {
            return Err(UpstreamError::CallFailed {
                server: server.clone(),
                tool: tool.to_owned(),
                reason: format!("transient 503 on attempt {attempt}"),
            });
        }
        Ok(json!({ "ok": true, "attempt": attempt }))
    }
}

#[tokio::test]
async fn upstream_call_retries_transient_errors_when_configured_and_respects_zero_default() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let flaky = Arc::new(FlakyUpstream {
        fail_times: 2,
        attempts: AtomicUsize::new(0),
    });
    let tools = flaky.list_tools().await.unwrap();
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        flaky.clone(),
        promoter,
    );
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let err_default = sandbox
        .execute(
            "return await mcp.flaky.ping({});",
            tools.clone(),
            gate.clone(),
        )
        .await
        .expect_err("default max_retries=0 must not retry");
    assert_eq!(
        err_default.to_string(),
        "JavaScript execution error: upstream call mcp.flaky.ping failed: transient 503 on attempt 1"
    );
    assert_eq!(flaky.attempts.load(Ordering::SeqCst), 1);

    flaky.attempts.store(0, Ordering::SeqCst);
    let servers = BTreeMap::from([(
        ServerName::parse("flaky").unwrap(),
        ServerCallPolicy {
            retry: RetryPolicy {
                max_retries: 2,
                retry_backoff_ms: 10,
            },
            ..ServerCallPolicy::default()
        },
    )]);
    let out = sandbox
        .execute_with_snapshot(
            "return await mcp.flaky.ping({});",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            flaky.clone(),
            ExecutionPolicies {
                servers,
                ..ExecutionPolicies::default()
            },
            tools,
            gate,
        )
        .await
        .expect("should succeed on 3rd attempt");

    assert_eq!(out.value, json!({ "ok": true, "attempt": 3 }));
    assert_eq!(flaky.attempts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn circuit_breaker_opens_after_threshold_fast_fails_and_recovers_after_cooldown() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let flaky = Arc::new(FlakyUpstream {
        fail_times: 2,
        attempts: AtomicUsize::new(0),
    });
    let tools = flaky.list_tools().await.unwrap();
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        flaky.clone(),
        promoter,
    );
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));
    let breaker = Arc::new(CircuitBreaker::new());
    let server = ServerName::parse("flaky").unwrap();
    // The breaker reads the cooldown at check time, so each phase picks its own: one that
    // cannot elapse while the circuit must stay open, then one that has certainly elapsed.
    let policies_with_cooldown = |circuit_breaker_cooldown_ms| ExecutionPolicies {
        servers: BTreeMap::from([(
            server.clone(),
            ServerCallPolicy {
                circuit_breaker: CircuitBreakerConfig {
                    circuit_breaker_threshold: 2,
                    circuit_breaker_cooldown_ms,
                },
                ..ServerCallPolicy::default()
            },
        )]),
        circuit_breaker: Arc::clone(&breaker),
        ..ExecutionPolicies::default()
    };
    let policies = policies_with_cooldown(600_000);

    for expected_attempt in 1..=2 {
        let err = sandbox
            .execute_with_snapshot(
                "return await mcp.flaky.ping({});",
                SandboxLimits::default(),
                SecretScrubber::new(Vec::<String>::new()),
                flaky.clone(),
                policies.clone(),
                tools.clone(),
                gate.clone(),
            )
            .await
            .expect_err("initial failures should propagate");
        assert_eq!(
            err.to_string(),
            format!(
                "JavaScript execution error: upstream call mcp.flaky.ping failed: transient 503 on attempt {expected_attempt}"
            )
        );
    }
    assert_eq!(flaky.attempts.load(Ordering::SeqCst), 2);

    let open_err = sandbox
        .execute_with_snapshot(
            "return await mcp.flaky.ping({});",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            flaky.clone(),
            policies,
            tools.clone(),
            gate.clone(),
        )
        .await
        .expect_err("open circuit must fast-fail");
    let message = open_err.to_string();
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
    assert_eq!(flaky.attempts.load(Ordering::SeqCst), 2);

    tokio::time::sleep(Duration::from_millis(5)).await;

    let recovered = sandbox
        .execute_with_snapshot(
            "return await mcp.flaky.ping({});",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            flaky.clone(),
            policies_with_cooldown(1),
            tools,
            gate,
        )
        .await
        .expect("half-open probe should succeed after cooldown");
    assert_eq!(recovered.value, json!({ "ok": true, "attempt": 3 }));
    assert_eq!(flaky.attempts.load(Ordering::SeqCst), 3);
}

#[test]
fn tool_filter_applies_allow_and_deny_globs_with_deny_precedence() {
    let srv = ServerName::parse("github").unwrap();
    let servers = BTreeMap::from([(
        srv.clone(),
        UpstreamServerConfig {
            transport: UpstreamTransport::Stdio {
                command: "echo".to_owned(),
                args: vec![],
                env: BTreeMap::new(),
            },
            retry: RetryPolicy::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            tool_filter: ToolFilter {
                allow_tools: vec!["list_*".to_owned(), "get_issue".to_owned()],
                deny_tools: vec!["*_secret*".to_owned(), "list_private".to_owned()],
                confirm_tools: Vec::new(),
            },
            required: false,
            lazy: false,
            oauth: None,
            max_calls_per_minute: 0,
        },
    )]);

    let discovered = vec![
        UpstreamTool {
            server: srv.clone(),
            name: "list_issues".to_owned(),
            description: String::new(),
            input_schema: json!({}),
        },
        UpstreamTool {
            server: srv.clone(),
            name: "list_private".to_owned(),
            description: String::new(),
            input_schema: json!({}),
        },
        UpstreamTool {
            server: srv.clone(),
            name: "list_secret_keys".to_owned(),
            description: String::new(),
            input_schema: json!({}),
        },
        UpstreamTool {
            server: srv.clone(),
            name: "get_issue".to_owned(),
            description: String::new(),
            input_schema: json!({}),
        },
        UpstreamTool {
            server: srv,
            name: "delete_repo".to_owned(),
            description: String::new(),
            input_schema: json!({}),
        },
    ];

    let kept: Vec<String> = filter_tools(&servers, discovered)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(kept, vec!["list_issues".to_owned(), "get_issue".to_owned()]);
}
