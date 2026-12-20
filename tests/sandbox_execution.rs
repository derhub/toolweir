use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{
    ApprovalDecision, ApprovalGate, PromotionError, PromotionService, Proposal,
};
use toolweir::sandbox::{Sandbox, SandboxError};
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

struct MockUpstream {
    delay_ms: u64,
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
        if self.delay_ms > 0 && tool == "hang" {
            tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        }
        match (server.as_str(), tool) {
            ("demo", "fetch_items") => {
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(2);
                Ok(json!({ "items": (1..=limit).collect::<Vec<_>>() }))
            }
            ("demo", "echo_secret") => Ok(json!({ "raw": "leaked tok_secret_abc123 here" })),
            ("demo", "hang") => Ok(json!({ "done": true })),
            _ => Err(UpstreamError::CallFailed {
                server: server.clone(),
                tool: tool.to_owned(),
                reason: "unknown tool".to_owned(),
            }),
        }
    }
}

struct FixedGate(ApprovalDecision);

#[async_trait]
impl ApprovalGate for FixedGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(self.0.clone())
    }
}

fn make_sandbox(
    paths: AppPaths,
    limits: SandboxLimits,
    delay_ms: u64,
) -> (Sandbox, Arc<Store>, Vec<UpstreamTool>) {
    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let upstream = Arc::new(MockUpstream { delay_ms });
    let promotion = Arc::new(PromotionService::new(paths.clone(), Arc::clone(&store)));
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
    ];
    let sandbox = Sandbox::new(
        paths,
        limits,
        scrubber,
        Arc::clone(&store),
        upstream,
        promotion,
    );
    (sandbox, store, tools)
}

#[tokio::test]
async fn async_mcp_calls_logs_secret_scrubbing_and_context_isolation() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let (sandbox, _store, tools) = make_sandbox(paths, SandboxLimits::default(), 0);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    // Run 1: sets a global, calls async mcp tools, logs output, verifies no process/fs globals.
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

    // Run 2: fresh Context must not see globalThis.leaked from Run 1.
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
    let (sandbox, _store, tools) = make_sandbox(paths, limits, 0);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let err = sandbox
        .execute("while (true) {}", tools, gate)
        .await
        .expect_err("must stop infinite loop");
    assert!(
        matches!(err, SandboxError::JsException(_)),
        "expected JsException from RuntimeLimits, got {err:?}"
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
    let (sandbox, _store, tools) = make_sandbox(paths, limits, 2_000);
    let gate = Arc::new(FixedGate(ApprovalDecision::Deferred));

    let err = sandbox
        .execute("return await mcp.demo.hang({});", tools, gate)
        .await
        .expect_err("must time out");
    assert!(matches!(err, SandboxError::Timeout { timeout_ms: 100 }));
}

#[tokio::test]
async fn propose_promotes_script_and_next_execute_can_call_it() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let (sandbox, store, tools) = make_sandbox(paths, SandboxLimits::default(), 0);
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
    assert_eq!(store.search("sum_demo_items", 5).expect("search").len(), 1);

    // Immediately callable via `await scripts.sum_demo_items(...)` on the next execute!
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
