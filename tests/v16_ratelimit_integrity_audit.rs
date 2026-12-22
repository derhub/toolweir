use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{
    ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal, ProposalKind,
};
use toolweir::sandbox::{ExecutionPolicies, Sandbox, ServerCallPolicy};
use toolweir::store::Store;
use toolweir::types::{AppPaths, AssetName, ServerName};
use toolweir::upstream::{RateLimiter, UpstreamCaller, UpstreamError, UpstreamTool};

struct QuotaUpstream {
    calls: AtomicUsize,
}

#[async_trait]
impl UpstreamCaller for QuotaUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![UpstreamTool {
            server: ServerName::parse("api").unwrap(),
            name: "hit".to_owned(),
            description: "Call API".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(json!({ "n": n }))
    }
}

struct DeferGate;

#[async_trait]
impl ApprovalGate for DeferGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Deferred)
    }
}

#[tokio::test]
async fn rate_limiter_enforces_max_calls_per_minute_across_calls() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let upstream = Arc::new(QuotaUpstream {
        calls: AtomicUsize::new(0),
    });
    let tools = upstream.list_tools().await.unwrap();
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        upstream.clone(),
        promoter,
    );

    let srv = ServerName::parse("api").unwrap();
    let policies = ExecutionPolicies {
        servers: BTreeMap::from([(
            srv,
            ServerCallPolicy {
                max_calls_per_minute: 2,
                ..ServerCallPolicy::default()
            },
        )]),
        rate_limiter: Arc::new(RateLimiter::new()),
        ..ExecutionPolicies::default()
    };

    let out = sandbox
        .execute_with_snapshot(
            r#"
            const a = await mcp.api.hit({});
            const b = await mcp.api.hit({});
            const c = await mcp.api.hit({}).catch((e) => ({ err: String(e) }));
            return { a, b, c };
            "#,
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            upstream.clone(),
            policies,
            tools,
            Arc::new(DeferGate),
        )
        .await
        .expect("run");

    assert_eq!(out.value["a"], json!({ "n": 1 }));
    assert_eq!(out.value["b"], json!({ "n": 2 }));
    assert_eq!(
        out.value["c"]["err"],
        json!("rate limit exceeded for server 'api' (max 2 calls/min)")
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn script_integrity_check_detects_tampering_on_disk() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    promoter
        .commit_active(&Proposal {
            name: AssetName::parse("safe_calc").unwrap(),
            description: "Safe calc".to_owned(),
            inputs: BTreeMap::new(),
            requires_mcp: Vec::new(),
            kind: ProposalKind::Script {
                code: "async function run() { return 42; }\n".to_owned(),
            },
        })
        .expect("commit");

    let upstream = Arc::new(QuotaUpstream {
        calls: AtomicUsize::new(0),
    });
    let limits = SandboxLimits {
        verify_script_integrity: true,
        ..SandboxLimits::default()
    };
    let sandbox = Sandbox::new(
        paths.clone(),
        limits.clone(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        upstream,
        promoter,
    );

    let ok = sandbox
        .execute(
            "return await scripts.safe_calc();",
            vec![],
            Arc::new(DeferGate),
        )
        .await
        .expect("untampered script must pass");
    assert_eq!(ok.value, json!(42));

    fs::write(
        paths.scripts_dir().join("safe_calc.js"),
        "async function run() { return 999; }\n",
    )
    .expect("tamper");

    let err = sandbox
        .execute(
            "return await scripts.safe_calc();",
            vec![],
            Arc::new(DeferGate),
        )
        .await
        .expect_err("tampered script must be rejected");
    assert!(
        err.to_string()
            .contains("script 'safe_calc' failed integrity check"),
        "unexpected error: {err}"
    );
}

#[test]
fn history_export_writes_jsonl_and_reports_latency_percentiles() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Store::open(&paths.db_file()).expect("store");
    store
        .record_execution(12, true, &["mcp.a.b".to_owned()], None)
        .expect("rec 1");
    store
        .record_execution(48, false, &["mcp.a.c".to_owned()], Some("boom"))
        .expect("rec 2");

    let export_file = dir.path().join("audit.jsonl");
    let bin = env!("CARGO_BIN_EXE_toolweir");

    let export_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "history",
            "--export",
            export_file.to_str().unwrap(),
        ])
        .output()
        .expect("export");
    assert!(export_out.status.success());

    let raw = fs::read_to_string(&export_file).expect("read jsonl");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: Value = serde_json::from_str(lines[0]).expect("line 0 json");
    assert_eq!(first["duration_ms"], json!(48));
    assert_eq!(first["error_summary"], json!("boom"));

    let human = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "history",
        ])
        .output()
        .expect("human history");
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("Latency (last 2 runs): p50="));
}
