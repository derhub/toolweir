#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::FixedGate;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::trust::{approve_project, read_project};
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, Promoter, Proposal, ProposalKind};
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
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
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
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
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
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect_err("tampered script must be rejected");
    assert_eq!(
        err.to_string(),
        "sandbox worker thread failed: script 'safe_calc' failed integrity check (expected sha256 3775c39c9d99dbc8807a553629412be79f7d7b55ff3c3685c5ae20ef7f8a42d4, got 56c1e6b3c75c21abd387d848dfb2f90e4f3a6b2d4776992323f6425dee5a919b)"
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
    let records: Vec<(Value, Value)> = lines
        .iter()
        .map(|line| {
            let record: Value = serde_json::from_str(line).expect("json line");
            (
                record["duration_ms"].clone(),
                record["error_summary"].clone(),
            )
        })
        .collect();
    assert_eq!(
        records,
        vec![(json!(48), json!("boom")), (json!(12), Value::Null)]
    );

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
    let (latency, records) = text.split_once('\n').expect("latency line");
    // Nearest-rank over [12, 48]: p50 is rank ceil(1.0) = 1, p95 is rank ceil(1.9) = 2.
    assert_eq!(latency, "Latency (last 2 runs): p50=12ms, p95=48ms");
    assert_eq!(
        records,
        "#2 [ERR] 48ms  mcp.a.c\n  error: boom\n#1 [OK ] 12ms  mcp.a.b\n"
    );
}

fn integrity_sandbox(paths: &AppPaths) -> Sandbox {
    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let upstream = Arc::new(QuotaUpstream {
        calls: AtomicUsize::new(0),
    });
    let limits = SandboxLimits {
        verify_script_integrity: true,
        ..SandboxLimits::default()
    };
    Sandbox::new(
        paths.clone(),
        limits,
        SecretScrubber::new(Vec::<String>::new()),
        store,
        upstream,
        promoter,
    )
}

#[tokio::test]
async fn integrity_skips_approved_project_script() {
    let dir = tempdir().expect("tempdir");
    let project_root = dir.path().join("repo");
    let project_scripts = project_root.join(".toolweir/scripts");
    fs::create_dir_all(&project_scripts).expect("project scripts dir");
    let paths = AppPaths::from_root(&dir.path().join("global"))
        .with_project_dir(Some(project_root.clone()));
    paths.ensure_dirs().expect("dirs");
    fs::write(
        project_scripts.join("greet.toml"),
        "name = \"greet\"\ndescription = \"Project greet\"\n",
    )
    .expect("project toml");
    fs::write(
        project_scripts.join("greet.js"),
        "async function run() { return 'project'; }\n",
    )
    .expect("project js");
    let project = read_project(&project_root)
        .expect("read project")
        .expect("project files");
    approve_project(&paths, &project).expect("approve project");

    let out = integrity_sandbox(&paths)
        .execute(
            "return await scripts.greet();",
            vec![],
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("approved project script must run");

    assert_eq!(out.value, json!("project"));
}

#[tokio::test]
async fn import_records_integrity_hash() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");
    let manifest = dir.path().join("x.toml");
    fs::write(&manifest, "name = \"x\"\ndescription = \"X\"\n").expect("toml");
    fs::write(
        dir.path().join("x.js"),
        "async function run() { return 7; }\n",
    )
    .expect("js");

    let out = Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "import",
            manifest.to_str().unwrap(),
        ])
        .output()
        .expect("import");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sandbox = integrity_sandbox(&paths);
    let ok = sandbox
        .execute(
            "return await scripts.x();",
            vec![],
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("imported script must pass");
    assert_eq!(ok.value, json!(7));

    fs::write(
        paths.scripts_dir().join("x.js"),
        "async function run() { return 8; }\n",
    )
    .expect("tamper");
    let err = sandbox
        .execute(
            "return await scripts.x();",
            vec![],
            Arc::new(FixedGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect_err("tampered script must be rejected");

    assert_eq!(
        err.to_string(),
        "sandbox worker thread failed: script 'x' failed integrity check (expected sha256 0365f41c8dbd0c2ea9765fef2a9a7d902feede876a2e09623a53cd3fc0538e96, got 405f7cd1d9b26d77c4e46a4773bb4c0d4f8125f524c3cd66f9832e4570d0ce47)"
    );
}
