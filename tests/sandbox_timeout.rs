use std::fs;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tempfile::tempdir;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::{ExecuteOutput, Sandbox, SandboxError};
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

const TIMEOUT_MS: u64 = 200;
/// Outer bound on one execute, so a timeout that never fires fails the test
/// instead of hanging the suite.
const GUARD: Duration = Duration::from_secs(10);

struct NoUpstream;

#[async_trait]
impl UpstreamCaller for NoUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(Vec::new())
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        Err(UpstreamError::CallFailed {
            server: server.clone(),
            tool: tool.to_owned(),
            reason: "no upstream".to_owned(),
        })
    }
}

struct FixedGate;

#[async_trait]
impl ApprovalGate for FixedGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Deferred)
    }
}

/// Runs `code` on its own runtime under `GUARD`. The runtime is shut down in the
/// background so a JS thread that is still spinning cannot block the test.
fn execute_guarded(code: &str, limits: SandboxLimits) -> Result<ExecuteOutput, SandboxError> {
    execute_guarded_with_scripts(code, limits, &[])
}

/// Like `execute_guarded`, with active scripts given as `(name, js)` pairs.
fn execute_guarded_with_scripts(
    code: &str,
    limits: SandboxLimits,
    scripts: &[(&str, &str)],
) -> Result<ExecuteOutput, SandboxError> {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");
    for (name, js) in scripts {
        let manifest = format!("name = \"{name}\"\ndescription = \"test\"\nrequires_mcp = []\n");
        fs::write(paths.scripts_dir().join(format!("{name}.toml")), manifest).expect("manifest");
        fs::write(paths.scripts_dir().join(format!("{name}.js")), js).expect("script");
    }
    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let promotion = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let sandbox = Sandbox::new(
        paths,
        limits,
        SecretScrubber::new(Vec::<String>::new()),
        store,
        Arc::new(NoUpstream),
        promotion,
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let guarded = rt.block_on(async {
        tokio::time::timeout(
            GUARD,
            sandbox.execute(code, Vec::new(), Arc::new(FixedGate)),
        )
        .await
    });
    rt.shutdown_background();
    guarded.expect("execute must return before the outer guard")
}

fn assert_timed_out(err: &SandboxError) {
    assert!(
        matches!(err, SandboxError::Timeout { timeout_ms } if *timeout_ms == TIMEOUT_MS),
        "got {err:?}"
    );
}

fn limits() -> SandboxLimits {
    SandboxLimits {
        timeout_ms: TIMEOUT_MS,
        ..SandboxLimits::default()
    }
}

#[test]
fn timeout_ends_self_requeuing_microtasks() {
    let err = execute_guarded(
        r#"
        const spin = () => { Promise.resolve().then(spin); };
        spin();
        await new Promise(() => {});
        "#,
        limits(),
    )
    .expect_err("must time out");
    assert_timed_out(&err);
}

#[test]
fn timeout_ends_long_first_synchronous_eval() {
    let limits = SandboxLimits {
        max_loop_iterations: u64::MAX,
        ..limits()
    };
    let err = execute_guarded("while (true) {}", limits).expect_err("must time out");
    assert_timed_out(&err);
}

#[test]
fn timeout_ends_nested_loops_each_under_the_loop_limit() {
    let err = execute_guarded(
        r#"
        function inner() { for (let j = 0; j < 90000; j++) {} }
        for (let i = 0; i < 90000; i++) { inner(); }
        return "finished";
        "#,
        limits(),
    )
    .expect_err("must time out");
    assert_timed_out(&err);
}

const NESTED_LOOPS: &str = r#"
    function inner() { for (let j = 0; j < 90000; j++) {} }
    for (let i = 0; i < 90000; i++) { inner(); }
    return "finished";
"#;

#[test]
fn timeout_ends_long_script_run_function() {
    let script = format!("async function run(args) {{ {NESTED_LOOPS} }}");
    let err = execute_guarded_with_scripts(
        "return await scripts.spin({});",
        limits(),
        &[("spin", &script)],
    )
    .expect_err("must time out");
    assert_timed_out(&err);
}

#[test]
fn timeout_ends_long_script_body() {
    let err = execute_guarded_with_scripts(
        "return await scripts.spin({});",
        limits(),
        &[("spin", NESTED_LOOPS)],
    )
    .expect_err("must time out");
    assert_timed_out(&err);
}

#[test]
fn script_with_syntax_error_fails_only_when_called() {
    let out = execute_guarded_with_scripts(
        r#"
        let broken;
        try { scripts.broken({}); } catch (e) { broken = `${e.name}: ${typeof e.message}`; }
        return { ok: await scripts.ok({ n: 2 }), broken };
        "#,
        limits(),
        &[
            ("broken", "return (;"),
            ("ok", "async function run(args) { return args.n * 3; }"),
        ],
    )
    .expect("broken script must not fail the run");
    assert_eq!(
        out.value,
        serde_json::json!({ "ok": 6, "broken": "SyntaxError: string" })
    );
}
