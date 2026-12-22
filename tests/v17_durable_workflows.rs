use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::{ExecuteOutput, ExecutionPolicies, Sandbox, SandboxError};
use toolweir::store::{RunOutcome, RunStatus, StepKind, StepOutcome, StepStatus, Store};
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

const SECRET: &str = "sk_live_abc123";
const OPS_TOOLS: [&str; 5] = ["charge", "fast", "slow", "hang", "cancel_run"];

/// Counts calls per tool. `slow` takes 100ms, `hang` 2s, and `cancel_run`
/// cancels the workflow run named by its `run_id` argument.
struct SpyUpstream {
    store: Arc<Store>,
    calls: Mutex<BTreeMap<String, usize>>,
}

#[async_trait]
impl UpstreamCaller for SpyUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(OPS_TOOLS
            .iter()
            .map(|name| UpstreamTool {
                server: ServerName::parse("ops").unwrap(),
                name: (*name).to_owned(),
                description: String::new(),
                input_schema: json!({ "type": "object" }),
            })
            .collect())
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        *self
            .calls
            .lock()
            .unwrap()
            .entry(tool.to_owned())
            .or_default() += 1;
        match tool {
            "slow" => tokio::time::sleep(Duration::from_millis(100)).await,
            "hang" => tokio::time::sleep(Duration::from_secs(2)).await,
            "cancel_run" => self
                .store
                .cancel_workflow(args["run_id"].as_str().unwrap())
                .unwrap(),
            _ => {}
        }
        Ok(json!({ "tool": tool }))
    }
}

struct DeferGate;

#[async_trait]
impl ApprovalGate for DeferGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Deferred)
    }
}

struct Harness {
    _dir: TempDir,
    db_file: std::path::PathBuf,
    store: Arc<Store>,
    spy: Arc<SpyUpstream>,
    sandbox: Sandbox,
    tools: Vec<UpstreamTool>,
    limits: SandboxLimits,
}

impl Harness {
    async fn new() -> Self {
        Self::with_timeout(SandboxLimits::default().timeout_ms).await
    }

    async fn with_timeout(timeout_ms: u64) -> Self {
        let dir = tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path());
        paths.ensure_dirs().unwrap();
        let db_file = paths.db_file();
        let store = Arc::new(Store::open(&db_file).unwrap());
        let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
        let spy = Arc::new(SpyUpstream {
            store: Arc::clone(&store),
            calls: Mutex::new(BTreeMap::new()),
        });
        let tools = spy.list_tools().await.unwrap();
        let limits = SandboxLimits {
            timeout_ms,
            ..SandboxLimits::default()
        };
        let sandbox = Sandbox::new(
            paths,
            limits.clone(),
            scrubber(),
            Arc::clone(&store),
            spy.clone(),
            promoter,
        );
        Self {
            _dir: dir,
            db_file,
            store,
            spy,
            sandbox,
            tools,
            limits,
        }
    }

    async fn exec(&self, code: &str) -> Result<ExecuteOutput, SandboxError> {
        self.exec_with(code, ExecutionPolicies::default()).await
    }

    async fn exec_with(
        &self,
        code: &str,
        policies: ExecutionPolicies,
    ) -> Result<ExecuteOutput, SandboxError> {
        self.sandbox
            .execute_with_snapshot(
                code,
                self.limits.clone(),
                scrubber(),
                self.spy.clone(),
                policies,
                self.tools.clone(),
                Arc::new(DeferGate),
            )
            .await
    }

    async fn value(&self, code: &str) -> Value {
        self.exec(code).await.unwrap().value
    }

    async fn error(&self, code: &str) -> String {
        self.exec(code).await.unwrap_err().to_string()
    }

    fn calls(&self) -> BTreeMap<String, usize> {
        self.spy.calls.lock().unwrap().clone()
    }

    fn status(&self, run_id: &str) -> RunStatus {
        self.store.inspect_workflow(run_id).unwrap().run.status
    }

    fn resolve(&self, run_id: &str, step: &str, value: Value) {
        self.store
            .resolve_step(run_id, step, &StepOutcome::Done(value))
            .unwrap();
    }
}

fn scrubber() -> SecretScrubber {
    SecretScrubber::new([SECRET])
}

fn counts(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()
}

fn suspended(run_id: &str, seq: u32, kind: &str, name: &str) -> Value {
    json!({ "workflow": { "run_id": run_id, "status": "suspended",
        "waiting": { "seq": seq, "kind": kind, "name": name, "wake_at_ms": null } } })
}

fn js_error(message: &str) -> String {
    format!("JavaScript execution error: Error: {message}")
}

#[tokio::test]
async fn replay_skips_done_steps_and_runs_only_the_step_after_the_signal() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("order-42", async (ctx) => {
            const a = await ctx.run("a", () => mcp.ops.charge({}));
            const b = await ctx.run("b", () => mcp.ops.fast({}));
            const approval = await ctx.waitForSignal("approve");
            const c = await ctx.run("c", () => mcp.ops.slow({}));
            return { a, b, approval, c };
        });
    "#;

    assert_eq!(
        h.value(code).await,
        suspended("order-42", 2, "signal", "approve")
    );
    assert_eq!(h.calls(), counts(&[("charge", 1), ("fast", 1)]));

    h.resolve("order-42", "approve", json!({ "ok": true }));

    assert_eq!(
        h.value(code).await,
        json!({ "a": { "tool": "charge" }, "b": { "tool": "fast" },
            "approval": { "ok": true }, "c": { "tool": "slow" } })
    );
    assert_eq!(
        h.calls(),
        counts(&[("charge", 1), ("fast", 1), ("slow", 1)])
    );
    assert_eq!(h.status("order-42"), RunStatus::Completed);
}

#[tokio::test]
async fn finally_around_a_suspension_never_runs() {
    let h = Harness::new().await;
    let out = h
        .exec(
            r#"
            return await toolweir.workflow("f1", async (ctx) => {
                try {
                    await Promise.all([
                        ctx.waitForSignal("s"),
                        toolweir.sleep(20).then(() => console.log("sibling ran")),
                    ]);
                } finally {
                    console.log("finally ran");
                    await mcp.ops.charge({});
                }
            });
            "#,
        )
        .await
        .unwrap();

    assert_eq!(
        (out.value, out.logs),
        (suspended("f1", 0, "signal", "s"), Vec::<String>::new())
    );
    assert_eq!(h.calls(), counts(&[]));
}

#[tokio::test]
async fn suspension_journals_an_in_flight_sibling_step_before_teardown() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("w1", async (ctx) => {
            await Promise.all([ctx.run("a", () => mcp.ops.slow({})), ctx.waitForSignal("s")]);
        });
    "#;

    assert_eq!(h.value(code).await, suspended("w1", 1, "signal", "s"));
    let journal = h.store.inspect_workflow("w1").unwrap().journal;
    let steps: Vec<(String, StepStatus, Option<Value>)> = journal
        .into_iter()
        .map(|e| (e.name, e.status, e.value))
        .collect();
    assert_eq!(
        steps,
        vec![
            (
                "a".to_owned(),
                StepStatus::Done,
                Some(json!({ "tool": "slow" }))
            ),
            ("s".to_owned(), StepStatus::Pending, None),
        ]
    );
}

#[tokio::test]
async fn settle_order_follows_issue_order_live_and_on_replay() {
    let h = Harness::new().await;
    let code = r#"
        const order = [];
        return await toolweir.workflow("s1", async (ctx) => {
            await Promise.all([
                ctx.run("a", () => mcp.ops.slow({})).then(() => order.push("a")),
                ctx.run("b", () => mcp.ops.fast({})).then(() => order.push("b")),
            ]);
            console.log(JSON.stringify(order));
            await ctx.waitForSignal("go");
            return order;
        });
    "#;

    let live = h.exec(code).await.unwrap();
    assert_eq!(live.logs, vec![r#"["a","b"]"#.to_owned()]);
    h.resolve("s1", "go", Value::Null);
    let replay = h.exec(code).await.unwrap();

    assert_eq!(
        (replay.value, replay.logs),
        (json!(["a", "b"]), vec![r#"["a","b"]"#.to_owned()])
    );
    assert_eq!(h.calls(), counts(&[("fast", 1), ("slow", 1)]));
}

#[tokio::test]
async fn pending_halt_after_timeout_suspends_without_calling_upstream_again() {
    let h = Harness::with_timeout(200).await;
    let code = r#"
        return await toolweir.workflow("p1", async (ctx) => {
            await ctx.run("slow-call", () => mcp.ops.hang({}));
            return "done";
        });
    "#;

    assert_eq!(
        h.error(code).await,
        "sandbox execution timed out after 200ms"
    );
    assert_eq!(h.status("p1"), RunStatus::Suspended);

    assert_eq!(h.value(code).await, suspended("p1", 0, "run", "slow-call"));
    assert_eq!(h.calls(), counts(&[("hang", 1)]));
}

#[tokio::test]
async fn diverge_when_a_branch_calls_a_different_step() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("d1", async (ctx) => {
            if (toolweir.kv.get("branch") === "b") {
                await ctx.run("b", () => 2);
            } else {
                await ctx.run("a", () => 1);
            }
            await ctx.waitForSignal("s");
            return "end";
        });
    "#;
    assert_eq!(h.value(code).await, suspended("d1", 1, "signal", "s"));
    h.store.kv_set("branch", &json!("b"), None).unwrap();

    let expected =
        "workflow run \"d1\" diverged at step 0: journal has run \"a\", script called run \"b\"";
    assert_eq!(h.error(code).await, expected);
    let run = h.store.inspect_workflow("d1").unwrap().run;
    assert_eq!(
        (run.status, run.error),
        (RunStatus::Failed, Some(expected.to_owned()))
    );
}

#[tokio::test]
async fn diverge_when_the_body_finishes_before_the_journal_ends() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("d2", async (ctx) => {
            await ctx.run("a", () => 1);
            if (toolweir.kv.get("short")) return "short";
            await ctx.run("b", () => 2);
            await ctx.waitForSignal("s");
            return "long";
        });
    "#;
    assert_eq!(h.value(code).await, suspended("d2", 2, "signal", "s"));
    h.store.kv_set("short", &json!(true), None).unwrap();

    assert_eq!(
        h.error(code).await,
        "workflow run \"d2\" diverged: body finished after 1 of 3 journaled steps"
    );
    assert_eq!(h.status("d2"), RunStatus::Failed);
}

#[tokio::test]
async fn secret_values_are_redacted_live_on_replay_and_in_every_workflow_row() {
    let h = Harness::new().await;
    let code = r#"
        const secret = ["sk_live", "abc123"].join("_");
        return await toolweir.workflow("sec1", async (ctx) => {
            const token = await ctx.run("token", () => ({ token: secret }));
            console.log("live " + (token.token === "[REDACTED]"));
            try {
                await ctx.run("boom", () => { throw new Error("bad " + secret); });
            } catch (e) {
                console.log("error " + (e.message === "bad [REDACTED]"));
            }
            const signal = await ctx.waitForSignal("s");
            return { token, signal, raw: secret };
        });
    "#;
    let live = h.exec(code).await.unwrap();
    assert_eq!(live.logs, vec!["live true", "error true"]);
    h.resolve("sec1", "s", json!("ok"));

    let replay = h.exec(code).await.unwrap();

    assert_eq!(
        (replay.value, replay.logs),
        (
            json!({ "token": { "token": "[REDACTED]" }, "signal": "ok", "raw": "[REDACTED]" }),
            vec!["live true".to_owned(), "error true".to_owned()]
        )
    );
    let rows = workflow_rows(&h.db_file);
    assert_eq!(rows.len(), 4);
    let leaked: Vec<&String> = rows.iter().filter(|row| row.contains(SECRET)).collect();
    assert_eq!(leaked, Vec::<&String>::new());
}

#[tokio::test]
async fn secret_literal_in_the_script_is_refused() {
    let h = Harness::new().await;

    assert_eq!(
        h.error(r#"return await toolweir.workflow("sec2", async () => "sk_live_abc123");"#)
            .await,
        js_error(
            "workflow script contains a resolved secret value; reference secrets through server config"
        )
    );
    assert_eq!(
        h.store.inspect_workflow("sec2").unwrap_err().to_string(),
        "workflow run \"sec2\" not found"
    );
}

/// Every `workflow_runs` and `workflow_journal` row, all columns as text.
fn workflow_rows(db_file: &std::path::Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(db_file).unwrap();
    let mut rows = Vec::new();
    for table in ["workflow_runs", "workflow_journal"] {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = stmt.column_count();
        let mut query = stmt.query([]).unwrap();
        while let Some(row) = query.next().unwrap() {
            let cells: Vec<String> = (0..columns)
                .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                .collect();
            rows.push(cells.join("|"));
        }
    }
    rows
}

#[tokio::test]
async fn guard_completed_run_returns_its_stored_result_without_running_steps() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("g1", async (ctx) => {
            return await ctx.run("a", () => mcp.ops.fast({}));
        });
    "#;
    assert_eq!(h.value(code).await, json!({ "tool": "fast" }));

    assert_eq!(h.value(code).await, json!({ "tool": "fast" }));
    assert_eq!(h.calls(), counts(&[("fast", 1)]));
}

#[tokio::test]
async fn guard_changed_script_names_the_stored_hash() {
    let h = Harness::new().await;
    let first = r#"return await toolweir.workflow("g2", async () => 1);"#;
    h.value(first).await;
    let sha: String = Sha256::digest(first.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    assert_eq!(
        h.error(r#"return await toolweir.workflow("g2", async () => 2);"#)
            .await,
        js_error(&format!(
            "workflow run \"g2\" was started by a different script (sha256 {sha}); use a new runId"
        ))
    );
}

#[tokio::test]
async fn guard_concurrent_execute_on_a_claimed_run_journals_nothing() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("g3", async (ctx) => {
            return await ctx.run("a", () => mcp.ops.charge({}));
        });
    "#;
    h.store
        .claim_workflow("g3", code, "another-call", 60_000)
        .unwrap();

    assert_eq!(
        h.error(code).await,
        js_error("workflow run \"g3\" is executing in another call; retry after it returns")
    );
    assert_eq!(h.store.inspect_workflow("g3").unwrap().journal, Vec::new());
    assert_eq!(h.calls(), counts(&[]));
}

#[tokio::test]
async fn guard_duplicate_step_name_fails() {
    let h = Harness::new().await;

    assert_eq!(
        h.error(
            r#"
            return await toolweir.workflow("g4", async (ctx) => {
                await ctx.run("x", () => 1);
                await ctx.run("x", () => 2);
            });
            "#
        )
        .await,
        js_error("workflow step name \"x\" is already used in run \"g4\"")
    );
}

#[tokio::test]
async fn guard_second_workflow_call_in_one_execute_fails() {
    let h = Harness::new().await;

    assert_eq!(
        h.error(
            r#"
            await toolweir.workflow("g5", async () => 1);
            return await toolweir.workflow("g6", async () => 2);
            "#
        )
        .await,
        js_error("toolweir.workflow may be called once per execute")
    );
}

#[tokio::test]
async fn sleep_suspends_until_its_wake_time_then_completes() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("t1", async (ctx) => {
            await ctx.sleep("t", 100);
            return "woke";
        });
    "#;

    let first = h.value(code).await;
    let wake_at_ms = first["workflow"]["waiting"]["wake_at_ms"].as_i64().unwrap();
    assert_eq!(
        first,
        json!({ "workflow": { "run_id": "t1", "status": "suspended",
            "waiting": { "seq": 0, "kind": "sleep", "name": "t", "wake_at_ms": wake_at_ms } } })
    );
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert_eq!(h.value(code).await, json!("woke"));
}

#[tokio::test]
async fn cancelled_run_starts_no_further_side_effect() {
    let h = Harness::new().await;

    assert_eq!(
        h.error(
            r#"
            return await toolweir.workflow("c1", async (ctx) => {
                await ctx.run("cancel", () => mcp.ops.cancel_run({ run_id: "c1" }));
                await ctx.run("charge", () => mcp.ops.charge({}));
                return "end";
            });
            "#
        )
        .await,
        js_error("workflow run \"c1\" is cancelled")
    );
    assert_eq!(h.calls(), counts(&[("cancel_run", 1)]));
    assert_eq!(h.status("c1"), RunStatus::Cancelled);
}

#[tokio::test]
async fn guard_dry_run_refuses_the_workflow_so_a_real_run_never_replays_stubs() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("dry1", async (ctx) => {
            return await ctx.run("a", () => mcp.ops.charge({}));
        });
    "#;
    let dry_run = ExecutionPolicies {
        dry_run: true,
        ..ExecutionPolicies::default()
    };

    assert_eq!(
        h.exec_with(code, dry_run).await.unwrap_err().to_string(),
        js_error("toolweir.workflow is disabled in dry-run mode")
    );
    assert_eq!(
        h.store.inspect_workflow("dry1").unwrap_err().to_string(),
        "workflow run \"dry1\" not found"
    );
    assert_eq!(h.value(code).await, json!({ "tool": "charge" }));
    assert_eq!(h.calls(), counts(&[("charge", 1)]));
}

#[tokio::test]
async fn non_json_step_result_fails_the_step_and_replay_throws_the_same_error() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("j1", async (ctx) => {
            const caught = await ctx.run("big", () => 10n).then(
                () => "resolved",
                (e) => `${e.constructor.name}: ${e.message}`,
            );
            console.log(caught);
            await ctx.waitForSignal("go");
            return caught;
        });
    "#;
    let thrown = "Error: workflow step result is not JSON: cannot convert bigint to JSON";

    let live = h.exec(code).await.unwrap();
    assert_eq!(
        (live.value, live.logs),
        (suspended("j1", 1, "signal", "go"), vec![thrown.to_owned()])
    );
    h.resolve("j1", "go", Value::Null);
    let replay = h.exec(code).await.unwrap();

    assert_eq!(
        (replay.value, replay.logs),
        (json!(thrown), vec![thrown.to_owned()])
    );
}

#[tokio::test]
async fn non_json_workflow_result_fails_the_run() {
    let h = Harness::new().await;
    let message = "workflow result is not JSON: cyclic object value";

    assert_eq!(
        h.error(
            r#"
            return await toolweir.workflow("j2", async () => {
                const o = {};
                o.self = o;
                return o;
            });
            "#
        )
        .await,
        js_error(message)
    );
    let run = h.store.inspect_workflow("j2").unwrap().run;
    assert_eq!(
        (run.status, run.error),
        (RunStatus::Failed, Some(message.to_owned()))
    );
}

#[tokio::test]
async fn nested_ctx_call_issued_synchronously_succeeds_live_and_diverges_on_replay() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("n1", async (ctx) => {
            const a = await ctx.run("a", () => ctx.run("b", () => mcp.ops.fast({})));
            await ctx.waitForSignal("s");
            return a;
        });
    "#;
    assert_eq!(h.value(code).await, suspended("n1", 2, "signal", "s"));
    h.resolve("n1", "s", Value::Null);

    assert_eq!(
        h.error(code).await,
        "workflow run \"n1\" diverged at step 1: journal has run \"b\", script called signal \"s\""
    );
}

#[tokio::test]
async fn nested_ctx_call_issued_after_an_await_never_settles_and_leaves_the_outer_step_pending() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("n2", async (ctx) => {
            return await ctx.run("a", async () => {
                await mcp.ops.fast({});
                return await ctx.run("b", () => mcp.ops.fast({}));
            });
        });
    "#;

    assert_eq!(h.error(code).await, "JavaScript promise did not settle");
    assert_eq!(h.value(code).await, suspended("n2", 0, "run", "a"));
    assert_eq!(h.calls(), counts(&[("fast", 2)]));
}

/// `await toolweir.workflow(...)` with a run id built by the JS expression `id`.
fn run_with_id(id: &str) -> String {
    format!(r#"return await toolweir.workflow({id}, async () => 1);"#)
}

#[tokio::test]
async fn secret_run_id_is_refused_without_being_echoed_or_stored() {
    let h = Harness::new().await;

    assert_eq!(
        h.error(&run_with_id(r#"["id", "sk_live", "abc123"].join("_")"#))
            .await,
        js_error(
            "workflow run id contains a resolved secret value; reference secrets through server config"
        )
    );
    assert_eq!(workflow_rows(&h.db_file), Vec::<String>::new());
}

#[tokio::test]
async fn secret_step_name_of_any_kind_is_refused_without_being_echoed_or_stored() {
    for call in [
        "ctx.run(name, () => mcp.ops.charge({}))",
        "ctx.sleep(name, 1)",
        "ctx.waitForSignal(name)",
    ] {
        let h = Harness::new().await;
        let code = format!(
            r#"
            const name = ["sk_live", "abc123"].join("_");
            return await toolweir.workflow("sn", async (ctx) => {{ await {call}; }});
            "#
        );

        assert_eq!(
            h.error(&code).await,
            js_error(
                "workflow step name contains a resolved secret value; reference secrets through server config"
            ),
            "{call}"
        );
        assert_eq!(h.store.inspect_workflow("sn").unwrap().journal, Vec::new());
        assert_eq!(h.calls(), counts(&[]), "{call}");
        let rows = workflow_rows(&h.db_file);
        assert!(!rows.iter().any(|row| row.contains(SECRET)), "{call}");
    }
}

#[tokio::test]
async fn divergence_error_scrubs_and_escapes_a_stored_step_name() {
    let h = Harness::new().await;
    let code = r#"
        return await toolweir.workflow("d3", async (ctx) => {
            await ctx.run("a", () => 1);
        });
    "#;
    // A row written around the sandbox guard.
    h.store.claim_workflow("d3", code, "seed", 60_000).unwrap();
    h.store
        .append_step(
            "d3",
            "seed",
            0,
            &format!("\u{1b}[2J{SECRET}"),
            StepKind::Run,
            None,
        )
        .unwrap();
    h.store
        .release_workflow("d3", "seed", &RunOutcome::Suspended)
        .unwrap();

    let expected = "workflow run \"d3\" diverged at step 0: journal has run \"\\u{1b}[2J[REDACTED]\", script called run \"a\"";
    assert_eq!(h.error(code).await, expected);
    assert_eq!(
        h.store.inspect_workflow("d3").unwrap().run.error,
        Some(expected.to_owned())
    );
}

#[tokio::test]
async fn run_id_with_control_characters_or_over_128_chars_is_refused() {
    let h = Harness::new().await;

    for (id, message) in [
        (
            r#""a\u001b[2J""#,
            "workflow run id must not contain control characters",
        ),
        (
            r#""a\nb""#,
            "workflow run id must not contain control characters",
        ),
        (
            r#""a\u009bb""#,
            "workflow run id must not contain control characters",
        ),
        (
            r#""x".repeat(129)"#,
            "workflow run id must be at most 128 characters",
        ),
    ] {
        assert_eq!(h.error(&run_with_id(id)).await, js_error(message), "{id}");
    }
    assert_eq!(workflow_rows(&h.db_file), Vec::<String>::new());
    // The limit counts characters, and the charset is otherwise unrestricted.
    assert_eq!(
        h.value(&run_with_id(r#""é /:".repeat(32)"#)).await,
        json!(1)
    );
}

#[tokio::test]
async fn step_name_with_control_characters_or_over_128_chars_is_refused() {
    for (name, message) in [
        (
            r#""a\tb""#,
            "workflow step name must not contain control characters",
        ),
        (
            r#""x".repeat(129)"#,
            "workflow step name must be at most 128 characters",
        ),
    ] {
        let h = Harness::new().await;
        let code = format!(
            r#"return await toolweir.workflow("cn", async (ctx) => {{ await ctx.run({name}, () => 1); }});"#
        );

        assert_eq!(h.error(&code).await, js_error(message), "{name}");
        assert_eq!(h.store.inspect_workflow("cn").unwrap().journal, Vec::new());
    }
}
