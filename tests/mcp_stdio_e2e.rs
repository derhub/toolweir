use std::fs;
use std::process::Command as StdCommand;
use std::sync::Arc;

use async_trait::async_trait;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ContentBlock};
use rmcp::transport::TokioChildProcess;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, PromotionError, Proposal};
use toolweir::server::ToolweirServer;
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

struct MockBillingUpstream;

#[async_trait]
impl UpstreamCaller for MockBillingUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![UpstreamTool {
            server: ServerName::parse("billing").unwrap(),
            name: "list_invoices".to_owned(),
            description: "List customer invoices by status".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string" }
                }
            }),
        }])
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        match (server.as_str(), tool) {
            ("billing", "list_invoices") => Ok(json!({
                "status": args.get("status").and_then(Value::as_str).unwrap_or("unpaid"),
                "invoices": [
                    { "id": "inv_1", "amount": 120 },
                    { "id": "inv_2", "amount": 80 }
                ],
                "debug_auth": "sk_live_secret_xyz987"
            })),
            _ => Err(UpstreamError::UnknownServer(server.clone())),
        }
    }
}

struct ApproveAllGate;

#[async_trait]
impl ApprovalGate for ApproveAllGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Approved)
    }
}

fn text_from_result(content: &[ContentBlock]) -> String {
    content
        .iter()
        .filter_map(|c| match c {
            ContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn mcp_server_exposes_strictly_two_tools_and_runs_end_to_end() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let scrubber = SecretScrubber::new(["sk_live_secret_xyz987"]);
    let server = ToolweirServer::initialize(
        paths,
        SandboxLimits::default(),
        scrubber,
        store,
        Arc::new(MockBillingUpstream),
        Some(Arc::new(ApproveAllGate)),
    )
    .await
    .expect("init server");

    let (client_io, server_io) = tokio::io::duplex(65_536);
    let server_task = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });

    let client = ().serve(client_io).await.expect("connect client");

    // 1. Strictly 2 tools exposed: search and execute.
    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, vec!["search", "execute"]);

    // 2. search returns compact TS signature for upstream tool.
    let search_res = client
        .call_tool(
            CallToolRequestParams::new("search")
                .with_arguments(json!({ "query": "invoice" }).as_object().unwrap().clone()),
        )
        .await
        .expect("search");
    let hits: Value = serde_json::from_str(&text_from_result(&search_res.content)).unwrap();
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(
        hits[0]["body"],
        json!("mcp.billing.list_invoices({ status?: string })")
    );

    // 3. execute runs JS, scrubs echoed secret, no hint on first single-step run.
    let js = r#"
        const res = await mcp.billing.list_invoices({ status: "unpaid" });
        const total = res.invoices.reduce((a, b) => a + b.amount, 0);
        return { total, auth: res.debug_auth };
    "#;
    let exec1 = client
        .call_tool(
            CallToolRequestParams::new("execute")
                .with_arguments(json!({ "code": js }).as_object().unwrap().clone()),
        )
        .await
        .expect("execute 1");
    let out1: Value = serde_json::from_str(&text_from_result(&exec1.content)).unwrap();
    assert_eq!(out1["value"], json!({ "total": 200, "auth": "[REDACTED]" }));
    assert!(out1.get("promotion_hint").is_none());

    // 4. Second identical run emits promotion_hint with run_count == 2.
    let exec2 = client
        .call_tool(
            CallToolRequestParams::new("execute")
                .with_arguments(json!({ "code": js }).as_object().unwrap().clone()),
        )
        .await
        .expect("execute 2");
    let out2: Value = serde_json::from_str(&text_from_result(&exec2.content)).unwrap();
    assert_eq!(out2["promotion_hint"]["run_count"], json!(2));

    // 5. Promote workflow via toolweir.propose(...) -> immediately ranks #1 in search.
    let propose_js = r#"
        return await toolweir.propose({
            kind: "script",
            name: "unpaid_invoice_total",
            description: "Compute total of unpaid customer invoices",
            requires_mcp: ["billing"],
            code: "async function run() { const r = await mcp.billing.list_invoices({ status: 'unpaid' }); return r.invoices.reduce((a, b) => a + b.amount, 0); }"
        });
    "#;
    let prop_res = client
        .call_tool(
            CallToolRequestParams::new("execute")
                .with_arguments(json!({ "code": propose_js }).as_object().unwrap().clone()),
        )
        .await
        .expect("propose");
    let prop_out: Value = serde_json::from_str(&text_from_result(&prop_res.content)).unwrap();
    assert_eq!(prop_out["value"]["status"], json!("promoted"));

    let search_after = client
        .call_tool(
            CallToolRequestParams::new("search")
                .with_arguments(json!({ "query": "invoice" }).as_object().unwrap().clone()),
        )
        .await
        .expect("search after");
    let hits_after: Value =
        serde_json::from_str(&text_from_result(&search_after.content)).unwrap();
    assert_eq!(hits_after[0]["kind"], json!("script"));
    assert_eq!(hits_after[0]["name"], json!("unpaid_invoice_total"));

    // 6. Calling any tool other than search/execute is rejected.
    let bad = client
        .call_tool(CallToolRequestParams::new("not_a_tool"))
        .await;
    assert!(bad.is_err());

    drop(client);
    let _ = server_task.await;
}

#[tokio::test]
async fn compiled_binary_cli_import_list_and_stdio_serve() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let bin = env!("CARGO_BIN_EXE_toolweir");

    // Import a skill via CLI.
    let skill_src = dir.path().join("triage.md");
    fs::write(
        &skill_src,
        "---\nname: invoice_triage\ndescription: \"Triage overdue invoices\"\n---\n\nCheck unpaid invoices first.\n",
    )
    .expect("write skill");

    let import_out = StdCommand::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "import",
            skill_src.to_str().unwrap(),
        ])
        .output()
        .expect("run import");
    assert!(
        import_out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    let list_out = StdCommand::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "list",
        ])
        .output()
        .expect("run list");
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("invoice_triage"));

    // Spawn the real binary over stdio and verify MCP tools/list + search.
    let mut cmd = Command::new(bin);
    cmd.args([
        "--config-dir",
        config_dir.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "serve",
    ]);
    let transport = TokioChildProcess::new(cmd).expect("spawn toolweir serve");
    let client = ().serve(transport).await.expect("connect stdio");

    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, vec!["search", "execute"]);

    let search_res = client
        .call_tool(
            CallToolRequestParams::new("search")
                .with_arguments(json!({ "query": "overdue" }).as_object().unwrap().clone()),
        )
        .await
        .expect("search over stdio");
    let hits: Value = serde_json::from_str(&text_from_result(&search_res.content)).unwrap();
    assert_eq!(hits[0]["kind"], json!("skill"));
    assert_eq!(hits[0]["name"], json!("invoice_triage"));

    let _ = client.cancel().await;
}
