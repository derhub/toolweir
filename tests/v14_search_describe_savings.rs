use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::Sandbox;
use toolweir::store::{Store, ToolIndexEntry};
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

struct TwoServerMock;

#[async_trait]
impl UpstreamCaller for TwoServerMock {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![
            UpstreamTool {
                server: ServerName::parse("github").unwrap(),
                name: "create_issue".to_owned(),
                description: "Create a GitHub issue".to_owned(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "repo": { "type": "string", "description": "owner/name" },
                        "title": { "type": "string" }
                    },
                    "required": ["repo", "title"]
                }),
            },
            UpstreamTool {
                server: ServerName::parse("linear").unwrap(),
                name: "create_issue".to_owned(),
                description: "Create a Linear issue".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
        ])
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        Ok(json!({ "ok": true }))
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
async fn search_supports_server_and_kind_filters_and_sandbox_describe_returns_full_schema() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    store
        .replace_tools(&[
            ToolIndexEntry {
                server: "github".to_owned(),
                name: "create_issue".to_owned(),
                description: "Create a GitHub issue".to_owned(),
                signature: "mcp.github.create_issue(args: { repo: string, title: string })"
                    .to_owned(),
            },
            ToolIndexEntry {
                server: "linear".to_owned(),
                name: "create_issue".to_owned(),
                description: "Create a Linear issue".to_owned(),
                signature: "mcp.linear.create_issue(args: {})".to_owned(),
            },
        ])
        .expect("index");

    let gh_only = store.search("server:github", 10).expect("gh filter");
    assert_eq!(gh_only.len(), 1);
    assert_eq!(gh_only[0].server.as_deref(), Some("github"));

    let linear_issues = store
        .search("server:linear kind:tool issue", 10)
        .expect("combined filter");
    assert_eq!(linear_issues.len(), 1);
    assert_eq!(linear_issues[0].server.as_deref(), Some("linear"));

    let no_scripts = store.search("kind:script", 10).expect("script filter");
    assert!(no_scripts.is_empty());

    store
        .record_context_saving("search", 20_000, 1_000)
        .expect("record savings");
    let stats = store.telemetry_stats(5).expect("stats");
    assert_eq!(stats.context_savings.events, 1);
    assert_eq!(stats.context_savings.estimated_tokens_saved, 4_750);
    assert_eq!(stats.context_savings.savings_percent, 95.0);

    let upstream: Arc<dyn UpstreamCaller> = Arc::new(TwoServerMock);
    let tools = upstream.list_tools().await.unwrap();
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        upstream,
        promoter,
    );

    let out = sandbox
        .execute(
            r#"
            const schema = toolweir.describe("github.create_issue");
            const missing = toolweir.describe("github.does_not_exist");
            return { required: schema.input_schema.required, missing };
            "#,
            tools,
            Arc::new(DeferGate),
        )
        .await
        .expect("describe");

    assert_eq!(out.value["required"], json!(["repo", "title"]));
    assert_eq!(out.value["missing"], json!(null));
}
