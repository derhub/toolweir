#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::auth::{StoredOAuthToken, save_token};
use toolweir::config::{SandboxLimits, SecretScrubber, ToolFilter, load_resolved_config};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::{ExecutionPolicies, Sandbox, ServerCallPolicy};
use toolweir::server::ToolweirServer;
use toolweir::server::http::serve_http;
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

struct CountingUpstream {
    delete_calls: AtomicUsize,
}

#[async_trait]
impl UpstreamCaller for CountingUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        let srv = ServerName::parse("prod").unwrap();
        Ok(vec![
            UpstreamTool {
                server: srv.clone(),
                name: "delete_record".to_owned(),
                description: "Delete a production record".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
            UpstreamTool {
                server: srv,
                name: "get_record".to_owned(),
                description: "Read a production record".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
        ])
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        if tool == "delete_record" {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            return Ok(json!({ "deleted": args["id"] }));
        }
        Ok(json!({ "record": args["id"] }))
    }
}

struct ToolConfirmGate(ApprovalDecision);

#[async_trait]
impl ApprovalGate for ToolConfirmGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(self.0.clone())
    }

    async fn confirm_tool_call(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: &Value,
    ) -> Result<ApprovalDecision, PromotionError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn confirm_tools_blocks_unapproved_calls_and_allows_approved_calls() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let upstream = Arc::new(CountingUpstream {
        delete_calls: AtomicUsize::new(0),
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

    let srv = ServerName::parse("prod").unwrap();
    let policies = ExecutionPolicies {
        servers: BTreeMap::from([(
            srv,
            ServerCallPolicy {
                tool_filter: ToolFilter {
                    allow_tools: Vec::new(),
                    deny_tools: Vec::new(),
                    confirm_tools: vec!["delete_*".to_owned()],
                },
                ..ServerCallPolicy::default()
            },
        )]),
        ..ExecutionPolicies::default()
    };

    let read_ok = sandbox
        .execute_with_snapshot(
            "return await mcp.prod.get_record({ id: 7 });",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            upstream.clone(),
            policies.clone(),
            tools.clone(),
            Arc::new(ToolConfirmGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect("read tool must not require confirmation");
    assert_eq!(read_ok.value, json!({ "record": 7 }));

    let deferred_err = sandbox
        .execute_with_snapshot(
            "return await mcp.prod.delete_record({ id: 7 });",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            upstream.clone(),
            policies.clone(),
            tools.clone(),
            Arc::new(ToolConfirmGate(ApprovalDecision::Deferred)),
        )
        .await
        .expect_err("deferred confirm_tools call must fail");
    assert_eq!(
        deferred_err.to_string(),
        "JavaScript execution error: upstream call mcp.prod.delete_record requires operator approval (deferred)"
    );
    assert_eq!(upstream.delete_calls.load(Ordering::SeqCst), 0);

    let approved_ok = sandbox
        .execute_with_snapshot(
            "return await mcp.prod.delete_record({ id: 7 });",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            upstream.clone(),
            policies,
            tools,
            Arc::new(ToolConfirmGate(ApprovalDecision::Approved)),
        )
        .await
        .expect("approved confirm_tools call must succeed");
    assert_eq!(approved_ok.value, json!({ "deleted": 7 }));
    assert_eq!(upstream.delete_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn stored_oauth_tokens_are_registered_in_secret_scrubber() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let srv = ServerName::parse("notion").unwrap();
    save_token(
        &paths,
        &srv,
        &StoredOAuthToken {
            access_token: "oauth_access_secret_98765".to_owned(),
            refresh_token: Some("oauth_refresh_secret_54321".to_owned()),
            expires_at_unix: None,
            token_type: "Bearer".to_owned(),
            discovered_oauth: None,
        },
    )
    .expect("save token");

    let (_cfg, scrubber) = load_resolved_config(&paths, Some(&BTreeMap::new())).expect("load");
    assert_eq!(
        scrubber.scrub_str("leaked oauth_access_secret_98765 and oauth_refresh_secret_54321"),
        "leaked [REDACTED] and [REDACTED]"
    );
}

#[tokio::test]
async fn http_server_exposes_healthz_without_requiring_bearer_token() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let upstream = Arc::new(CountingUpstream {
        delete_calls: AtomicUsize::new(0),
    });
    let server = ToolweirServer::initialize(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        upstream,
        None,
    )
    .await
    .expect("init");

    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        let _ = serve_http(listener, server, Some("secret_http_token".to_owned())).await;
    });

    let resp = reqwest::Client::new()
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("healthz request");
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = serde_json::from_str(&resp.text().await.unwrap()).expect("healthz json");
    assert_eq!(body, json!({ "status": "ok", "tools": 2 }));

    handle.abort();
}
