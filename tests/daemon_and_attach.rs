#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::daemon::DaemonProxyHandler;
use toolweir::server::ToolweirServer;
use toolweir::server::http::serve_http;
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

struct EchoUpstream;

#[async_trait]
impl UpstreamCaller for EchoUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![UpstreamTool {
            server: ServerName::parse("demo").unwrap(),
            name: "greet".to_owned(),
            description: "Greet a user".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        _tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        Ok(json!({ "hello": args["name"] }))
    }
}

#[tokio::test]
async fn daemon_proxy_attaches_to_shared_http_daemon_and_forwards_search_and_execute() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let server = ToolweirServer::initialize(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        Arc::new(EchoUpstream),
        None,
    )
    .await
    .expect("init");

    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let token = "daemon_secret_token_test";

    let daemon_task = tokio::spawn({
        let tok = token.to_owned();
        async move {
            let _ = serve_http(listener, server, Some(tok)).await;
        }
    });

    let proxy = DaemonProxyHandler::connect(addr, token)
        .await
        .expect("attach to daemon");

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("serve proxy");
        let _ = running.waiting().await;
    });

    let client = ().serve(client_io).await.expect("connect client to proxy");
    let tools = client.list_all_tools().await.expect("list_tools");
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert_eq!(names, vec!["search".to_owned(), "execute".to_owned()]);

    let exec_res = client
        .call_tool(
            CallToolRequestParams::new("execute").with_arguments(
                json!({ "code": "return await mcp.demo.greet({ name: 'shared' });" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("execute via daemon proxy");

    let text = exec_res
        .content
        .first()
        .and_then(|b| b.as_text())
        .map(|t| t.text.clone())
        .unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(parsed["value"], json!({ "hello": "shared" }));

    drop(client);
    proxy_task.abort();
    daemon_task.abort();
}
