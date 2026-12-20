use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ContentBlock};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::server::ToolweirServer;
use toolweir::server::http::{HttpBindConfig, HttpServerError, serve_http, validate_bind_addr};
use toolweir::store::Store;
use toolweir::types::AppPaths;
use toolweir::upstream::RmcpUpstreamPool;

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

#[test]
fn non_loopback_bind_is_refused_unless_opted_in() {
    let any_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);
    let err = validate_bind_addr(&HttpBindConfig {
        addr: any_addr,
        allow_non_loopback: false,
        bearer_token: None,
    })
    .expect_err("must reject 0.0.0.0 without opt-in");
    assert_eq!(err, HttpServerError::NonLoopbackRefused(any_addr));

    validate_bind_addr(&HttpBindConfig {
        addr: any_addr,
        allow_non_loopback: true,
        bearer_token: None,
    })
    .expect("must allow with opt-in");

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);
    validate_bind_addr(&HttpBindConfig {
        addr: loopback,
        allow_non_loopback: false,
        bearer_token: None,
    })
    .expect("must allow loopback");
}

#[tokio::test]
async fn streamable_http_server_enforces_bearer_auth_and_runs_mcp_tools() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let server = ToolweirServer::initialize(
        paths,
        SandboxLimits::default(),
        SecretScrubber::default(),
        store,
        Arc::new(RmcpUpstreamPool::empty()),
        None,
    )
    .await
    .expect("init server");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let token = "test_bearer_token_42".to_owned();

    let server_handle = tokio::spawn(serve_http(listener, server, Some(token.clone())));

    // 1. Missing or wrong Bearer token returns 401; unknown path returns 404.
    let http_client = reqwest::Client::new();
    let base_url = format!("http://{addr}");

    let not_found = http_client
        .get(format!("{base_url}/other"))
        .send()
        .await
        .expect("get /other");
    assert_eq!(not_found.status(), reqwest::StatusCode::NOT_FOUND);

    let unauth = http_client
        .post(format!("{base_url}/mcp"))
        .send()
        .await
        .expect("post /mcp without auth");
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let wrong_auth = http_client
        .post(format!("{base_url}/mcp"))
        .bearer_auth("wrong_token")
        .send()
        .await
        .expect("post /mcp wrong auth");
    assert_eq!(wrong_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Real rmcp StreamableHttpClientTransport with valid Bearer token connects and runs tools.
    let mcp_url = format!("{base_url}/mcp");
    let cfg = StreamableHttpClientTransportConfig::with_uri(mcp_url).auth_header(token);
    let transport = StreamableHttpClientTransport::from_config(cfg);
    let client = ().serve(transport).await.expect("connect streamable http");

    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, vec!["search", "execute"]);

    let exec_res = client
        .call_tool(
            CallToolRequestParams::new("execute").with_arguments(
                json!({ "code": "console.log('via http'); return { ok: true, n: 21 * 2 };" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("execute over http");

    let parsed: Value = serde_json::from_str(&text_from_result(&exec_res.content)).unwrap();
    assert_eq!(parsed["value"], json!({ "ok": true, "n": 42 }));
    assert_eq!(parsed["logs"], json!(["via http"]));

    let _ = client.cancel().await;
    server_handle.abort();
}
