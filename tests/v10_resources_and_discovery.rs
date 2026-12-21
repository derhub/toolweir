use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::auth::discover_oauth_config;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::Sandbox;
use toolweir::store::{Store, ToolIndexEntry};
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{ServerStatus, UpstreamCaller, UpstreamError, UpstreamTool};

struct FullSpecMockUpstream;

#[async_trait]
impl UpstreamCaller for FullSpecMockUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![UpstreamTool {
            server: ServerName::parse("docs").unwrap(),
            name: "ping".to_owned(),
            description: "Ping docs server".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        Ok(json!({ "ok": true }))
    }

    async fn list_resources(&self, _server: &ServerName) -> Result<Value, UpstreamError> {
        Ok(json!([{ "uri": "docs://handbook", "name": "Handbook" }]))
    }

    async fn read_resource(&self, _server: &ServerName, uri: &str) -> Result<Value, UpstreamError> {
        Ok(json!({
            "uri": uri,
            "text": "Handbook content with leaked tok_secret_xyz999"
        }))
    }

    async fn list_prompts(&self, _server: &ServerName) -> Result<Value, UpstreamError> {
        Ok(json!([{ "name": "summarize_pr", "description": "Summarize a PR" }]))
    }

    async fn get_prompt(
        &self,
        _server: &ServerName,
        name: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        Ok(json!({
            "name": name,
            "messages": [{ "role": "user", "content": format!("Summarize #{}", args["pr"]) }]
        }))
    }

    async fn statuses(&self) -> BTreeMap<ServerName, ServerStatus> {
        BTreeMap::from([
            (ServerName::parse("docs").unwrap(), ServerStatus::Connected),
            (
                ServerName::parse("offline").unwrap(),
                ServerStatus::Degraded("connection refused".to_owned()),
            ),
        ])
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
async fn sandbox_exposes_resources_prompts_search_and_server_status() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    store
        .replace_tools(&[ToolIndexEntry {
            server: "docs".to_owned(),
            name: "ping".to_owned(),
            description: "Ping docs server".to_owned(),
            signature: "mcp.docs.ping()".to_owned(),
        }])
        .expect("index");

    let upstream: Arc<dyn UpstreamCaller> = Arc::new(FullSpecMockUpstream);
    let tools = upstream.list_tools().await.unwrap();
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let scrubber = SecretScrubber::new(["tok_secret_xyz999"]);
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        scrubber,
        store,
        upstream,
        promoter,
    );

    let out = sandbox
        .execute(
            r#"
            const resources = await mcp.docs.$resources.list();
            const doc = await mcp.docs.$resources.read(resources[0].uri);
            const prompts = await mcp.docs.$prompts.list();
            const prompt = await mcp.docs.$prompts.get(prompts[0].name, { pr: 42 });
            const hits = toolweir.search("ping", 5);
            const status = await toolweir.status();
            return {
                uri: doc.uri,
                text: doc.text,
                promptMsg: prompt.messages[0].content,
                firstHit: hits[0].name,
                status: status.servers
            };
            "#,
            tools,
            Arc::new(DeferGate),
        )
        .await
        .expect("execute");

    assert_eq!(out.value["uri"], json!("docs://handbook"));
    assert_eq!(
        out.value["text"],
        json!("Handbook content with leaked [REDACTED]")
    );
    assert_eq!(out.value["promptMsg"], json!("Summarize #42"));
    assert_eq!(out.value["firstHit"], json!("ping"));
    assert_eq!(
        out.value["status"],
        json!({
            "docs": "connected",
            "offline": "degraded: connection refused"
        })
    );
}

#[tokio::test]
async fn oauth_auto_discovery_follows_rfc9728_rfc8414_and_rfc7591() {
    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let base_clone = base.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let origin = base_clone.clone();
            let _ = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req: Request<Incoming>| {
                        let origin = origin.clone();
                        async move {
                            let (status, body) = match req.uri().path() {
                                "/.well-known/oauth-protected-resource" => (
                                    StatusCode::OK,
                                    json!({
                                        "authorization_servers": [origin],
                                        "scopes_supported": ["mcp:read", "mcp:write"]
                                    })
                                    .to_string(),
                                ),
                                "/.well-known/oauth-authorization-server" => (
                                    StatusCode::OK,
                                    json!({
                                        "authorization_endpoint": format!("{origin}/authorize"),
                                        "token_endpoint": format!("{origin}/token"),
                                        "registration_endpoint": format!("{origin}/register")
                                    })
                                    .to_string(),
                                ),
                                "/register" => (
                                    StatusCode::CREATED,
                                    json!({ "client_id": "dyn_client_toolweir_123" }).to_string(),
                                ),
                                _ => (StatusCode::NOT_FOUND, "not found".to_owned()),
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    }),
                )
                .await;
        }
    });

    let cfg = discover_oauth_config(&format!("{base}/mcp"), "http://127.0.0.1:43210/callback")
        .await
        .expect("discover");

    assert_eq!(cfg.authorization_url, format!("{base}/authorize"));
    assert_eq!(cfg.token_url, format!("{base}/token"));
    assert_eq!(cfg.client_id, "dyn_client_toolweir_123");
    assert_eq!(
        cfg.scopes,
        vec!["mcp:read".to_owned(), "mcp:write".to_owned()]
    );

    server_task.abort();
}
