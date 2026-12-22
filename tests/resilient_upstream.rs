#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::config::{
    CircuitBreakerConfig, RetryPolicy, SandboxLimits, SecretScrubber, ToolFilter,
    UpstreamServerConfig, UpstreamTransport,
};
use toolweir::server::ToolweirServer;
use toolweir::store::{CachedToolRecord, Store};
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{
    ResilientUpstreamConnector, RmcpUpstreamPool, ServerStatus, UpstreamCaller,
};

const MINI_MCP_PY: &str = r#"import json, os, sys

marker = os.environ.get("SPAWN_MARKER_FILE")
if marker:
    with open(marker, "a") as f:
        f.write(str(os.getpid()) + "\n")

crash_after_one = os.environ.get("CRASH_AFTER_FIRST_CALL") == "1"
calls = 0

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mini", "version": "0.1.0"},
            },
        }
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "ping_pid",
                        "description": "Return current process PID",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            },
        }
    elif method == "tools/call":
        calls += 1
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "content": [{"type": "text", "text": json.dumps({"pid": os.getpid(), "call": calls})}]
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
        if crash_after_one and calls == 1:
            sys.exit(0)
        continue
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;

fn stdio_server_cfg(
    script_path: &std::path::Path,
    env: BTreeMap<String, String>,
    required: bool,
    lazy: bool,
) -> UpstreamServerConfig {
    UpstreamServerConfig {
        transport: UpstreamTransport::Stdio {
            command: "python3".to_owned(),
            args: vec![script_path.to_str().unwrap().to_owned()],
            env,
        },
        retry: RetryPolicy::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        tool_filter: ToolFilter::default(),
        required,
        lazy,
        oauth: None,
        max_calls_per_minute: 0,
    }
}

#[tokio::test]
async fn http_upstream_forwards_custom_headers_and_bearer_auth() {
    let captured: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    let cap_clone = Arc::clone(&captured);

    let server_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let cap = Arc::clone(&cap_clone);
            let _ = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req: Request<Incoming>| {
                        let cap = Arc::clone(&cap);
                        async move {
                            let mut map = cap.lock().unwrap();
                            for (k, v) in req.headers() {
                                if let Ok(s) = v.to_str() {
                                    map.insert(k.as_str().to_owned(), s.to_owned());
                                }
                            }
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Full::new(Bytes::from("capture only")))
                                    .unwrap(),
                            )
                        }
                    }),
                )
                .await;
        }
    });

    let srv = ServerName::parse("custom_http").unwrap();
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_owned(), "Bearer tok_123".to_owned());
    headers.insert("X-API-Key".to_owned(), "key_abc".to_owned());
    headers.insert("X-Tenant-Id".to_owned(), "tenant_42".to_owned());

    let servers = BTreeMap::from([(
        srv,
        UpstreamServerConfig {
            transport: UpstreamTransport::Http {
                url: format!("http://{addr}/mcp"),
                headers,
            },
            retry: RetryPolicy::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            tool_filter: ToolFilter::default(),
            required: true,
            lazy: false,
            oauth: None,
            max_calls_per_minute: 0,
        },
    )]);

    let _ = RmcpUpstreamPool::connect_all(&servers, None).await;
    let _ = server_task.await;

    let seen = captured.lock().unwrap();
    assert_eq!(
        seen.get("authorization").map(String::as_str),
        Some("Bearer tok_123")
    );
    assert_eq!(seen.get("x-api-key").map(String::as_str), Some("key_abc"));
    assert_eq!(
        seen.get("x-tenant-id").map(String::as_str),
        Some("tenant_42")
    );
}

#[tokio::test]
async fn resilient_pool_degrades_optional_failures_and_rejects_required_failures() {
    let dir = tempdir().expect("tempdir");
    let script = dir.path().join("mini_mcp.py");
    fs::write(&script, MINI_MCP_PY).expect("write py");

    let good = ServerName::parse("good").unwrap();
    let bad = ServerName::parse("bad").unwrap();

    let mut servers = BTreeMap::new();
    servers.insert(
        good.clone(),
        stdio_server_cfg(&script, BTreeMap::new(), false, false),
    );
    servers.insert(
        bad.clone(),
        UpstreamServerConfig {
            transport: UpstreamTransport::Stdio {
                command: "definitely_nonexistent_toolweir_binary_xyz".to_owned(),
                args: vec![],
                env: BTreeMap::new(),
            },
            retry: RetryPolicy::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            tool_filter: ToolFilter::default(),
            required: false,
            lazy: false,
            oauth: None,
            max_calls_per_minute: 0,
        },
    );

    let pool = RmcpUpstreamPool::connect_resilient(&servers, None)
        .await
        .expect("optional failure must not abort resilient connect");

    let statuses = pool.server_statuses().await;
    assert_eq!(statuses.get(&good), Some(&ServerStatus::Connected));
    assert_eq!(
        statuses.get(&bad),
        Some(&ServerStatus::Degraded(
            "failed to connect to upstream server bad: No such file or directory (os error 2)"
                .to_owned()
        ))
    );

    let tools = pool.list_tools().await.expect("list_tools");
    let listed: Vec<(&ServerName, &str)> =
        tools.iter().map(|t| (&t.server, t.name.as_str())).collect();
    assert_eq!(listed, vec![(&good, "ping_pid")]);

    servers.get_mut(&bad).unwrap().required = true;
    let err = RmcpUpstreamPool::connect_resilient(&servers, None)
        .await
        .err()
        .expect("required failure must abort startup");
    assert_eq!(
        err.to_string(),
        "failed to connect to upstream server bad: No such file or directory (os error 2)"
    );
}

#[tokio::test]
async fn lazy_server_defers_spawn_until_first_call_while_cached_tools_are_searchable() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let script = dir.path().join("mini_mcp.py");
    fs::write(&script, MINI_MCP_PY).expect("write py");
    let marker = dir.path().join("spawned.log");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let lazy_srv = ServerName::parse("lazy_demo").unwrap();
    store
        .upsert_cached_tools(
            &BTreeSet::from(["lazy_demo".to_owned()]),
            &[CachedToolRecord {
                server: "lazy_demo".to_owned(),
                name: "ping_pid".to_owned(),
                description: "Return current process PID".to_owned(),
                input_schema: json!({ "type": "object" }),
            }],
        )
        .expect("seed cache");

    let mut env = BTreeMap::new();
    env.insert(
        "SPAWN_MARKER_FILE".to_owned(),
        marker.to_str().unwrap().to_owned(),
    );
    let servers = BTreeMap::from([(
        lazy_srv.clone(),
        stdio_server_cfg(&script, env, false, true),
    )]);

    let server = ToolweirServer::initialize_deferred(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        Arc::clone(&store),
        servers.clone(),
        None,
        Arc::new(ResilientUpstreamConnector::default()),
        None,
    )
    .expect("deferred init");

    assert!(!marker.exists());
    let hits = store.search("ping_pid", 5).expect("search cached tool");
    let hit_names: Vec<&str> = hits.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(hit_names, vec!["ping_pid"]);

    let pool = RmcpUpstreamPool::connect_resilient(&servers, None)
        .await
        .expect("resilient connect");
    assert_eq!(
        pool.server_statuses().await.get(&lazy_srv),
        Some(&ServerStatus::Lazy)
    );
    assert!(!marker.exists());

    let res = pool
        .call_tool(&lazy_srv, "ping_pid", json!({}))
        .await
        .expect("lazy call should spawn and succeed");
    assert!(res["pid"].as_i64().unwrap() > 0);
    assert!(marker.exists());
    assert_eq!(
        pool.server_statuses().await.get(&lazy_srv),
        Some(&ServerStatus::Connected)
    );
    drop(server);
}

#[tokio::test]
async fn stdio_upstream_transparently_reconnects_after_child_exit() {
    let dir = tempdir().expect("tempdir");
    let script = dir.path().join("mini_mcp.py");
    fs::write(&script, MINI_MCP_PY).expect("write py");

    let srv = ServerName::parse("ephemeral").unwrap();
    let mut env = BTreeMap::new();
    env.insert("CRASH_AFTER_FIRST_CALL".to_owned(), "1".to_owned());
    let servers = BTreeMap::from([(srv.clone(), stdio_server_cfg(&script, env, false, false))]);

    let pool = RmcpUpstreamPool::connect_resilient(&servers, None)
        .await
        .expect("connect");

    let first = pool
        .call_tool(&srv, "ping_pid", json!({}))
        .await
        .expect("first call");
    let first_pid = first["pid"].as_i64().expect("first pid");

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let second = pool
        .call_tool(&srv, "ping_pid", json!({}))
        .await
        .expect("second call should reconnect transparently");
    let second_pid = second["pid"].as_i64().expect("second pid");
    assert_ne!(first_pid, second_pid);
}
