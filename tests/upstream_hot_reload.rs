#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::text_from_result;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::sync::Notify;
use toolweir::config::{SandboxLimits, SecretScrubber, UpstreamServerConfig, UpstreamTransport};
use toolweir::server::ToolweirServer;
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamConnector, UpstreamError, UpstreamTool};

struct DynamicMockPool {
    servers: Vec<ServerName>,
}

#[async_trait]
impl UpstreamCaller for DynamicMockPool {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(self
            .servers
            .iter()
            .map(|srv| UpstreamTool {
                server: srv.clone(),
                name: "ping".to_owned(),
                description: format!("Ping {srv}"),
                input_schema: json!({ "type": "object" }),
            })
            .collect())
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        if self.servers.contains(server) && tool == "ping" {
            return Ok(json!({ "pong": server.as_str() }));
        }
        Err(UpstreamError::UnknownServer(server.clone()))
    }
}

struct CountingConnector {
    connect_calls: AtomicUsize,
}

#[async_trait]
impl UpstreamConnector for CountingConnector {
    async fn connect(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        _proxy_url: Option<&str>,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        self.connect_calls.fetch_add(1, Ordering::SeqCst);
        let broken = ServerName::parse("broken").unwrap();
        if servers.contains_key(&broken) {
            return Err(UpstreamError::Connect {
                server: broken,
                reason: "simulated connection failure".to_owned(),
            });
        }
        Ok(Arc::new(DynamicMockPool {
            servers: servers.keys().cloned().collect(),
        }))
    }
}

#[tokio::test]
async fn upstream_hot_reload_adds_removes_skips_unchanged_and_preserves_on_error() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let alpha = ServerName::parse("alpha").unwrap();
    let initial_servers = BTreeMap::from([(
        alpha.clone(),
        UpstreamServerConfig {
            transport: UpstreamTransport::Stdio {
                command: "echo".to_owned(),
                args: vec![],
                env: BTreeMap::new(),
            },
            retry: Default::default(),
            circuit_breaker: Default::default(),
            tool_filter: Default::default(),
            required: false,
            lazy: false,
            oauth: None,
            max_calls_per_minute: 0,
        },
    )]);

    fs::write(
        paths.config_file(),
        r#"
[sandbox]
max_loop_iterations = 5000

[servers.alpha]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("write initial config");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let connector = Arc::new(CountingConnector {
        connect_calls: AtomicUsize::new(0),
    });
    let initial_pool: Arc<dyn UpstreamCaller> = Arc::new(DynamicMockPool {
        servers: vec![alpha.clone()],
    });

    let server = ToolweirServer::initialize_with_connector(
        paths.clone(),
        SandboxLimits {
            max_loop_iterations: 5000,
            ..SandboxLimits::default()
        },
        SecretScrubber::default(),
        Arc::clone(&store),
        initial_pool,
        initial_servers,
        None,
        Some(connector.clone()),
        None,
    )
    .await
    .expect("init server");

    fs::write(
        paths.config_file(),
        r#"
[sandbox]
max_loop_iterations = 9000

[servers.alpha]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("write sandbox-only edit");

    let summary1 = server.reload_from_disk_async().await.expect("reload 1");
    assert!(!summary1.upstreams_reloaded);
    assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 0);
    assert_eq!(server.current_limits().max_loop_iterations, 9000);

    fs::write(
        paths.config_file(),
        r#"
[sandbox]
max_loop_iterations = 9000

[servers.alpha]
transport = "stdio"
command = "echo"

[servers.beta]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("write add beta");

    let summary2 = server.reload_from_disk_async().await.expect("reload 2");
    assert!(summary2.upstreams_reloaded);
    assert_eq!(summary2.tools_count, 2);
    assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 1);
    let beta: Vec<String> = store
        .search("beta", 5)
        .expect("search beta")
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(beta, vec!["ping"]);

    let (client_io, server_io) = tokio::io::duplex(65_536);
    let srv_clone = server.clone();
    let srv_task = tokio::spawn(async move {
        let running = srv_clone.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let client = ().serve(client_io).await.expect("connect");

    let exec_beta = client
        .call_tool(
            CallToolRequestParams::new("execute").with_arguments(
                json!({ "code": "return await mcp.beta.ping({});" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("call beta");
    let out: Value = serde_json::from_str(&text_from_result(&exec_beta.content)).unwrap();
    assert_eq!(out["value"], json!({ "pong": "beta" }));

    fs::write(
        paths.config_file(),
        r#"
[servers.broken]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("write broken");

    let err = server
        .reload_from_disk_async()
        .await
        .expect_err("broken upstream must fail reload");
    assert_eq!(
        err.to_string(),
        "failed to connect to upstream server broken: simulated connection failure"
    );
    let current: Vec<String> = server.current_tools().into_iter().map(|t| t.name).collect();
    assert_eq!(current, vec!["ping", "ping"]);
    let kept: Vec<String> = store
        .search("beta", 5)
        .expect("search beta still there")
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(kept, vec!["ping"]);

    fs::write(
        paths.config_file(),
        r#"
[servers.alpha]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("write remove beta");

    let summary4 = server.reload_from_disk_async().await.expect("reload 4");
    assert!(summary4.upstreams_reloaded);
    assert_eq!(summary4.tools_count, 1);
    assert!(
        store
            .search("beta", 5)
            .expect("search beta gone")
            .is_empty()
    );

    drop(client);
    let _ = srv_task.await;
}

/// Holds the first connect until `release`, so a reload can land while it is in flight.
#[derive(Default)]
struct HeldFirstConnector {
    connect_calls: AtomicUsize,
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl UpstreamConnector for HeldFirstConnector {
    async fn connect(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        _proxy_url: Option<&str>,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        if self.connect_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.entered.notify_one();
            self.release.notified().await;
        }
        Ok(Arc::new(DynamicMockPool {
            servers: servers.keys().cloned().collect(),
        }))
    }
}

#[tokio::test]
async fn refresh_after_reload_keeps_reloaded_upstreams() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let alpha = ServerName::parse("alpha").unwrap();
    let initial_servers = BTreeMap::from([(
        alpha.clone(),
        UpstreamServerConfig {
            transport: UpstreamTransport::Stdio {
                command: "echo".to_owned(),
                args: vec![],
                env: BTreeMap::new(),
            },
            retry: Default::default(),
            circuit_breaker: Default::default(),
            tool_filter: Default::default(),
            required: false,
            lazy: false,
            oauth: None,
            max_calls_per_minute: 0,
        },
    )]);
    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let connector = Arc::new(HeldFirstConnector::default());
    let server = ToolweirServer::initialize_with_connector(
        paths.clone(),
        SandboxLimits::default(),
        SecretScrubber::default(),
        Arc::clone(&store),
        Arc::new(DynamicMockPool {
            servers: vec![alpha],
        }),
        initial_servers,
        None,
        Some(connector.clone()),
        None,
    )
    .await
    .expect("init server");

    let refreshing = server.clone();
    let refresh = tokio::spawn(async move { refreshing.refresh_upstreams_once().await });
    connector.entered.notified().await;

    fs::write(
        paths.config_file(),
        r#"
[servers.alpha]
transport = "stdio"
command = "echo"

[servers.beta]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("write add beta");
    server.reload_from_disk_async().await.expect("reload");

    connector.release.notify_one();
    let count = refresh.await.expect("join").expect("refresh");

    let live: Vec<String> = server
        .current_tools()
        .iter()
        .map(|t| t.server.to_string())
        .collect();
    let indexed: Vec<String> = store
        .search("beta", 5)
        .expect("search beta")
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(
        (count, live, indexed),
        (
            2,
            vec!["alpha".to_owned(), "beta".to_owned()],
            vec!["ping".to_owned()]
        )
    );
}
