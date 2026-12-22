#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::{
    SandboxLimits, SecretScrubber, UpstreamServerConfig, load_resolved_config, trust,
};
use toolweir::server::ToolweirServer;
use toolweir::server::watcher::start_watcher;
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{
    RmcpUpstreamPool, UpstreamCaller, UpstreamConnector, UpstreamError, UpstreamTool,
};

async fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    pred()
}

/// Lists one `ping` tool per connected server, so `current_tools` names the live servers.
struct ListingPool(Vec<ServerName>);

#[async_trait]
impl UpstreamCaller for ListingPool {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(self
            .0
            .iter()
            .map(|server| UpstreamTool {
                server: server.clone(),
                name: "ping".to_owned(),
                description: format!("Ping {server}"),
                input_schema: json!({ "type": "object" }),
            })
            .collect())
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        Err(UpstreamError::UnknownServer(server.clone()))
    }
}

struct ListingConnector;

#[async_trait]
impl UpstreamConnector for ListingConnector {
    async fn connect(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        _proxy_url: Option<&str>,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        Ok(Arc::new(ListingPool(servers.keys().cloned().collect())))
    }
}

const OVERLAY_ONE: &str = "[varlock]\nenabled = false\n\n[sandbox]\nmax_loop_iterations = 1111\n\n[servers.alpha]\ntransport = \"stdio\"\ncommand = \"echo\"\n";
const OVERLAY_TWO: &str = "[varlock]\nenabled = false\n\n[sandbox]\nmax_loop_iterations = 2222\n\n[servers.alpha]\ntransport = \"stdio\"\ncommand = \"echo\"\n\n[servers.beta]\ntransport = \"stdio\"\ncommand = \"echo\"\n";

fn approve(paths: &AppPaths, project_dir: &Path) {
    let project = trust::read_project(project_dir)
        .expect("read project")
        .expect("project files");
    trust::approve_project(paths, &project).expect("approve");
}

fn live_servers(server: &ToolweirServer) -> Vec<String> {
    server
        .current_tools()
        .iter()
        .map(|t| t.server.to_string())
        .collect()
}

/// Serves an approved overlay with no global `config.toml`.
async fn serve_overlay_only(root: &Path) -> (ToolweirServer, AppPaths, PathBuf) {
    let project_dir = root.join("repo");
    fs::create_dir_all(&project_dir).expect("project dir");
    let paths =
        AppPaths::from_root(&root.join("global")).with_project_dir(Some(project_dir.clone()));
    paths.ensure_dirs().expect("dirs");
    fs::write(project_dir.join(".toolweir.toml"), OVERLAY_ONE).expect("overlay");
    approve(&paths, &project_dir);

    let (cfg, scrubber) = load_resolved_config(&paths, None).expect("load");
    let pool = ListingConnector
        .connect(&cfg.servers, None)
        .await
        .expect("connect");
    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let server = ToolweirServer::initialize_with_connector(
        paths.clone(),
        cfg.sandbox,
        scrubber,
        store,
        pool,
        cfg.servers,
        None,
        Some(Arc::new(ListingConnector)),
        None,
    )
    .await
    .expect("init server");
    (server, paths, project_dir)
}

#[tokio::test]
async fn watcher_reloads_approved_project_overlay() {
    let dir = tempdir().expect("tempdir");
    let (server, paths, project_dir) = serve_overlay_only(dir.path()).await;
    let _guard = start_watcher(paths.clone(), server.clone()).expect("start watcher");

    fs::write(project_dir.join(".toolweir.toml"), OVERLAY_TWO).expect("edit overlay");
    approve(&paths, &project_dir);

    wait_until(Duration::from_secs(4), || live_servers(&server).len() == 2).await;
    assert_eq!(live_servers(&server), ["alpha", "beta"]);
}

#[tokio::test]
async fn watcher_keeps_state_on_unapproved_overlay_edit() {
    let dir = tempdir().expect("tempdir");
    let (server, paths, project_dir) = serve_overlay_only(dir.path()).await;
    let _guard = start_watcher(paths.clone(), server.clone()).expect("start watcher");

    fs::write(project_dir.join(".toolweir.toml"), OVERLAY_TWO).expect("edit overlay");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(live_servers(&server), ["alpha"]);
    assert_eq!(server.current_limits().max_loop_iterations, 1111);

    // The same edit applies once approved, so the watcher was live above.
    approve(&paths, &project_dir);
    wait_until(Duration::from_secs(4), || live_servers(&server).len() == 2).await;
    assert_eq!(server.current_limits().max_loop_iterations, 2222);
}

#[tokio::test]
async fn reload_after_overlay_delete_drops_its_servers_and_limits() {
    let dir = tempdir().expect("tempdir");
    let (server, _paths, project_dir) = serve_overlay_only(dir.path()).await;

    fs::remove_file(project_dir.join(".toolweir.toml")).expect("rm overlay");
    server.reload_from_disk_async().await.expect("reload");

    assert_eq!(
        (live_servers(&server), server.current_limits()),
        (Vec::new(), SandboxLimits::default())
    );
}

#[tokio::test]
async fn watcher_reloads_scripts_skills_and_config_and_ignores_staging() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    fs::write(
        paths.config_file(),
        "[sandbox]\nmax_loop_iterations = 5000\ntimeout_ms = 12000\n",
    )
    .expect("write initial config");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let server = ToolweirServer::initialize(
        paths.clone(),
        SandboxLimits {
            max_loop_iterations: 5000,
            timeout_ms: 12000,
            ..SandboxLimits::default()
        },
        SecretScrubber::default(),
        Arc::clone(&store),
        Arc::new(RmcpUpstreamPool::empty()),
        None,
    )
    .await
    .expect("init server");

    let _guard = start_watcher(paths.clone(), server.clone()).expect("start watcher");

    fs::write(
        paths.skills_dir().join("deploy_playbook.md"),
        "---\nname: deploy_playbook\ndescription: \"Zero-downtime deploy checklist\"\n---\n\nRun migrations first.\n",
    )
    .expect("write skill");

    let found_skill = wait_until(Duration::from_secs(4), || {
        store
            .search("deploy_playbook", 5)
            .map(|h| !h.is_empty())
            .unwrap_or(false)
    })
    .await;
    assert!(found_skill, "watcher should index new skill into FTS5");

    fs::write(
        paths.staging_dir().join("unapproved_draft.json"),
        r#"{"proposal":{"name":"unapproved_draft"}}"#,
    )
    .expect("write staging");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        store
            .search("unapproved_draft", 5)
            .expect("search")
            .is_empty()
    );

    fs::write(
        paths.config_file(),
        "[sandbox]\nmax_loop_iterations = 777\ntimeout_ms = 4321\n",
    )
    .expect("update config");

    let limits_updated = wait_until(Duration::from_secs(4), || {
        let l = server.current_limits();
        l.max_loop_iterations == 777 && l.timeout_ms == 4321
    })
    .await;
    assert!(
        limits_updated,
        "watcher should reload updated SandboxLimits"
    );

    fs::write(paths.config_file(), "this is not valid [ toml ===\n").expect("write bad config");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let preserved = server.current_limits();
    assert_eq!(preserved.max_loop_iterations, 777);
    assert_eq!(preserved.timeout_ms, 4321);
}
