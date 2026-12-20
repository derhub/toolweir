use std::fs;
use std::sync::Arc;
use std::time::Duration;

use tempfile::tempdir;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::server::ToolweirServer;
use toolweir::server::watcher::start_watcher;
use toolweir::store::Store;
use toolweir::types::AppPaths;
use toolweir::upstream::RmcpUpstreamPool;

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

    // 1. Add a new skill file -> FTS5 picks it up live.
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

    // 2. Write to staging/ -> must never appear in FTS5.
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

    // 3. Edit config.toml -> SandboxLimits update live.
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

    // 4. Write invalid config.toml -> previous valid limits are preserved.
    fs::write(paths.config_file(), "this is not valid [ toml ===\n").expect("write bad config");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let preserved = server.current_limits();
    assert_eq!(preserved.max_loop_iterations, 777);
    assert_eq!(preserved.timeout_ms, 4321);
}
