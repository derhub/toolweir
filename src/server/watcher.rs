use std::path::Path;
use std::time::Duration;

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::ToolweirServer;
use crate::types::AppPaths;

const DEBOUNCE_MS: u64 = 120;

/// Owns the active filesystem watcher and debounce task; dropping it stops watching cleanly.
pub struct ReloadHandle {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl Drop for ReloadHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts a debounced filesystem watcher on `config.toml`, `scripts/`, and `skills/`.
/// Events inside `staging/` and temporary atomic-write files are ignored.
pub fn start_watcher(paths: AppPaths, server: ToolweirServer) -> anyhow::Result<ReloadHandle> {
    let (tx, mut rx) = mpsc::channel::<()>(16);
    let config_file = paths.config_file();
    let scripts_dir = paths.scripts_dir();
    let skills_dir = paths.skills_dir();
    let staging_dir = paths.staging_dir();

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        let event = match res {
            Ok(event) => event,
            Err(err) => {
                tracing::warn!(error = %err, "filesystem watcher error; a change may be missed");
                return;
            }
        };
        let relevant = event
            .paths
            .iter()
            .any(|p| is_watched_path(p, &config_file, &scripts_dir, &skills_dir, &staging_dir));
        if relevant {
            // A full channel already has a reload pending, and a closed one means the
            // watcher is being dropped.
            let _ = tx.try_send(());
        }
    })?;

    watcher.watch(&paths.config_dir, RecursiveMode::Recursive)?;

    let task = tokio::spawn(async move {
        while rx.recv().await.is_some() {
            // Coalesce bursts of editor/atomic-rename events before reloading.
            tokio::time::sleep(Duration::from_millis(DEBOUNCE_MS)).await;
            while rx.try_recv().is_ok() {}

            match server.reload_from_disk_async().await {
                Ok(summary) => {
                    tracing::info!(
                        scripts = summary.scripts_count,
                        skills = summary.skills_count,
                        config_reloaded = summary.config_reloaded,
                        upstreams_reloaded = summary.upstreams_reloaded,
                        tools = summary.tools_count,
                        "hot-reloaded toolweir assets"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "hot-reload skipped due to invalid config or upstream failure; keeping previous state"
                    );
                }
            }
        }
    });

    Ok(ReloadHandle {
        _watcher: watcher,
        task,
    })
}

fn is_watched_path(
    path: &Path,
    config_file: &Path,
    scripts_dir: &Path,
    skills_dir: &Path,
    staging_dir: &Path,
) -> bool {
    if path.starts_with(staging_dir) {
        return false;
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && name.starts_with('.')
    {
        return false;
    }
    path == config_file || path.starts_with(scripts_dir) || path.starts_with(skills_dir)
}
