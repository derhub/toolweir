use std::path::{Path, PathBuf};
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

/// Starts a debounced filesystem watcher on `config.toml`, `scripts/`, and `skills/`, plus,
/// with a project directory, its `.toolweir.toml`, `.toolweir/scripts/`, `.toolweir/skills/`,
/// and the trust records that `toolweir allow` writes.
/// Events inside `staging/` and temporary atomic-write files are ignored.
pub fn start_watcher(paths: AppPaths, server: ToolweirServer) -> anyhow::Result<ReloadHandle> {
    let (tx, mut rx) = mpsc::channel::<()>(16);
    let mut files = vec![paths.config_file()];
    let mut dirs = vec![paths.scripts_dir(), paths.skills_dir()];
    let mut project_watches = Vec::new();
    // A missing project directory loads as no project, so it has nothing to watch.
    if let Some(project_dir) = paths.project_dir.as_deref().filter(|dir| dir.is_dir()) {
        // Events carry resolved paths, so the watched paths must be resolved too.
        let project_dir = std::fs::canonicalize(project_dir)?;
        let trust_dir = paths.data_dir.join("trusted_projects");
        std::fs::create_dir_all(&trust_dir)?;
        let trust_dir = std::fs::canonicalize(trust_dir)?;
        let dot_dir = project_dir.join(".toolweir");
        files.push(project_dir.join(".toolweir.toml"));
        dirs.extend([
            dot_dir.join("scripts"),
            dot_dir.join("skills"),
            trust_dir.clone(),
        ]);
        // Not recursive: the project directory is a whole repository.
        project_watches.push((project_dir, RecursiveMode::NonRecursive));
        project_watches.push((trust_dir, RecursiveMode::NonRecursive));
        // Created later, it goes unwatched; `toolweir allow` still triggers the reload.
        if dot_dir.is_dir() {
            project_watches.push((dot_dir, RecursiveMode::Recursive));
        }
    }
    let staging_dir = paths.staging_dir();

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        let event = match res {
            Ok(event) => event,
            Err(err) => {
                tracing::warn!(error = %err, "filesystem watcher error; a change may be missed");
                return;
            }
        };
        if triggers_reload(&event, &files, &dirs, &staging_dir) {
            // A full channel already has a reload pending, and a closed one means the
            // watcher is being dropped.
            let _ = tx.try_send(());
        }
    })?;

    watcher.watch(&paths.config_dir, RecursiveMode::Recursive)?;
    for (dir, mode) in &project_watches {
        watcher.watch(dir, *mode)?;
    }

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

fn triggers_reload(event: &Event, files: &[PathBuf], dirs: &[PathBuf], staging_dir: &Path) -> bool {
    // inotify reports opens, including the reload's own reads, which would retrigger it.
    !event.kind.is_access()
        && event
            .paths
            .iter()
            .any(|p| is_watched_path(p, files, dirs, staging_dir))
}

fn is_watched_path(path: &Path, files: &[PathBuf], dirs: &[PathBuf], staging_dir: &Path) -> bool {
    if path.starts_with(staging_dir) {
        return false;
    }
    // Before the dotfile filter, which would drop `.toolweir.toml`.
    if files.iter().any(|file| path == file) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && name.starts_with('.')
    {
        return false;
    }
    dirs.iter().any(|dir| path.starts_with(dir))
}

#[cfg(test)]
mod tests {
    use notify::EventKind;
    use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RemoveKind};

    use super::*;

    #[test]
    fn access_events_do_not_trigger_reload() {
        let file = PathBuf::from("/cfg/config.toml");
        let kinds = [
            EventKind::Access(AccessKind::Open(AccessMode::Any)),
            EventKind::Access(AccessKind::Close(AccessMode::Write)),
            EventKind::Create(CreateKind::File),
            EventKind::Modify(ModifyKind::Any),
            EventKind::Remove(RemoveKind::File),
        ];

        let triggered = kinds.map(|kind| {
            let event = Event::new(kind).add_path(file.clone());
            triggers_reload(
                &event,
                std::slice::from_ref(&file),
                &[],
                Path::new("/cfg/staging"),
            )
        });

        assert_eq!(triggered, [false, false, true, true, true]);
    }
}
