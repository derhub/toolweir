#![cfg(unix)]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tempfile::tempdir;
use toolweir::daemon::{
    DaemonRecord, daemon_state_file, probe_health, save_daemon_record, stop_daemon,
};
use toolweir::types::AppPaths;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn daemon_stop_terminates_the_daemon_it_started() {
    let dir = tempdir().expect("tempdir");
    let addr = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port");
    let toolweir = |action: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_toolweir"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env_remove("TOOLWEIR_HTTP_TOKEN")
            .env_remove("TOOLWEIR_PROFILE")
            .arg("--config-dir")
            .arg(dir.path().join("config"))
            .arg("--data-dir")
            .arg(dir.path().join("data"))
            .arg("daemon")
            .args(action)
            .stdin(Stdio::null())
            .output()
            .expect("run toolweir daemon")
    };

    let started = toolweir(&["start", "--addr", &addr.to_string()]);
    let healthy = probe_health(addr).await.is_some();
    let stopped = toolweir(&["stop"]);
    let mut alive = true;
    for _ in 0..50 {
        alive = probe_health(addr).await.is_some();
        if !alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(
        (
            started.status.code(),
            healthy,
            String::from_utf8_lossy(&stopped.stdout).into_owned(),
            alive
        ),
        (
            Some(0),
            true,
            "toolweir daemon stopped.\n".to_owned(),
            false
        )
    );
}

#[test]
fn stop_daemon_leaves_an_unrelated_process_alone() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");
    let mut bystander = KillOnDrop(
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn sleep"),
    );
    save_daemon_record(
        &paths,
        &DaemonRecord {
            pid: bystander.0.id(),
            addr: "127.0.0.1:8787".parse().expect("addr"),
            bearer_token: "stale".to_owned(),
            started_at_unix: 1,
        },
    )
    .expect("save record");

    let stopped = stop_daemon(&paths).expect("stop");
    std::thread::sleep(Duration::from_millis(200));

    assert_eq!(
        (
            stopped,
            bystander.0.try_wait().expect("try_wait").is_none(),
            daemon_state_file(&paths).exists()
        ),
        (false, true, false)
    );
}
