use std::io::Read;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::server::ToolweirServer;
use toolweir::server::http::{HttpBindConfig, HttpServerError, serve_http, validate_bind_addr};
use toolweir::store::Store;
use toolweir::types::AppPaths;
use toolweir::upstream::RmcpUpstreamPool;

const EMPTY_TOKEN_STDERR: &str =
    "Error: bearer token is empty; set a non-empty token or leave it unset\n";

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn toolweir(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_toolweir"));
    cmd.current_dir(root)
        .env("HOME", root)
        .env_remove("RUST_LOG")
        .env_remove("TOOLWEIR_HTTP_TOKEN")
        .env_remove("TOOLWEIR_PROFILE")
        .arg("--config-dir")
        .arg(root.join("config"))
        .arg("--data-dir")
        .arg(root.join("data"));
    cmd
}

fn exit_failure_and_stderr(cmd: &mut Command) -> (bool, String) {
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn toolweir");
    let mut child = KillOnDrop(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("try_wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "server kept running");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    child
        .0
        .stderr
        .take()
        .expect("piped stderr")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    (!status.success(), stderr)
}

#[test]
fn serve_refuses_an_empty_bearer_token_flag() {
    let dir = tempdir().expect("tempdir");

    let outcome = exit_failure_and_stderr(toolweir(dir.path()).args([
        "serve",
        "--http",
        "127.0.0.1:0",
        "--bearer-token",
        "",
    ]));

    assert_eq!(outcome, (true, EMPTY_TOKEN_STDERR.to_owned()));
}

#[test]
fn serve_refuses_an_empty_bearer_token_env_var() {
    let dir = tempdir().expect("tempdir");

    let outcome =
        exit_failure_and_stderr(toolweir(dir.path()).env("TOOLWEIR_HTTP_TOKEN", "").args([
            "serve",
            "--http",
            "127.0.0.1:0",
        ]));

    assert_eq!(outcome, (true, EMPTY_TOKEN_STDERR.to_owned()));
}

#[test]
fn bind_validation_rejects_empty_tokens_and_tokenless_non_loopback() {
    let any: SocketAddr = "0.0.0.0:8787".parse().expect("addr");
    let loopback: SocketAddr = "127.0.0.1:8787".parse().expect("addr");
    let check = |addr, bearer_token: Option<&str>| {
        validate_bind_addr(&HttpBindConfig {
            addr,
            allow_non_loopback: true,
            bearer_token: bearer_token.map(str::to_owned),
        })
    };

    assert_eq!(
        [
            check(loopback, None),
            check(loopback, Some("")),
            check(loopback, Some("  ")),
            check(any, None),
            check(any, Some("")),
            check(any, Some("t")),
        ],
        [
            Ok(()),
            Err(HttpServerError::EmptyBearerToken),
            Err(HttpServerError::EmptyBearerToken),
            Err(HttpServerError::TokenRequired(any)),
            Err(HttpServerError::EmptyBearerToken),
            Ok(()),
        ]
    );
}

async fn empty_server(root: &Path) -> ToolweirServer {
    let paths = AppPaths::from_root(root);
    paths.ensure_dirs().expect("dirs");
    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    ToolweirServer::initialize(
        paths,
        SandboxLimits::default(),
        SecretScrubber::default(),
        store,
        Arc::new(RmcpUpstreamPool::empty()),
        None,
    )
    .await
    .expect("init server")
}

async fn serve_error(addr: &str, token: Option<&str>) -> Option<String> {
    let dir = tempdir().expect("tempdir");
    let server = empty_server(dir.path()).await;
    let listener = TcpListener::bind(addr).await.expect("bind");
    let serving = serve_http(listener, server, token.map(str::to_owned));
    tokio::time::timeout(Duration::from_secs(2), serving)
        .await
        .ok()
        .and_then(Result::err)
        .map(|err| err.to_string())
}

#[tokio::test]
async fn serve_http_refuses_an_empty_token() {
    assert_eq!(
        serve_error("127.0.0.1:0", Some("")).await.as_deref(),
        Some("bearer token is empty; set a non-empty token or leave it unset")
    );
}

#[tokio::test]
async fn serve_http_refuses_a_non_loopback_listener_without_a_token() {
    let message = serve_error("0.0.0.0:0", None)
        .await
        .expect("must refuse to serve");
    let (prefix, rest) = message.split_once("0.0.0.0:").expect("addr in message");
    let (port, suffix) = rest.split_once(' ').expect("port");

    assert_eq!(
        (prefix, port.parse::<u16>().is_ok(), suffix),
        (
            "refusing to bind HTTP server to non-loopback address ",
            true,
            "without a bearer token"
        )
    );
}

async fn initialize_status(port: u16, host: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/mcp"))
        .bearer_auth("lan_token")
        .header("host", host)
        .header("accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "t", "version": "0" }
            }
        }))
        .send()
        .await
        .expect("post initialize")
        .status()
        .as_u16()
}

#[tokio::test]
async fn host_header_is_checked_on_loopback_only() {
    let dir = tempdir().expect("tempdir");
    let mut statuses = Vec::new();

    for bind in ["127.0.0.1:0", "0.0.0.0:0"] {
        let server = empty_server(dir.path()).await;
        let listener = TcpListener::bind(bind).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let task = tokio::spawn(serve_http(listener, server, Some("lan_token".to_owned())));
        statuses.push(initialize_status(port, "toolweir.lan").await);
        task.abort();
    }

    assert_eq!(statuses, vec![403, 200]);
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_receives_its_token_through_the_environment_not_argv() {
    let dir = tempdir().expect("tempdir");
    let root = dir.path();
    let addr = StdTcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port");

    let started = toolweir(root)
        .args(["daemon", "start", "--addr", &addr.to_string()])
        .stdin(Stdio::null())
        .status()
        .expect("daemon start");
    assert_eq!(started.code(), Some(0));

    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("data/daemon.json")).expect("daemon.json"))
            .expect("json");
    let ps = Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", &record["pid"].to_string()])
        .output()
        .expect("ps");
    let unauthorized = reqwest::Client::new()
        .post(format!("http://{addr}/mcp"))
        .send()
        .await
        .map(|r| r.status().as_u16());
    let token = record["bearer_token"].as_str().expect("token");
    let attached = toolweir::daemon::DaemonProxyHandler::connect(addr, token)
        .await
        .map(drop);
    let stopped = toolweir(root)
        .args(["daemon", "stop"])
        .status()
        .expect("daemon stop");

    assert_eq!(
        String::from_utf8_lossy(&ps.stdout).trim_end(),
        format!(
            "{} --config-dir {} --data-dir {} serve --http {addr}",
            env!("CARGO_BIN_EXE_toolweir"),
            root.join("config").display(),
            root.join("data").display()
        )
    );
    assert_eq!(unauthorized.expect("post"), 401);
    attached.expect("attach with recorded token");
    assert_eq!(stopped.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn http_token_is_not_inherited_by_upstream_or_varlock_children() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let root = dir.path();
    let config_dir = root.join("config");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    let upstream_env = root.join("upstream.env");
    let varlock_env = root.join("varlock.env");
    let varlock_bin = root.join("varlock");
    std::fs::write(
        &varlock_bin,
        format!(
            "#!/bin/sh\nenv > '{}'\necho '{{}}'\n",
            varlock_env.display()
        ),
    )
    .expect("varlock script");
    std::fs::set_permissions(&varlock_bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(
        config_dir.join("config.toml"),
        format!(
            "[varlock]\nenabled = true\nbin = \"{}\"\n\n[servers.dump]\ntransport = \"stdio\"\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"env > '{}'\"]\n",
            varlock_bin.display(),
            upstream_env.display()
        ),
    )
    .expect("config");

    let status = toolweir(root)
        .env("TOOLWEIR_HTTP_TOKEN", "do-not-leak")
        .env("TOOLWEIR_CANARY", "inherited")
        .arg("doctor")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run doctor");

    let seen = |path: &Path| {
        let env = std::fs::read_to_string(path).expect("child env dump");
        (
            env.lines().any(|l| l == "TOOLWEIR_CANARY=inherited"),
            env.lines().any(|l| l.starts_with("TOOLWEIR_HTTP_TOKEN=")),
        )
    };
    assert_eq!(
        (
            status.code().is_some(),
            seen(&upstream_env),
            seen(&varlock_env)
        ),
        (true, (true, false), (true, false))
    );
}
