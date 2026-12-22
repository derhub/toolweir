use std::fs::{self, OpenOptions};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleClient, RoleServer, RunningService};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use rmcp::{ErrorData as McpError, ServiceExt};
use serde::{Deserialize, Serialize};

use crate::auth::write_private;
use crate::clock;
use crate::config::HTTP_TOKEN_ENV;
use crate::types::AppPaths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonRecord {
    pub pid: u32,
    pub addr: SocketAddr,
    pub bearer_token: String,
    pub started_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DaemonStatus {
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<usize>,
}

pub fn daemon_state_file(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("daemon.json")
}

pub fn daemon_log_file(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("daemon.log")
}

pub fn load_daemon_record(paths: &AppPaths) -> anyhow::Result<Option<DaemonRecord>> {
    let path = daemon_state_file(paths);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)?;
    let rec: DaemonRecord = serde_json::from_str(&raw)?;
    Ok(Some(rec))
}

pub fn save_daemon_record(paths: &AppPaths, rec: &DaemonRecord) -> anyhow::Result<()> {
    let path = daemon_state_file(paths);
    let bytes = serde_json::to_vec_pretty(rec)?;
    write_private(&path, &bytes)?;
    Ok(())
}

/// The tool count of the daemon at `addr`, or `None` if it is not healthy. Why it is not
/// (no listener, timeout, bad response) is deliberately not told apart.
pub async fn probe_health(addr: SocketAddr) -> Option<usize> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .ok()?;
    let resp = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    body.get("tools")
        .and_then(serde_json::Value::as_u64)
        .map(|n| n as usize)
}

pub async fn daemon_status(paths: &AppPaths) -> anyhow::Result<DaemonStatus> {
    let Some(rec) = load_daemon_record(paths)? else {
        return Ok(DaemonStatus {
            running: false,
            pid: None,
            addr: None,
            tools: None,
        });
    };
    match probe_health(rec.addr).await {
        Some(tools) => Ok(DaemonStatus {
            running: true,
            pid: Some(rec.pid),
            addr: Some(rec.addr.to_string()),
            tools: Some(tools),
        }),
        None => Ok(DaemonStatus {
            running: false,
            pid: Some(rec.pid),
            addr: Some(rec.addr.to_string()),
            tools: None,
        }),
    }
}

pub async fn start_daemon(paths: &AppPaths, addr: SocketAddr) -> anyhow::Result<DaemonRecord> {
    if !addr.ip().is_loopback() {
        bail!("daemon must bind to a loopback address (got {addr})");
    }
    if let Some(existing) = load_daemon_record(paths)?
        && probe_health(existing.addr).await.is_some()
    {
        return Ok(existing);
    }

    let exe = std::env::current_exe().context("failed to locate toolweir executable")?;
    let token = generate_bearer_token().context("failed to generate the daemon bearer token")?;
    let log_path = daemon_log_file(paths);
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(exe);
    cmd.arg("--config-dir")
        .arg(&paths.config_dir)
        .arg("--data-dir")
        .arg(&paths.data_dir);
    if let Some(proj) = &paths.project_dir {
        cmd.arg("--project-dir").arg(proj);
    }
    if let Some(profile) = &paths.profile {
        cmd.args(["--profile", profile]);
    }
    cmd.args(["serve", "--http", &addr.to_string()]);
    // Not argv: any local user can read it with `ps`.
    cmd.env(HTTP_TOKEN_ENV, &token);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    let child = cmd.spawn().context("failed to spawn toolweir daemon")?;
    let rec = DaemonRecord {
        pid: child.id(),
        addr,
        bearer_token: token,
        started_at_unix: clock::unix_secs(),
    };

    for _ in 0..50 {
        if probe_health(addr).await.is_some() {
            save_daemon_record(paths, &rec)?;
            return Ok(rec);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let unhealthy = format!(
        "daemon failed to become healthy on {addr} within 5s (see {})",
        log_path.display()
    );
    terminate_pid(rec.pid)
        .with_context(|| format!("{unhealthy}; also failed to stop pid {}", rec.pid))?;
    bail!(unhealthy)
}

/// Stops the recorded daemon and removes its record. Returns `false` when there is no record,
/// or when the recorded pid no longer belongs to the daemon; that process is left running.
pub fn stop_daemon(paths: &AppPaths) -> anyhow::Result<bool> {
    let Some(rec) = load_daemon_record(paths)? else {
        return Ok(false);
    };
    // A pid is reused after its process exits, so the record alone does not identify it.
    let is_daemon = process_command_line(rec.pid)
        .with_context(|| format!("failed to inspect pid {}", rec.pid))?
        .is_some_and(|line| is_daemon_command_line(&line, rec.addr));
    if is_daemon {
        terminate_pid(rec.pid).with_context(|| format!("failed to stop pid {}", rec.pid))?;
    }
    fs::remove_file(daemon_state_file(paths))?;
    Ok(is_daemon)
}

/// Matches the arguments `start_daemon` spawns the daemon with.
fn is_daemon_command_line(line: &str, addr: SocketAddr) -> bool {
    line.contains(" --data-dir ") && line.trim_end().ends_with(&format!(" serve --http {addr}"))
}

/// Returns `None` when no process has this pid.
fn process_command_line(pid: u32) -> std::io::Result<Option<String>> {
    #[cfg(unix)]
    let output = Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .output()?;
    #[cfg(not(unix))]
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"),
        ])
        .output()?;
    let line = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok((!line.is_empty()).then_some(line))
}

fn terminate_pid(pid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?;
    #[cfg(not(unix))]
    let status = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("kill exited with {status}")))
    }
}

/// Lightweight MCP stdio handler that bridges a local client to a running `toolweir` HTTP daemon.
#[derive(Clone)]
pub struct DaemonProxyHandler {
    client: Arc<RunningService<RoleClient, ()>>,
}

impl DaemonProxyHandler {
    pub async fn connect(addr: SocketAddr, bearer_token: &str) -> anyhow::Result<Self> {
        let mut cfg = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"));
        if !bearer_token.is_empty() {
            cfg = cfg.auth_header(bearer_token.to_owned());
        }
        let transport = StreamableHttpClientTransport::from_config(cfg);
        let client = ()
            .serve(transport)
            .await
            .with_context(|| format!("failed to attach to toolweir daemon at http://{addr}/mcp"))?;
        Ok(Self {
            client: Arc::new(client),
        })
    }
}

impl ServerHandler for DaemonProxyHandler {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        let implementation = Implementation::new("toolweir", env!("CARGO_PKG_VERSION"));
        ServerConfig::new(capabilities)
            .with_server_info(implementation)
            .with_instructions("Attached to shared toolweir daemon. Use `search` and `execute`.")
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools = self.client.list_all_tools().await.map_err(|e| {
            McpError::internal_error(format!("daemon list_tools failed: {e}"), None)
        })?;
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        match self.client.call_tool(request).await {
            Ok(result) => Ok(result.into()),
            Err(err) => Ok(CallToolResult::error(vec![ContentBlock::text(err.to_string())]).into()),
        }
    }
}

fn generate_bearer_token() -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bearer_token_hex(&bytes))
}

fn bearer_token_hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{bearer_token_hex, generate_bearer_token};

    #[test]
    fn bearer_token_is_the_lowercase_hex_of_its_32_bytes() {
        let bytes: [u8; 32] = std::array::from_fn(|i| (i * 8) as u8);

        assert_eq!(
            bearer_token_hex(&bytes),
            "0008101820283038404850586068707880889098a0a8b0b8c0c8d0d8e0e8f0f8"
        );
    }

    #[test]
    fn generated_tokens_are_64_hex_chars_and_differ() {
        let first = generate_bearer_token().expect("token");
        let second = generate_bearer_token().expect("token");

        assert_eq!(
            (
                first.len(),
                first.chars().all(|c| c.is_ascii_hexdigit()),
                first == second
            ),
            (64, true, false)
        );
    }
}
