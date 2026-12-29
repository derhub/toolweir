//! `toolweir daemon`: `toolweir mcp --http` in the background, and an stdio server that
//! passes calls on to it.
//!
//! A daemon is known by a random id, in its command line and in its `/healthz`. No process is
//! signalled, and no token sent, unless it shows the id of the record. The id is no secret;
//! the token is, and reaches the daemon through its environment only, since any local user
//! can read a command line.
//!
//! A daemon first settles calls an earlier process left open, which can send a write for the
//! last time. However long that takes, it is never killed for it: `start` leaves it running,
//! and `stop` lets it finish the call it is at.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ClientConfig, ContentBlock,
    InitializeResult, ListToolsResult, PaginatedRequestParams,
};
use rmcp::service::{RequestContext, RunningService, ServiceError};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::common::client_side_sse::NeverRetry;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ErrorData as McpError, RoleClient, RoleServer, ServerHandler, ServiceExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tw_model::HTTP_TOKEN_ENV;

use crate::cli::{Paths, note};
use crate::{files, mcp};

const DEFAULT_ADDRESS: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8787);
/// How long `start` waits, in milliseconds, for a new daemon to be ready.
const START_LIMIT_MS: u64 = 20_000;
/// Longer than a server that was told to stop waits for its running scripts.
const STOP_LIMIT: Duration = Duration::from_secs(40);
const POLL: Duration = Duration::from_millis(50);
const HEALTH_LIMIT: Duration = Duration::from_secs(2);

const NONE_RUNS: &str = "no daemon is running";
const STARTING: &str =
    "the daemon is still starting: it first settles calls an earlier process left open";
const NONE_TO_REACH: &str = "no daemon is running; start one with toolweir daemon start";
const RUN_LOST: &str = "the answer of the daemon was lost. Do not execute the script again: that would repeat the writes it sent. Ask the user to find the run with toolweir runs list and continue it with: toolweir resume <run>";
const SEARCH_LOST: &str = "the answer of the daemon was lost; search again";

#[derive(Subcommand)]
pub(crate) enum DaemonCommand {
    /// Start the MCP server in the background, on a loopback address with a token of its own.
    Start {
        /// Where it listens; 127.0.0.1:8787 without it.
        #[arg(long)]
        addr: Option<SocketAddr>,
        #[arg(long, hide = true, default_value_t = START_LIMIT_MS)]
        wait_ms: u64,
    },
    /// Show the running daemon; fails when there is none.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Stop the daemon once the scripts it runs have ended, or after 30 seconds. One that is
    /// still starting first ends the call it is settling.
    Stop,
    /// Serve MCP on stdio by passing each call on to the daemon.
    Attach,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    /// It refuses calls until the ones an earlier process left are settled.
    Starting,
    Ready,
}

/// `daemon.json`. Holds the token, so only its owner may read it.
#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    pid: u32,
    addr: SocketAddr,
    token: String,
}

impl Record {
    fn path(paths: &Paths) -> PathBuf {
        paths.data.join("daemon.json")
    }

    fn read(paths: &Paths) -> Result<Option<Self>> {
        let path = Self::path(paths);
        let text = match fs::read(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).with_context(|| path.display().to_string()),
        };
        let record = serde_json::from_slice(&text);
        record.map(Some).with_context(|| {
            format!(
                "{} is not a daemon record. If a process with --daemon-id in its command line still runs, end it with kill; then delete the file",
                path.display()
            )
        })
    }

    fn url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    fn line(&self, health: Health) -> String {
        let state = match health {
            Health::Starting => " state=starting",
            Health::Ready => "",
        };
        format!("daemon pid={} url={}{state}", self.pid, self.url())
    }

    /// Whether the process with this pid is the daemon, and not one that got its pid later.
    fn has_process(&self) -> Result<bool> {
        let ps = Command::new("ps")
            .args(["-ww", "-o", "args=", "-p", &self.pid.to_string()])
            .stderr(Stdio::null())
            .output()
            .context("cannot run ps to look for the daemon")?;
        let line = String::from_utf8_lossy(&ps.stdout);
        Ok(!self.id.is_empty() && line.contains(&format!(" --daemon-id {}", self.id)))
    }

    /// What the daemon says of itself; `None` when no server or another one is at its address.
    async fn health(&self, http: &reqwest::Client) -> Option<Health> {
        let health = async {
            let url = format!("http://{}/healthz", self.addr);
            let answer = http.get(url).timeout(HEALTH_LIMIT).send().await.ok()?;
            serde_json::from_slice::<Value>(&answer.bytes().await.ok()?).ok()
        };
        let health = health
            .await
            .filter(|health| health["daemon"] == self.id.as_str())?;
        Some(match health["status"] == "ok" {
            true => Health::Ready,
            false => Health::Starting,
        })
    }
}

pub(crate) async fn run(paths: &Paths, command: DaemonCommand) -> Result<ExitCode> {
    match command {
        DaemonCommand::Start { addr, wait_ms } => {
            start(paths, addr, Duration::from_millis(wait_ms)).await
        }
        DaemonCommand::Status { json } => status(paths, json).await,
        DaemonCommand::Stop => stop(paths).await,
        DaemonCommand::Attach => attach(paths).await,
    }
}

/// Requests to the daemon carry its token: none is sent twice, redirected, or given to a proxy.
fn http_client() -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(HEALTH_LIMIT);
    builder.build().context("cannot make an HTTP client")
}

/// Held while a daemon is started or stopped, so two commands do not replace each other's
/// record. Freed when the process ends.
fn lock(paths: &Paths) -> Result<File> {
    fs::create_dir_all(&paths.data)
        .with_context(|| format!("failed to create {}", paths.data.display()))?;
    let path = paths.data.join("daemon.lock");
    let failed = || format!("failed to lock {}", path.display());
    let mut options = OpenOptions::new();
    let options = options.create(true).truncate(false).write(true);
    let file = options.open(&path).with_context(failed)?;
    file.lock().with_context(failed)?;
    Ok(file)
}

async fn start(paths: &Paths, wanted: Option<SocketAddr>, limit: Duration) -> Result<ExitCode> {
    let addr = wanted.unwrap_or(DEFAULT_ADDRESS);
    if !addr.ip().is_loopback() {
        bail!(
            "a daemon listens on a loopback address only, not on {}",
            addr.ip()
        );
    }
    if addr.port() == 0 {
        bail!("a daemon needs a fixed port, not 0");
    }
    let _lock = lock(paths)?;
    let http = http_client()?;
    if let Some(running) = Record::read(paths)?
        && running.has_process()?
    {
        let Some(health) = running.health(&http).await else {
            bail!(
                "the daemon with pid {} runs but does not answer; stop it first with toolweir daemon stop",
                running.pid
            );
        };
        if wanted.is_some_and(|wanted| wanted != running.addr) {
            bail!(
                "a daemon already runs at {}; stop it first with toolweir daemon stop",
                running.addr
            );
        }
        report(&running, health);
        return Ok(ExitCode::SUCCESS);
    }
    let log = paths.data.join("daemon.log");
    let (id, token) = (random_hex::<16>()?, random_hex::<32>()?);
    let mut child = spawn(paths, &log, addr, &id, &token)?;
    let record = Record {
        id,
        pid: child.id(),
        addr,
        token,
    };
    let text = serde_json::to_string(&record)?;
    let waited = match files::replace_private(&Record::path(paths), &text) {
        Ok(()) => wait_ready(&record, &mut child, &http, &log, limit).await,
        Err(err) => Err(err),
    };
    let health = match waited {
        Ok(health) => health,
        Err(err) => {
            if child.try_wait()?.is_none() {
                terminate(record.pid)?;
                wait_gone(&record).await?;
            }
            remove_record(paths)?;
            return Err(err);
        }
    };
    report(&record, health);
    Ok(ExitCode::SUCCESS)
}

fn report(record: &Record, health: Health) {
    println!("{}", record.line(health));
    if health == Health::Starting {
        note(&format!(
            "toolweir: {STARTING}. Calls are refused until then; see toolweir daemon status"
        ));
    }
}

fn random_hex<const N: usize>() -> Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("random source failed: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn spawn(paths: &Paths, log: &Path, addr: SocketAddr, id: &str, token: &str) -> Result<Child> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let log = options
        .open(log)
        .with_context(|| format!("failed to open {}", log.display()))?;
    let exe = std::env::current_exe().context("cannot tell where toolweir itself is")?;
    let mut command = Command::new(exe);
    if let Some(home) = &paths.home {
        command.arg("--home").arg(std::path::absolute(home)?);
    }
    command
        .args(["mcp", "--http", &addr.to_string(), "--daemon-id", id])
        .env(HTTP_TOKEN_ENV, token)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // Out of the group a Ctrl-C in this terminal goes to.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command.spawn().context("failed to start the daemon")
}

/// Waits until the daemon is ready, at most `limit`. One that is alive then is still starting:
/// it is left to it. The error is that of a daemon that ended.
async fn wait_ready(
    record: &Record,
    child: &mut Child,
    http: &reqwest::Client,
    log: &Path,
    limit: Duration,
) -> Result<Health> {
    let deadline = Instant::now() + limit;
    while record.health(http).await != Some(Health::Ready) {
        if child.try_wait()?.is_some() {
            let log = fs::read_to_string(log).unwrap_or_default();
            bail!(
                "the daemon ended at once: {}",
                log.trim_end().lines().last().unwrap_or("it left no log")
            );
        }
        if Instant::now() > deadline {
            return Ok(Health::Starting);
        }
        tokio::time::sleep(POLL).await;
    }
    Ok(Health::Ready)
}

async fn status(paths: &Paths, as_json: bool) -> Result<ExitCode> {
    let running = running(paths, &http_client()?).await?;
    let text = match &running {
        Some((record, health)) if as_json => json!({
            "running": true,
            "ready": *health == Health::Ready,
            "pid": record.pid,
            "url": record.url(),
        })
        .to_string(),
        None if as_json => json!({ "running": false }).to_string(),
        Some((record, health)) => record.line(*health),
        None => NONE_RUNS.to_owned(),
    };
    println!("{text}");
    Ok(match running {
        Some(_) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    })
}

/// The daemon of the record, when its process lives and answers.
async fn running(paths: &Paths, http: &reqwest::Client) -> Result<Option<(Record, Health)>> {
    let Some(record) = Record::read(paths)? else {
        return Ok(None);
    };
    if !record.has_process()? {
        return Ok(None);
    }
    let health = record.health(http).await;
    Ok(health.map(|health| (record, health)))
}

async fn stop(paths: &Paths) -> Result<ExitCode> {
    let _lock = lock(paths)?;
    let record = Record::read(paths)?;
    let Some(record) = record else {
        println!("{NONE_RUNS}");
        return Ok(ExitCode::SUCCESS);
    };
    if !record.has_process()? {
        remove_record(paths)?;
        println!("{NONE_RUNS}");
        return Ok(ExitCode::SUCCESS);
    }
    terminate(record.pid)?;
    wait_gone(&record).await?;
    remove_record(paths)?;
    println!("stopped daemon pid={}", record.pid);
    Ok(ExitCode::SUCCESS)
}

async fn wait_gone(record: &Record) -> Result<()> {
    let deadline = Instant::now() + STOP_LIMIT;
    while record.has_process()? {
        if Instant::now() > deadline {
            bail!(
                "the daemon with pid {} was told to stop and has not ended yet; it does once the call it waits for is over",
                record.pid
            );
        }
        tokio::time::sleep(POLL).await;
    }
    Ok(())
}

fn remove_record(paths: &Paths) -> Result<()> {
    let path = Record::path(paths);
    match fs::remove_file(&path) {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            Err(err).with_context(|| format!("failed to remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn terminate(pid: u32) -> Result<()> {
    let pid = libc::pid_t::try_from(pid).ok().filter(|pid| *pid > 1);
    let pid = pid.context("the daemon record holds no process id")?;
    // SAFETY: kill takes no pointers; a positive pid names one process.
    if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(()),
        _ => Err(err).with_context(|| format!("cannot stop the daemon with pid {pid}")),
    }
}

#[cfg(not(unix))]
fn terminate(_pid: u32) -> Result<()> {
    bail!("a daemon can only be stopped on Unix")
}

async fn attach(paths: &Paths) -> Result<ExitCode> {
    let attached = Attached {
        paths: paths.clone(),
        http: http_client()?,
    };
    if running(paths, &attached.http).await?.is_none() {
        bail!(NONE_TO_REACH);
    }
    mcp::serve_stdio(attached).await?;
    Ok(ExitCode::SUCCESS)
}

/// The stdio side of `attach`. Each call gets a connection of its own: a session may end while
/// it is idle, and a daemon may be replaced by another between two calls.
#[derive(Clone)]
struct Attached {
    paths: Paths,
    http: reqwest::Client,
}

impl Attached {
    /// Nothing the agent asked for is sent before this returns.
    async fn connect(&self) -> Result<RunningService<RoleClient, ClientConfig>> {
        let Some((record, health)) = running(&self.paths, &self.http).await? else {
            bail!(NONE_TO_REACH);
        };
        if health == Health::Starting {
            bail!("{STARTING}. Try again in a moment");
        }
        let mut config = StreamableHttpClientTransportConfig::with_uri(record.url())
            .auth_header(record.token)
            // rmcp would send the call again in a new session.
            .reinit_on_expired_session(false);
        config.retry_config = Arc::new(NeverRetry::default());
        let transport = StreamableHttpClientTransport::with_client(self.http.clone(), config);
        ClientConfig::default()
            .serve(transport)
            .await
            .context("cannot connect to the daemon")
    }
}

impl ServerHandler for Attached {
    fn get_info(&self) -> InitializeResult {
        mcp::info()
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        mcp::tools(&self.paths)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let failed = |text: String| CallToolResult::error(vec![ContentBlock::text(text)]).into();
        let daemon = match self.connect().await {
            Ok(daemon) => daemon,
            Err(err) => return Ok(failed(format!("nothing was run: {err:#}"))),
        };
        let lost = match request.name.as_ref() {
            "search" => SEARCH_LOST,
            _ => RUN_LOST,
        };
        match daemon.call_tool_once(request).await {
            Ok(answer) => Ok(answer),
            Err(ServiceError::McpError(refused)) => Err(refused),
            Err(_) => Ok(failed(lost.to_owned())),
        }
    }
}
