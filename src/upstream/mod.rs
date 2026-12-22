pub mod circuit;
pub mod signature;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use rmcp::ServiceExt;
use rmcp::model::{
    CallToolRequestParams, ContentBlock, GetPromptRequestParams, ReadResourceRequestParams,
};
use rmcp::service::{RoleClient, RunningService};
use rmcp::transport::{ConfigureCommandExt, TokioChildProcess};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::process::Command;

use crate::auth::{AuthError, load_token, load_valid_access_token};
use crate::config::{
    HTTP_TOKEN_ENV, OAuthConfig, SecretScrubber, UpstreamServerConfig, UpstreamTransport,
};
use crate::store::{CachedToolRecord, ToolIndexEntry};
use crate::types::{AppPaths, ServerName};
pub use circuit::{CircuitBreaker, RateLimiter};
pub use signature::format_compact_signature;

/// Keys of `mcp.<server>` that hold the resource and prompt helpers, so no tool can bind them.
pub const RESERVED_TOOL_NAMES: [&str; 2] = ["$resources", "$prompts"];

/// Filters discovered upstream tools against each server's `allow_tools`/`deny_tools` rules
/// and drops tools named like the `$resources`/`$prompts` helpers, which could not be called.
pub fn filter_tools(
    servers: &BTreeMap<ServerName, UpstreamServerConfig>,
    tools: Vec<UpstreamTool>,
) -> Vec<UpstreamTool> {
    tools
        .into_iter()
        .filter(|tool| {
            if RESERVED_TOOL_NAMES.contains(&tool.name.as_str()) {
                tracing::warn!(
                    server = %tool.server,
                    tool = %tool.name,
                    "upstream tool name is reserved for the mcp.<server> helpers; skipping it"
                );
                return false;
            }
            servers
                .get(&tool.server)
                .is_none_or(|cfg| cfg.tool_filter.is_allowed(&tool.name))
        })
        .collect()
}

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("unknown upstream server {0}")]
    UnknownServer(ServerName),
    /// Raised only before a request is sent; the retry guard relies on this.
    #[error("failed to connect to upstream server {server}: {reason}")]
    Connect { server: ServerName, reason: String },
    #[error("upstream call mcp.{server}.{tool} failed: {reason}")]
    CallFailed {
        server: ServerName,
        tool: String,
        reason: String,
    },
    /// The server answered the call with a tool-level error (`isError`).
    #[error("upstream call mcp.{server}.{tool} failed: {reason}")]
    ToolError {
        server: ServerName,
        tool: String,
        reason: String,
    },
    /// Raised only before a request is sent; the retry guard relies on this.
    #[error("HTTP upstream transport for {server} failed: {reason}")]
    HttpFailed { server: ServerName, reason: String },
}

impl UpstreamError {
    /// Upstream and transport error text can echo URLs, headers and tokens.
    fn redacted(mut self, scrubber: &SecretScrubber) -> Self {
        match &mut self {
            Self::UnknownServer(_) => {}
            Self::Connect { reason, .. }
            | Self::CallFailed { reason, .. }
            | Self::ToolError { reason, .. }
            | Self::HttpFailed { reason, .. } => *reason = scrubber.scrub_str(reason),
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTool {
    pub server: ServerName,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

impl UpstreamTool {
    pub fn to_index_entry(&self) -> ToolIndexEntry {
        ToolIndexEntry {
            server: self.server.to_string(),
            name: self.name.clone(),
            description: self.description.clone(),
            signature: format_compact_signature(
                self.server.as_str(),
                &self.name,
                &self.input_schema,
            ),
        }
    }

    pub fn to_cached_record(&self) -> CachedToolRecord {
        CachedToolRecord {
            server: self.server.to_string(),
            name: self.name.clone(),
            description: self.description.clone(),
            input_schema: self.input_schema.clone(),
        }
    }

    pub fn from_cached_record(rec: CachedToolRecord) -> Option<Self> {
        let server = ServerName::parse(rec.server).ok()?;
        Some(Self {
            server,
            name: rec.name,
            description: rec.description,
            input_schema: rec.input_schema,
        })
    }
}

/// Abstraction over upstream MCP server pools so sandbox and server code can be tested
/// against both real `rmcp` child processes and deterministic in-process test doubles.
#[async_trait]
pub trait UpstreamCaller: Send + Sync {
    /// Lists the tools of servers that are already connected.
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError>;
    /// Lists the tools of `server`, connecting it first when it is not connected.
    async fn list_server_tools(
        &self,
        server: &ServerName,
    ) -> Result<Vec<UpstreamTool>, UpstreamError> {
        let tools = self.list_tools().await?;
        Ok(tools.into_iter().filter(|t| &t.server == server).collect())
    }
    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError>;
    async fn list_resources(&self, server: &ServerName) -> Result<Value, UpstreamError> {
        Err(UpstreamError::CallFailed {
            server: server.clone(),
            tool: "resources/list".to_owned(),
            reason: "resources not supported by this upstream caller".to_owned(),
        })
    }
    async fn read_resource(&self, server: &ServerName, _uri: &str) -> Result<Value, UpstreamError> {
        Err(UpstreamError::CallFailed {
            server: server.clone(),
            tool: "resources/read".to_owned(),
            reason: "resources not supported by this upstream caller".to_owned(),
        })
    }
    async fn list_prompts(&self, server: &ServerName) -> Result<Value, UpstreamError> {
        Err(UpstreamError::CallFailed {
            server: server.clone(),
            tool: "prompts/list".to_owned(),
            reason: "prompts not supported by this upstream caller".to_owned(),
        })
    }
    async fn get_prompt(
        &self,
        server: &ServerName,
        _name: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        Err(UpstreamError::CallFailed {
            server: server.clone(),
            tool: "prompts/get".to_owned(),
            reason: "prompts not supported by this upstream caller".to_owned(),
        })
    }
    async fn statuses(&self) -> BTreeMap<ServerName, ServerStatus> {
        BTreeMap::new()
    }
    /// Credentials the caller obtained while connecting (such as refreshed OAuth
    /// tokens), which output scrubbing must redact.
    fn secrets(&self) -> Vec<String> {
        Vec::new()
    }
    async fn shutdown(&self) {}
}

/// Connects a set of configured upstream MCP servers into an `UpstreamCaller` pool.
#[async_trait]
pub trait UpstreamConnector: Send + Sync {
    async fn connect(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError>;

    /// `connect`, additionally redacting the values of `scrubber` (the configured
    /// secrets) from the error text the pool stores, logs and returns.
    async fn connect_scrubbed(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
        scrubber: &SecretScrubber,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        self.connect(servers, proxy_url)
            .await
            .map_err(|err| err.redacted(scrubber))
    }
}

/// Production strict connector backed by `RmcpUpstreamPool::connect_all` (used by `doctor`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RmcpUpstreamConnector;

#[async_trait]
impl UpstreamConnector for RmcpUpstreamConnector {
    async fn connect(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        let pool = RmcpUpstreamPool::connect_all(servers, proxy_url).await?;
        Ok(Arc::new(pool))
    }

    async fn connect_scrubbed(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
        scrubber: &SecretScrubber,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        let pool =
            RmcpUpstreamPool::connect_all_scrubbed(servers, proxy_url, scrubber.clone()).await?;
        Ok(Arc::new(pool))
    }
}

/// Resilient production connector backed by `RmcpUpstreamPool::connect_resilient` (used by `serve`).
#[derive(Debug, Default, Clone)]
pub struct ResilientUpstreamConnector {
    paths: Option<AppPaths>,
}

impl ResilientUpstreamConnector {
    pub fn with_paths(paths: AppPaths) -> Self {
        Self { paths: Some(paths) }
    }
}

#[async_trait]
impl UpstreamConnector for ResilientUpstreamConnector {
    async fn connect(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        let pool =
            RmcpUpstreamPool::connect_resilient_with_paths(servers, proxy_url, self.paths.clone())
                .await?;
        Ok(Arc::new(pool))
    }

    async fn connect_scrubbed(
        &self,
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
        scrubber: &SecretScrubber,
    ) -> Result<Arc<dyn UpstreamCaller>, UpstreamError> {
        let pool = RmcpUpstreamPool::connect_resilient_scrubbed(
            servers,
            proxy_url,
            self.paths.clone(),
            scrubber.clone(),
        )
        .await?;
        Ok(Arc::new(pool))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerStatus {
    Connected,
    Lazy,
    Degraded(String),
}

enum ServerSlot {
    Lazy,
    Connected(Arc<RunningService<RoleClient, ()>>),
    Degraded { last_error: String },
}

struct ServerEntry {
    cfg: UpstreamServerConfig,
    slot: tokio::sync::Mutex<ServerSlot>,
}

/// Live pool of upstream MCP servers managed via `rmcp` client connections,
/// supporting lazy spawning, degraded-start isolation, and transparent reconnect.
pub struct RmcpUpstreamPool {
    entries: BTreeMap<ServerName, Arc<ServerEntry>>,
    proxy_url: Option<String>,
    paths: Option<AppPaths>,
    secrets: Mutex<Vec<String>>,
    /// Configured secrets, redacted from error text only.
    scrubber: SecretScrubber,
}

impl RmcpUpstreamPool {
    /// Redacts the values of `scrubber` from the error text of later connects.
    pub fn with_scrubber(mut self, scrubber: SecretScrubber) -> Self {
        self.scrubber = scrubber;
        self
    }

    fn redact(&self, text: &str) -> String {
        redactor(&self.scrubber, &self.secrets).scrub_str(text)
    }

    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
            proxy_url: None,
            paths: None,
            secrets: Mutex::default(),
            scrubber: SecretScrubber::default(),
        }
    }

    /// Creates a pool with all configured servers in `Lazy` state without spawning any
    /// processes or opening network connections. Calls connect on demand.
    pub fn new_lazy(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Self {
        let entries = servers
            .iter()
            .map(|(name, cfg)| {
                (
                    name.clone(),
                    Arc::new(ServerEntry {
                        cfg: cfg.clone(),
                        slot: tokio::sync::Mutex::new(ServerSlot::Lazy),
                    }),
                )
            })
            .collect();
        Self {
            entries,
            proxy_url: proxy_url.map(ToOwned::to_owned),
            paths: None,
            secrets: Mutex::default(),
            scrubber: SecretScrubber::default(),
        }
    }

    pub async fn connect_all(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Self, UpstreamError> {
        Self::connect_all_scrubbed(servers, proxy_url, SecretScrubber::default()).await
    }

    async fn connect_all_scrubbed(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
        scrubber: SecretScrubber,
    ) -> Result<Self, UpstreamError> {
        let mut entries = BTreeMap::new();
        let secrets = Mutex::default();
        for (name, cfg) in servers {
            let service = connect_one(name, cfg, proxy_url, None, &secrets, &scrubber).await?;
            entries.insert(
                name.clone(),
                Arc::new(ServerEntry {
                    cfg: cfg.clone(),
                    slot: tokio::sync::Mutex::new(ServerSlot::Connected(Arc::new(service))),
                }),
            );
        }
        Ok(Self {
            entries,
            proxy_url: proxy_url.map(ToOwned::to_owned),
            paths: None,
            secrets,
            scrubber,
        })
    }

    /// Connects configured servers resiliently: `lazy = true` servers defer spawning until
    /// first call, and non-`required` failing servers start in `Degraded` state instead of
    /// aborting startup.
    pub async fn connect_resilient(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Self, UpstreamError> {
        Self::connect_resilient_with_paths(servers, proxy_url, None).await
    }

    pub async fn connect_resilient_with_paths(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
        paths: Option<AppPaths>,
    ) -> Result<Self, UpstreamError> {
        let scrubber = SecretScrubber::default();
        Self::connect_resilient_scrubbed(servers, proxy_url, paths, scrubber).await
    }

    /// [`Self::connect_resilient_with_paths`], redacting the values of `scrubber` from
    /// upstream error text.
    pub async fn connect_resilient_scrubbed(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
        paths: Option<AppPaths>,
        scrubber: SecretScrubber,
    ) -> Result<Self, UpstreamError> {
        let mut entries = BTreeMap::new();
        let secrets = Mutex::default();
        for (name, cfg) in servers {
            let slot = if cfg.lazy {
                ServerSlot::Lazy
            } else {
                let paths = paths.as_ref();
                match connect_one(name, cfg, proxy_url, paths, &secrets, &scrubber).await {
                    Ok(service) => ServerSlot::Connected(Arc::new(service)),
                    Err(err) if cfg.required => return Err(err),
                    Err(err) => {
                        tracing::warn!(
                            server = %name,
                            error = %err,
                            "upstream server failed to connect at startup; marking degraded"
                        );
                        ServerSlot::Degraded {
                            last_error: err.to_string(),
                        }
                    }
                }
            };
            entries.insert(
                name.clone(),
                Arc::new(ServerEntry {
                    cfg: cfg.clone(),
                    slot: tokio::sync::Mutex::new(slot),
                }),
            );
        }
        Ok(Self {
            entries,
            proxy_url: proxy_url.map(ToOwned::to_owned),
            paths,
            secrets,
            scrubber,
        })
    }

    pub async fn server_statuses(&self) -> BTreeMap<ServerName, ServerStatus> {
        let mut out = BTreeMap::new();
        for (name, entry) in &self.entries {
            let status = match &*entry.slot.lock().await {
                ServerSlot::Connected(_) => ServerStatus::Connected,
                ServerSlot::Lazy => ServerStatus::Lazy,
                ServerSlot::Degraded { last_error } => ServerStatus::Degraded(last_error.clone()),
            };
            out.insert(name.clone(), status);
        }
        out
    }

    /// Returns the live client of `server`, connecting it when it is lazy, degraded, or its
    /// transport has closed. The slot lock makes concurrent callers share one connect.
    async fn ensure_connected(
        &self,
        server: &ServerName,
        entry: &ServerEntry,
    ) -> Result<Arc<RunningService<RoleClient, ()>>, UpstreamError> {
        let mut guard = entry.slot.lock().await;
        if let ServerSlot::Connected(client) = &*guard
            && !client.is_closed()
            && !client.is_transport_closed()
        {
            return Ok(Arc::clone(client));
        }
        match connect_one(
            server,
            &entry.cfg,
            self.proxy_url.as_deref(),
            self.paths.as_ref(),
            &self.secrets,
            &self.scrubber,
        )
        .await
        {
            Ok(svc) => {
                let arc = Arc::new(svc);
                *guard = ServerSlot::Connected(Arc::clone(&arc));
                Ok(arc)
            }
            Err(err) => {
                *guard = ServerSlot::Degraded {
                    last_error: err.to_string(),
                };
                Err(err)
            }
        }
    }

    /// Marks `client` broken so the next call reconnects. A slot that already holds a
    /// newer client is left alone.
    async fn invalidate(
        &self,
        entry: &ServerEntry,
        client: &Arc<RunningService<RoleClient, ()>>,
        reason: &str,
    ) {
        let mut guard = entry.slot.lock().await;
        if let ServerSlot::Connected(current) = &*guard
            && Arc::ptr_eq(current, client)
        {
            *guard = ServerSlot::Degraded {
                last_error: self.redact(reason),
            };
        }
    }
}

fn redactor(scrubber: &SecretScrubber, secrets: &Mutex<Vec<String>>) -> SecretScrubber {
    let known = secrets.lock().unwrap_or_else(PoisonError::into_inner);
    scrubber.clone().with_extra(known.iter().cloned())
}

/// Connects one server. Its OAuth tokens are added to `secrets`, and the error is
/// redacted of them and of the values of `scrubber`.
async fn connect_one(
    name: &ServerName,
    cfg: &UpstreamServerConfig,
    proxy_url: Option<&str>,
    paths: Option<&AppPaths>,
    secrets: &Mutex<Vec<String>>,
    scrubber: &SecretScrubber,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    open_client(name, cfg, proxy_url, paths, secrets)
        .await
        .map_err(|err| err.redacted(&redactor(scrubber, secrets)))
}

async fn open_client(
    name: &ServerName,
    cfg: &UpstreamServerConfig,
    proxy_url: Option<&str>,
    paths: Option<&AppPaths>,
    secrets: &Mutex<Vec<String>>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    match &cfg.transport {
        UpstreamTransport::Stdio { command, args, env } => {
            connect_stdio(name, command, args, env).await
        }
        UpstreamTransport::Http { url, headers } => {
            let access_token =
                load_oauth_token(name, headers, cfg.oauth.as_ref(), paths, secrets).await?;
            connect_http(name, url, headers, access_token, proxy_url).await
        }
    }
}

/// Loads the stored OAuth access token of an HTTP server, refreshing it when expired.
/// Every token seen is added to `secrets`, the stored ones before the refresh request.
/// Servers with an explicit `Authorization` header or no data dir use none.
async fn load_oauth_token(
    name: &ServerName,
    headers: &BTreeMap<String, String>,
    oauth: Option<&OAuthConfig>,
    paths: Option<&AppPaths>,
    secrets: &Mutex<Vec<String>>,
) -> Result<Option<String>, UpstreamError> {
    let has_explicit_auth = headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("authorization"));
    let Some(app_paths) = paths.filter(|_| !has_explicit_auth) else {
        return Ok(None);
    };
    let failed = |err: AuthError| UpstreamError::HttpFailed {
        server: name.clone(),
        reason: format!("OAuth token load/refresh failed: {err}"),
    };
    register_stored_tokens(app_paths, name, secrets).map_err(failed)?;
    let access_token = load_valid_access_token(app_paths, name, oauth)
        .await
        .map_err(failed)?;
    // A refresh stores new tokens, the refresh token included.
    register_stored_tokens(app_paths, name, secrets).map_err(failed)?;
    Ok(access_token)
}

fn register_stored_tokens(
    paths: &AppPaths,
    name: &ServerName,
    secrets: &Mutex<Vec<String>>,
) -> Result<(), AuthError> {
    let Some(token) = load_token(paths, name)? else {
        return Ok(());
    };
    let mut known = secrets.lock().unwrap_or_else(PoisonError::into_inner);
    for value in std::iter::once(token.access_token).chain(token.refresh_token) {
        if !value.is_empty() && !known.contains(&value) {
            known.push(value);
        }
    }
    Ok(())
}

async fn connect_stdio(
    name: &ServerName,
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    let cmd_args = args.to_vec();
    let cmd_env = env.clone();
    let transport = TokioChildProcess::new(Command::new(command).configure(|cmd| {
        cmd.args(&cmd_args).env_remove(HTTP_TOKEN_ENV);
        for (k, v) in &cmd_env {
            cmd.env(k, v);
        }
    }))
    .map_err(|err| UpstreamError::Connect {
        server: name.clone(),
        reason: err.to_string(),
    })?;

    ().serve(transport)
        .await
        .map_err(|err| UpstreamError::Connect {
            server: name.clone(),
            reason: err.to_string(),
        })
}

async fn connect_http(
    name: &ServerName,
    url: &str,
    headers: &BTreeMap<String, String>,
    access_token: Option<String>,
    proxy_url: Option<&str>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;

    let mut config = StreamableHttpClientTransportConfig::with_uri(url.to_owned());
    let mut extra_headers = reqwest::header::HeaderMap::new();

    for (raw_name, raw_val) in headers {
        if raw_name.eq_ignore_ascii_case("authorization")
            && let Some(bearer_token) = raw_val.strip_prefix("Bearer ")
        {
            config = config.auth_header(bearer_token.to_owned());
            continue;
        }
        let header_name =
            reqwest::header::HeaderName::from_bytes(raw_name.as_bytes()).map_err(|err| {
                UpstreamError::HttpFailed {
                    server: name.clone(),
                    reason: format!("invalid HTTP header name {raw_name:?}: {err}"),
                }
            })?;
        let header_val = reqwest::header::HeaderValue::from_str(raw_val).map_err(|err| {
            UpstreamError::HttpFailed {
                server: name.clone(),
                reason: format!("invalid HTTP header value for {raw_name:?}: {err}"),
            }
        })?;
        extra_headers.insert(header_name, header_val);
    }

    if let Some(token) = access_token {
        config = config.auth_header(token);
    }

    let transport = build_http_transport(name, config, extra_headers, proxy_url)?;
    ().serve(transport)
        .await
        .map_err(|err| UpstreamError::HttpFailed {
            server: name.clone(),
            reason: err.to_string(),
        })
}

fn build_http_transport(
    name: &ServerName,
    config: rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig,
    extra_headers: reqwest::header::HeaderMap,
    proxy_url: Option<&str>,
) -> Result<
    rmcp::transport::streamable_http_client::StreamableHttpClientTransport<reqwest::Client>,
    UpstreamError,
> {
    use rmcp::transport::streamable_http_client::StreamableHttpClientTransport;

    if extra_headers.is_empty() && proxy_url.is_none() {
        return Ok(StreamableHttpClientTransport::from_config(config));
    }

    let mut builder = reqwest::Client::builder();
    if !extra_headers.is_empty() {
        builder = builder.default_headers(extra_headers);
    }
    if let Some(proxy) = proxy_url {
        let proxy_cfg = reqwest::Proxy::all(proxy).map_err(|err| UpstreamError::HttpFailed {
            server: name.clone(),
            reason: format!("invalid proxy_url {proxy:?}: {err}"),
        })?;
        builder = builder.proxy(proxy_cfg);
    }
    let client = builder.build().map_err(|err| UpstreamError::HttpFailed {
        server: name.clone(),
        reason: format!("failed to build HTTP client: {err}"),
    })?;
    Ok(StreamableHttpClientTransport::with_client(client, config))
}

enum ClientCallOutcome {
    Ok(Value),
    ToolError(String),
    TransportError(String),
}

async fn invoke_client_tool(
    client: &RunningService<RoleClient, ()>,
    tool: &str,
    args: &Value,
) -> ClientCallOutcome {
    let arguments = match args {
        Value::Object(map) => Some(map.clone()),
        Value::Null => None,
        other => {
            let mut map = serde_json::Map::new();
            map.insert("input".to_owned(), other.clone());
            Some(map)
        }
    };

    let mut params = CallToolRequestParams::new(tool.to_owned());
    if let Some(arg_map) = arguments {
        params = params.with_arguments(arg_map);
    }

    let result = match client.call_tool(params).await {
        Ok(res) => res,
        Err(err) => return ClientCallOutcome::TransportError(err.to_string()),
    };

    if result.is_error == Some(true) {
        return ClientCallOutcome::ToolError(extract_content_text(&result.content));
    }
    if let Some(structured) = result.structured_content {
        return ClientCallOutcome::Ok(structured);
    }
    let text = extract_content_text(&result.content);
    // Text that is not JSON is not an error: it is handed to the script as a string.
    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        return ClientCallOutcome::Ok(parsed);
    }
    ClientCallOutcome::Ok(Value::String(text))
}

/// Lists the tools of one connected client.
async fn list_client_tools(
    server: &ServerName,
    client: &RunningService<RoleClient, ()>,
) -> Result<Vec<UpstreamTool>, rmcp::ServiceError> {
    let tools = client.list_all_tools().await?;
    Ok(tools
        .into_iter()
        .map(|tool| UpstreamTool {
            server: server.clone(),
            input_schema: Value::Object(tool.input_schema.as_ref().clone()),
            name: tool.name.into_owned(),
            description: tool.description.map(|d| d.into_owned()).unwrap_or_default(),
        })
        .collect())
}

#[async_trait]
impl UpstreamCaller for RmcpUpstreamPool {
    /// Lazy and degraded servers are skipped; a server whose listing fails is marked degraded.
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        let mut all_tools = Vec::new();
        for (server, entry) in &self.entries {
            let client = {
                let guard = entry.slot.lock().await;
                match &*guard {
                    ServerSlot::Connected(c) => Arc::clone(c),
                    ServerSlot::Lazy | ServerSlot::Degraded { .. } => continue,
                }
            };

            match list_client_tools(server, &client).await {
                Ok(tools) => all_tools.extend(tools),
                Err(err) => {
                    tracing::warn!(
                        server = %server,
                        error = %self.redact(&err.to_string()),
                        "upstream tools/list failed; marking degraded"
                    );
                    self.invalidate(entry, &client, &err.to_string()).await;
                }
            }
        }
        Ok(all_tools)
    }

    async fn list_server_tools(
        &self,
        server: &ServerName,
    ) -> Result<Vec<UpstreamTool>, UpstreamError> {
        let entry = self
            .entries
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;
        let client = self.ensure_connected(server, entry).await?;
        list_client_tools(server, &client)
            .await
            .map_err(|err| UpstreamError::CallFailed {
                server: server.clone(),
                tool: "tools/list".to_owned(),
                reason: self.redact(&err.to_string()),
            })
    }

    async fn call_tool(
        &self,
        server: &ServerName,
        tool: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        let entry = self
            .entries
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;

        let client = self.ensure_connected(server, entry).await?;
        match invoke_client_tool(&client, tool, &args).await {
            ClientCallOutcome::Ok(val) => Ok(val),
            ClientCallOutcome::ToolError(reason) => Err(UpstreamError::ToolError {
                server: server.clone(),
                tool: tool.to_owned(),
                reason,
            }),
            // The request may have reached the server, so it is not resent. The next call
            // reconnects.
            ClientCallOutcome::TransportError(reason) => {
                tracing::warn!(
                    server = %server,
                    tool = tool,
                    error = %self.redact(&reason),
                    "upstream transport call failed; reconnecting on the next call"
                );
                self.invalidate(entry, &client, &reason).await;
                Err(UpstreamError::CallFailed {
                    server: server.clone(),
                    tool: tool.to_owned(),
                    reason,
                })
            }
        }
    }

    async fn list_resources(&self, server: &ServerName) -> Result<Value, UpstreamError> {
        let entry = self
            .entries
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;
        let client = self.ensure_connected(server, entry).await?;
        let resources =
            client
                .list_all_resources()
                .await
                .map_err(|err| UpstreamError::CallFailed {
                    server: server.clone(),
                    tool: "resources/list".to_owned(),
                    reason: err.to_string(),
                })?;
        serde_json::to_value(&resources).map_err(|err| UpstreamError::CallFailed {
            server: server.clone(),
            tool: "resources/list".to_owned(),
            reason: err.to_string(),
        })
    }

    async fn read_resource(&self, server: &ServerName, uri: &str) -> Result<Value, UpstreamError> {
        let entry = self
            .entries
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;
        let client = self.ensure_connected(server, entry).await?;
        let params = ReadResourceRequestParams::new(uri.to_owned());
        let result =
            client
                .read_resource(params)
                .await
                .map_err(|err| UpstreamError::CallFailed {
                    server: server.clone(),
                    tool: "resources/read".to_owned(),
                    reason: err.to_string(),
                })?;
        serde_json::to_value(&result).map_err(|err| UpstreamError::CallFailed {
            server: server.clone(),
            tool: "resources/read".to_owned(),
            reason: err.to_string(),
        })
    }

    async fn list_prompts(&self, server: &ServerName) -> Result<Value, UpstreamError> {
        let entry = self
            .entries
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;
        let client = self.ensure_connected(server, entry).await?;
        let prompts = client
            .list_all_prompts()
            .await
            .map_err(|err| UpstreamError::CallFailed {
                server: server.clone(),
                tool: "prompts/list".to_owned(),
                reason: err.to_string(),
            })?;
        serde_json::to_value(&prompts).map_err(|err| UpstreamError::CallFailed {
            server: server.clone(),
            tool: "prompts/list".to_owned(),
            reason: err.to_string(),
        })
    }

    async fn get_prompt(
        &self,
        server: &ServerName,
        name: &str,
        args: Value,
    ) -> Result<Value, UpstreamError> {
        let entry = self
            .entries
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;
        let client = self.ensure_connected(server, entry).await?;
        let mut params = GetPromptRequestParams::new(name.to_owned());
        if let Value::Object(map) = args {
            params = params.with_arguments(map);
        }
        let result = client
            .get_prompt(params)
            .await
            .map_err(|err| UpstreamError::CallFailed {
                server: server.clone(),
                tool: "prompts/get".to_owned(),
                reason: err.to_string(),
            })?;
        serde_json::to_value(&result).map_err(|err| UpstreamError::CallFailed {
            server: server.clone(),
            tool: "prompts/get".to_owned(),
            reason: err.to_string(),
        })
    }

    async fn statuses(&self) -> BTreeMap<ServerName, ServerStatus> {
        self.server_statuses().await
    }

    fn secrets(&self) -> Vec<String> {
        self.secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn shutdown(&self) {
        for (name, entry) in &self.entries {
            let mut guard = entry.slot.lock().await;
            if let ServerSlot::Connected(client) = &*guard {
                tracing::debug!(server = %name, "cancelling upstream MCP client");
                client.cancellation_token().cancel();
            }
            *guard = ServerSlot::Lazy;
        }
    }
}

fn extract_content_text(content: &[ContentBlock]) -> String {
    content
        .iter()
        .filter_map(|item| match item {
            ContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}
