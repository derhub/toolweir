pub mod circuit;
pub mod signature;

use std::collections::BTreeMap;
use std::sync::Arc;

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

use crate::auth::load_valid_access_token;
use crate::config::{HTTP_TOKEN_ENV, OAuthConfig, UpstreamServerConfig, UpstreamTransport};
use crate::store::{CachedToolRecord, ToolIndexEntry};
use crate::types::{AppPaths, ServerName};
pub use circuit::{CircuitBreaker, RateLimiter};
pub use signature::format_compact_signature;

/// Filters discovered upstream tools against each server's `allow_tools`/`deny_tools` rules.
pub fn filter_tools(
    servers: &BTreeMap<ServerName, UpstreamServerConfig>,
    tools: Vec<UpstreamTool>,
) -> Vec<UpstreamTool> {
    tools
        .into_iter()
        .filter(|tool| {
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
    #[error("failed to connect to upstream server {server}: {reason}")]
    Connect { server: ServerName, reason: String },
    #[error("upstream call mcp.{server}.{tool} failed: {reason}")]
    CallFailed {
        server: ServerName,
        tool: String,
        reason: String,
    },
    #[error("HTTP upstream transport for {server} failed: {reason}")]
    HttpFailed { server: ServerName, reason: String },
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
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError>;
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
}

impl RmcpUpstreamPool {
    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
            proxy_url: None,
            paths: None,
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
        }
    }

    pub async fn connect_all(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Self, UpstreamError> {
        let mut entries = BTreeMap::new();
        for (name, cfg) in servers {
            let service = connect_one(name, cfg, proxy_url, None).await?;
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
        let mut entries = BTreeMap::new();
        for (name, cfg) in servers {
            let slot = if cfg.lazy {
                ServerSlot::Lazy
            } else {
                match connect_one(name, cfg, proxy_url, paths.as_ref()).await {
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

    async fn ensure_connected(
        &self,
        server: &ServerName,
        entry: &ServerEntry,
    ) -> Result<Arc<RunningService<RoleClient, ()>>, UpstreamError> {
        let mut guard = entry.slot.lock().await;
        if let ServerSlot::Connected(client) = &*guard {
            return Ok(Arc::clone(client));
        }
        match connect_one(
            server,
            &entry.cfg,
            self.proxy_url.as_deref(),
            self.paths.as_ref(),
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

    async fn reconnect(
        &self,
        server: &ServerName,
        entry: &ServerEntry,
    ) -> Result<Arc<RunningService<RoleClient, ()>>, UpstreamError> {
        let mut guard = entry.slot.lock().await;
        match connect_one(
            server,
            &entry.cfg,
            self.proxy_url.as_deref(),
            self.paths.as_ref(),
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
}

async fn connect_one(
    name: &ServerName,
    cfg: &UpstreamServerConfig,
    proxy_url: Option<&str>,
    paths: Option<&AppPaths>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    match &cfg.transport {
        UpstreamTransport::Stdio { command, args, env } => {
            connect_stdio(name, command, args, env).await
        }
        UpstreamTransport::Http { url, headers } => {
            connect_http(name, url, headers, cfg.oauth.as_ref(), proxy_url, paths).await
        }
    }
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
    oauth: Option<&OAuthConfig>,
    proxy_url: Option<&str>,
    paths: Option<&AppPaths>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;

    let mut config = StreamableHttpClientTransportConfig::with_uri(url.to_owned());
    let mut extra_headers = reqwest::header::HeaderMap::new();
    let mut has_explicit_auth = false;

    for (raw_name, raw_val) in headers {
        if raw_name.eq_ignore_ascii_case("authorization") {
            has_explicit_auth = true;
            if let Some(bearer_token) = raw_val.strip_prefix("Bearer ") {
                config = config.auth_header(bearer_token.to_owned());
                continue;
            }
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

    if !has_explicit_auth && let Some(app_paths) = paths {
        match load_valid_access_token(app_paths, name, oauth).await {
            Ok(Some(access_token)) => {
                config = config.auth_header(access_token);
            }
            Ok(None) => {}
            Err(err) => {
                return Err(UpstreamError::HttpFailed {
                    server: name.clone(),
                    reason: format!("OAuth token load/refresh failed: {err}"),
                });
            }
        }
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
    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        return ClientCallOutcome::Ok(parsed);
    }
    ClientCallOutcome::Ok(Value::String(text))
}

#[async_trait]
impl UpstreamCaller for RmcpUpstreamPool {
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

            match client.list_all_tools().await {
                Ok(tools) => {
                    for tool in tools {
                        let schema =
                            serde_json::to_value(tool.input_schema.as_ref()).unwrap_or(Value::Null);
                        all_tools.push(UpstreamTool {
                            server: server.clone(),
                            name: tool.name.into_owned(),
                            description: tool
                                .description
                                .map(|d| d.into_owned())
                                .unwrap_or_default(),
                            input_schema: schema,
                        });
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        server = %server,
                        error = %err,
                        "upstream tools/list failed; marking degraded"
                    );
                    *entry.slot.lock().await = ServerSlot::Degraded {
                        last_error: err.to_string(),
                    };
                }
            }
        }
        Ok(all_tools)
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
            ClientCallOutcome::ToolError(reason) => Err(UpstreamError::CallFailed {
                server: server.clone(),
                tool: tool.to_owned(),
                reason,
            }),
            ClientCallOutcome::TransportError(first_err) => {
                tracing::warn!(
                    server = %server,
                    tool = tool,
                    error = %first_err,
                    "upstream transport call failed; attempting transparent reconnect"
                );
                let fresh_client = self.reconnect(server, entry).await?;
                match invoke_client_tool(&fresh_client, tool, &args).await {
                    ClientCallOutcome::Ok(val) => Ok(val),
                    ClientCallOutcome::ToolError(reason)
                    | ClientCallOutcome::TransportError(reason) => Err(UpstreamError::CallFailed {
                        server: server.clone(),
                        tool: tool.to_owned(),
                        reason,
                    }),
                }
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
