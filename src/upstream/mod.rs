pub mod circuit;
pub mod signature;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ContentBlock};
use rmcp::service::{RoleClient, RunningService};
use rmcp::transport::{ConfigureCommandExt, TokioChildProcess};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::process::Command;

use crate::config::{UpstreamServerConfig, UpstreamTransport};
use crate::store::ToolIndexEntry;
use crate::types::ServerName;
pub use circuit::CircuitBreaker;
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

/// Production connector backed by `RmcpUpstreamPool`.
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

/// Live pool of upstream MCP servers managed via `rmcp` client connections.
pub struct RmcpUpstreamPool {
    clients: BTreeMap<ServerName, Arc<RunningService<RoleClient, ()>>>,
}

impl RmcpUpstreamPool {
    pub fn empty() -> Self {
        Self {
            clients: BTreeMap::new(),
        }
    }

    pub async fn connect_all(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<&str>,
    ) -> Result<Self, UpstreamError> {
        let mut clients = BTreeMap::new();
        for (name, cfg) in servers {
            let service = connect_one(name, cfg, proxy_url).await?;
            clients.insert(name.clone(), Arc::new(service));
        }
        Ok(Self { clients })
    }
}

async fn connect_one(
    name: &ServerName,
    cfg: &UpstreamServerConfig,
    proxy_url: Option<&str>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    match &cfg.transport {
        UpstreamTransport::Stdio { command, args, env } => {
            connect_stdio(name, command, args, env).await
        }
        UpstreamTransport::Http { url, headers } => {
            connect_http(name, url, headers, proxy_url).await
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
        cmd.args(&cmd_args);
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
    proxy_url: Option<&str>,
) -> Result<RunningService<RoleClient, ()>, UpstreamError> {
    use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;

    let mut config = StreamableHttpClientTransportConfig::with_uri(url.to_owned());
    if let Some(auth) = headers
        .get("Authorization")
        .or_else(|| headers.get("authorization"))
    {
        let token = auth.strip_prefix("Bearer ").unwrap_or(auth);
        config = config.auth_header(token.to_owned());
    }

    let transport = build_http_transport(name, config, proxy_url)?;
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
    proxy_url: Option<&str>,
) -> Result<
    rmcp::transport::streamable_http_client::StreamableHttpClientTransport<reqwest::Client>,
    UpstreamError,
> {
    use rmcp::transport::streamable_http_client::StreamableHttpClientTransport;

    let Some(proxy) = proxy_url else {
        return Ok(StreamableHttpClientTransport::from_config(config));
    };
    let proxy_cfg = reqwest::Proxy::all(proxy).map_err(|err| UpstreamError::HttpFailed {
        server: name.clone(),
        reason: format!("invalid proxy_url {proxy:?}: {err}"),
    })?;
    let client = reqwest::Client::builder()
        .proxy(proxy_cfg)
        .build()
        .map_err(|err| UpstreamError::HttpFailed {
            server: name.clone(),
            reason: format!("failed to build proxied HTTP client: {err}"),
        })?;
    Ok(StreamableHttpClientTransport::with_client(client, config))
}

#[async_trait]
impl UpstreamCaller for RmcpUpstreamPool {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        let mut all_tools = Vec::new();
        for (server, client) in &self.clients {
            let tools = client
                .list_all_tools()
                .await
                .map_err(|err| UpstreamError::CallFailed {
                    server: server.clone(),
                    tool: "tools/list".to_owned(),
                    reason: err.to_string(),
                })?;
            for tool in tools {
                let schema =
                    serde_json::to_value(tool.input_schema.as_ref()).unwrap_or(Value::Null);
                all_tools.push(UpstreamTool {
                    server: server.clone(),
                    name: tool.name.into_owned(),
                    description: tool.description.map(|d| d.into_owned()).unwrap_or_default(),
                    input_schema: schema,
                });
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
        let client = self
            .clients
            .get(server)
            .ok_or_else(|| UpstreamError::UnknownServer(server.clone()))?;

        let arguments = match args {
            Value::Object(map) => Some(map),
            Value::Null => None,
            other => {
                let mut map = serde_json::Map::new();
                map.insert("input".to_owned(), other);
                Some(map)
            }
        };

        let mut params = CallToolRequestParams::new(tool.to_owned());
        if let Some(arg_map) = arguments {
            params = params.with_arguments(arg_map);
        }

        let result = client
            .call_tool(params)
            .await
            .map_err(|err| UpstreamError::CallFailed {
                server: server.clone(),
                tool: tool.to_owned(),
                reason: err.to_string(),
            })?;

        if result.is_error == Some(true) {
            let msg = extract_content_text(&result.content);
            return Err(UpstreamError::CallFailed {
                server: server.clone(),
                tool: tool.to_owned(),
                reason: msg,
            });
        }

        if let Some(structured) = result.structured_content {
            return Ok(structured);
        }

        let text = extract_content_text(&result.content);
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            return Ok(parsed);
        }
        Ok(Value::String(text))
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
