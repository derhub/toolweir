//! Connect, list, and call one stdio server. Adapted from the legacy pool's connect and
//! call (`src/upstream/mod.rs` `connect_stdio`, `invoke_client_tool`), with errors typed
//! by phase: only spawn and connect fail as `NotSent`.

use std::collections::BTreeMap;

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResponse};
use rmcp::service::{RoleClient, RunningService, ServiceError};
use rmcp::transport::TokioChildProcess;
use serde_json::{Map, Value, json};
use tw_model::{SchemaHash, ServerName, UnknownCause};

use crate::config::ServerConfig;
use crate::transport::{ListError, SendError, child_command, scrub};

/// The configured upstream servers.
#[derive(Debug, Clone, Default)]
pub struct Upstream {
    servers: BTreeMap<ServerName, ServerConfig>,
}

impl Upstream {
    pub fn new(servers: BTreeMap<ServerName, ServerConfig>) -> Self {
        Self { servers }
    }

    pub fn server(&self, name: &ServerName) -> Option<&ServerConfig> {
        self.servers.get(name)
    }

    /// Spawns the server and runs the MCP handshake, bounded by its call timeout. Every
    /// failure here happens before any `tools/call` is written, so it is `NotSent`.
    pub async fn connect(&self, name: &ServerName) -> Result<Connection, SendError> {
        let config = self
            .servers
            .get(name)
            .ok_or_else(|| SendError::NotSent(format!("unknown upstream server {name}")))?;
        let not_sent = |reason: String| {
            SendError::NotSent(format!(
                "failed to connect to upstream server {name}: {}",
                scrub(config, &reason)
            ))
        };
        let transport = TokioChildProcess::new(child_command(config))
            .map_err(|err| not_sent(err.to_string()))?;
        let service = tokio::time::timeout(config.call_timeout(), ().serve(transport))
            .await
            .map_err(|_| not_sent(format!("timed out after {}ms", config.call_timeout_ms)))?
            .map_err(|err| not_sent(err.to_string()))?;
        Ok(Connection {
            service,
            config: config.clone(),
        })
    }
}

/// A tool as the upstream lists it, with the hash policy entries pin.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolInfo {
    pub name: String,
    pub schema: SchemaHash,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
}

/// What the server answered to one `tools/call`.
#[derive(Debug, Clone, PartialEq)]
pub struct CallReply {
    /// `isError`, a JSON-RPC error, or a reply shape this client does not drive; the
    /// server answered, so the call may still have changed state.
    pub is_error: bool,
    pub result: Value,
}

/// One live session with a server; dropping it stops the child.
pub struct Connection {
    service: RunningService<RoleClient, ()>,
    config: ServerConfig,
}

impl Connection {
    pub fn is_closed(&self) -> bool {
        self.service.is_closed() || self.service.is_transport_closed()
    }

    pub async fn list_tools(&self) -> Result<Vec<ToolInfo>, ListError> {
        let listed =
            tokio::time::timeout(self.config.call_timeout(), self.service.list_all_tools())
                .await
                .map_err(|_| {
                    ListError(format!("timed out after {}ms", self.config.call_timeout_ms))
                })?
                .map_err(|err| ListError(scrub(&self.config, &err.to_string())))?;
        Ok(listed
            .into_iter()
            .map(|tool| {
                let annotations = tool.annotations.as_ref();
                ToolInfo {
                    schema: SchemaHash::of_tool(
                        tool.description.as_deref(),
                        &Value::Object(tool.input_schema.as_ref().clone()),
                    ),
                    read_only_hint: annotations.and_then(|a| a.read_only_hint),
                    destructive_hint: annotations.and_then(|a| a.destructive_hint),
                    name: tool.name.into_owned(),
                }
            })
            .collect())
    }

    /// Writes one `tools/call` and waits up to the call timeout. Never resends:
    /// `call_tool_once` drives no input-required rounds, each of which would be a send.
    pub async fn call(
        &self,
        tool: &str,
        args: &Map<String, Value>,
    ) -> Result<CallReply, SendError> {
        if self.is_closed() {
            // Nothing is written to a transport already known to be closed.
            return Err(SendError::NotSent(format!(
                "connection to {} closed before the call",
                self.config.command
            )));
        }
        let params = CallToolRequestParams::new(tool.to_owned()).with_arguments(args.clone());
        let answered = tokio::time::timeout(
            self.config.call_timeout(),
            self.service.call_tool_once(params),
        )
        .await
        .map_err(|_| SendError::Unknown {
            cause: UnknownCause::Timeout,
            detail: format!("no reply within {}ms", self.config.call_timeout_ms),
        })?;
        match answered {
            Ok(CallToolResponse::Complete(result)) => Ok(CallReply {
                is_error: result.is_error == Some(true),
                result: serde_json::to_value(&result).map_err(|err| SendError::Unknown {
                    cause: UnknownCause::TransportLost,
                    detail: format!("reply not representable as JSON: {err}"),
                })?,
            }),
            Ok(CallToolResponse::InputRequired(_)) => Ok(unsupported("input_required")),
            Ok(CallToolResponse::Task(_)) => Ok(unsupported("task")),
            Ok(_) => Ok(unsupported("non-final")),
            Err(ServiceError::McpError(error)) => Ok(CallReply {
                is_error: true,
                result: json!({ "error": error }),
            }),
            // The request was handed to the transport; a lost or undecodable reply says
            // nothing about whether the server applied it.
            Err(other) => Err(SendError::Unknown {
                cause: UnknownCause::TransportLost,
                detail: scrub(&self.config, &other.to_string()),
            }),
        }
    }
}

fn unsupported(kind: &str) -> CallReply {
    CallReply {
        is_error: true,
        result: json!({ "error": format!("upstream replied with a {kind} result, which tw does not drive") }),
    }
}
