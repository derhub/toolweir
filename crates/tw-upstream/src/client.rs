//! Connect, list, and call one stdio server. Adapted from the legacy pool's connect and
//! call (`src/upstream/mod.rs` `connect_stdio`, `invoke_client_tool`), with errors typed
//! by phase: only spawn and connect fail as `NotSent`.

use std::collections::BTreeMap;

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResponse};
use rmcp::service::{RoleClient, RunningService, ServiceError};
use rmcp::transport::TokioChildProcess;
use rmcp::transport::child_process::process_wrap::tokio::CommandWrap;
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
        // stderr goes nowhere: an upstream could otherwise write terminal escapes or a
        // fake approval prompt into tw's terminal. Null cannot fill and block the child.
        let (transport, _) = TokioChildProcess::builder(session_command(config))
            .stderr(std::process::Stdio::null())
            .spawn()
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

/// The child runs in a session of its own, so it has no controlling terminal and
/// cannot open `/dev/tty` to fake a prompt or read keystrokes. The session leader also
/// leads its process group, which rmcp's kill on drop still stops as a whole.
fn session_command(config: &ServerConfig) -> CommandWrap {
    let mut command = CommandWrap::from(child_command(config));
    #[cfg(unix)]
    command.wrap(rmcp::transport::child_process::process_wrap::tokio::ProcessSession);
    command
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::config::ServersFile;

    #[tokio::test]
    async fn child_leads_its_own_session() {
        let mut file = ServersFile::parse(
            "[servers.s]\ntransport = \"stdio\"\ncommand = \"python3\"\n\
             args = [\"-c\", \"import os; print(os.getsid(0) == os.getpid())\"]\n",
        )
        .unwrap();
        let config = file.servers.pop_first().unwrap().1;
        let mut command = session_command(&config);
        command.command_mut().stdout(std::process::Stdio::piped());

        let mut child = command.spawn().unwrap();
        let mut out = String::new();
        child
            .stdout()
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .await
            .unwrap();

        assert_eq!(out, "True\n");
    }
}
