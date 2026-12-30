//! Connect to, list, and call one server, with errors typed by phase: only what happens
//! before the `tools/call` request is written fails as `NotSent` or `NeedsAuth`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use rmcp::ServiceExt;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, GetPromptRequestParams, GetPromptResponse,
    ReadResourceRequestParams, ReadResourceResponse,
};
use rmcp::service::{ClientInitializeError, RoleClient, RunningService, ServiceError};
use rmcp::transport::TokioChildProcess;
use rmcp::transport::child_process::process_wrap::tokio::CommandWrap;
use serde::Serialize;
use serde_json::{Map, Value, json};
use tw_model::{SchemaHash, SecretName, ServerName, Target, UnknownCause};
use tw_secrets::{Scrubber, SecretValue, Vault};

use crate::config::{Endpoint, HttpServer, ServerConfig, StdioServer};
use crate::http::{self, Refused};
use crate::oauth::{self, Login, Logins};
use crate::reach::Net;
use crate::transport::{ListError, SendError, child_command, scrub};

/// Said instead of asking for a login, which such a server does not use.
const HEADER_REFUSED: &str = "it refused the authorization its headers set in servers.toml";

/// The configured upstream servers.
#[derive(Debug, Clone, Default)]
pub struct Upstream {
    servers: BTreeMap<ServerName, ServerConfig>,
    pub(crate) net: Net,
}

impl Upstream {
    pub fn new(servers: BTreeMap<ServerName, ServerConfig>) -> Self {
        Self {
            servers,
            net: Net::default(),
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &ServerName> {
        self.servers.keys()
    }

    /// Every secret a server refers to.
    pub fn secret_names(&self) -> BTreeSet<SecretName> {
        let servers = self.servers.values();
        servers.flat_map(ServerConfig::secret_names).collect()
    }

    /// The credentials every HTTP server gets and those in its stored login, found without
    /// connecting to it. `known` has the values of [`Self::secret_names`]. An error names the
    /// server it concerns.
    pub fn credentials(
        &self,
        vault: &Vault,
        known: &[(SecretName, SecretValue)],
    ) -> Result<Vec<String>, (ServerName, String)> {
        let mut found = Vec::new();
        for (name, config) in &self.servers {
            let Endpoint::Http(server) = &config.endpoint else {
                continue;
            };
            found.extend(server.known_credentials(known));
            // Also when the headers take its place now: an earlier run may have used it.
            let login = oauth::stored_secrets(vault, name, server);
            found.extend(login.map_err(|reason| (name.clone(), reason))?);
        }
        Ok(found)
    }

    pub fn server(&self, name: &ServerName) -> Option<&ServerConfig> {
        self.servers.get(name)
    }

    /// Reaches the server and runs the MCP handshake, bounded by its call timeout. Every
    /// failure here happens before any `tools/call` is written, so it is `NotSent`, or
    /// `NeedsAuth` when only a login helps. Secrets and credentials used on the way are in
    /// `scrubber` before the server sees them.
    pub async fn connect(
        &self,
        name: &ServerName,
        vault: &Vault,
        scrubber: &RefCell<Scrubber>,
    ) -> Result<Connection, SendError> {
        let config = self
            .servers
            .get(name)
            .ok_or_else(|| SendError::NotSent(format!("unknown upstream server {name}")))?;
        let config = config.bind(vault).map_err(|reason| {
            SendError::NotSent(format!(
                "failed to connect to upstream server {name}: {reason}"
            ))
        })?;
        for value in config.bound_values() {
            scrubber.borrow_mut().add(value);
        }
        let link = Link {
            name,
            config: &config,
            vault,
            net: &self.net,
        };
        match &config.endpoint {
            Endpoint::Stdio(server) => {
                let service = link.spawn(server).await?;
                Ok(link.connection(service, None))
            }
            Endpoint::Http(server) => link.log_in(server, scrubber).await,
        }
    }

    /// What a request to `name` reaches, to be compared before it is sent again: over
    /// `conn` when it is open, else over a connection made now. `None` when unknown. Holds
    /// credentials.
    pub fn identity(
        &self,
        name: &ServerName,
        vault: &Vault,
        conn: Option<&Connection>,
    ) -> Option<Value> {
        if let Some(open) = conn.filter(|conn| !conn.is_closed()) {
            let login = open.login.as_ref().map(|login| login.id.as_str());
            return open.config.identity(login);
        }
        let config = self.server(name)?.bind(vault).ok()?;
        let login = stored_login(name, &config, vault).ok()?;
        config.identity(login.as_deref())
    }

    /// The id of the stored login a connection to `name` uses: another one after each `toolweir
    /// oauth login`, the same after a refresh. `None` when its headers take the place of one.
    pub fn login_id(&self, name: &ServerName, vault: &Vault) -> Result<Option<String>, String> {
        match self.server(name).filter(|config| config.takes_login()) {
            Some(config) => stored_login(name, &config.bind(vault)?, vault),
            None => Ok(None),
        }
    }
}

/// [`Upstream::login_id`] of the bound `config`.
fn stored_login(
    name: &ServerName,
    config: &ServerConfig,
    vault: &Vault,
) -> Result<Option<String>, String> {
    let Endpoint::Http(server) = &config.endpoint else {
        return Ok(None);
    };
    if server.sets_authorization() {
        return Ok(None);
    }
    let login = oauth::stored(vault, name)?.filter(|login| login.is_for(server));
    Ok(login.map(|login| login.id))
}

/// One server being connected to.
struct Link<'a> {
    name: &'a ServerName,
    config: &'a ServerConfig,
    vault: &'a Vault,
    net: &'a Net,
}

impl Link<'_> {
    async fn spawn(&self, server: &StdioServer) -> Result<Session, SendError> {
        // stderr goes nowhere: an upstream could otherwise write terminal escapes or a
        // fake approval prompt into toolweir's terminal. Null cannot fill and block the child.
        let (transport, _) = TokioChildProcess::builder(session_command(server))
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|err| self.not_sent(&err.to_string()))?;
        self.handshake(().serve(transport)).await
    }

    /// Connects with the stored login, if any. A server that refuses one that looked good
    /// gets a refreshed one, once.
    async fn log_in(
        &self,
        server: &HttpServer,
        scrubber: &RefCell<Scrubber>,
    ) -> Result<Connection, SendError> {
        for value in server.credentials() {
            scrubber.borrow_mut().add(&value);
        }
        let logins = Logins {
            server: self.name,
            config: server,
            vault: self.vault,
            scrubber,
            net: self.net,
            timeout: self.config.call_timeout(),
        };
        let mut refused = None;
        loop {
            let login = if server.sets_authorization() {
                None
            } else {
                logins.current(refused.as_ref()).await?
            };
            let token = login.as_ref().map(|login| login.tokens.access.as_str());
            let (transport, wants_login) =
                http::transport(server, token, self.config.call_timeout())
                    .map_err(|reason| self.not_sent(&reason))?;
            match self.handshake(().serve(transport)).await {
                Ok(service) => {
                    let mut conn = self.connection(service, login);
                    conn.refused = wants_login;
                    return Ok(conn);
                }
                Err(_) if wants_login.get() && login.is_some() && refused.is_none() => {
                    refused = login;
                }
                Err(_) if wants_login.get() && server.sets_authorization() => {
                    return Err(self.not_sent(HEADER_REFUSED));
                }
                Err(_) if wants_login.get() => return Err(logins.needs_auth()),
                Err(err) => return Err(err),
            }
        }
    }

    async fn handshake(
        &self,
        serving: impl Future<Output = Result<Session, ClientInitializeError>>,
    ) -> Result<Session, SendError> {
        tokio::time::timeout(self.config.call_timeout(), serving)
            .await
            .map_err(|_| {
                self.not_sent(&format!(
                    "timed out after {}ms",
                    self.config.call_timeout_ms
                ))
            })?
            .map_err(|err| self.not_sent(&err.to_string()))
    }

    fn connection(&self, service: Session, login: Option<Login>) -> Connection {
        Connection {
            service,
            name: self.name.clone(),
            config: self.config.clone(),
            login_command: oauth::login_command(self.vault, self.name),
            login,
            refused: Refused::default(),
        }
    }

    fn not_sent(&self, reason: &str) -> SendError {
        SendError::NotSent(format!(
            "failed to connect to upstream server {}: {}",
            self.name,
            scrub(self.config, reason)
        ))
    }
}

/// A tool as the upstream lists it, with the hash policy entries pin.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolInfo {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub schema: SchemaHash,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
}

/// What the server answered to one request.
#[derive(Debug, Clone, PartialEq)]
pub struct CallReply {
    /// `isError`, a JSON-RPC error, or a request for input, which this client does not
    /// drive; the server answered, so the call may still have changed state.
    pub is_error: bool,
    pub result: Value,
}

type Session = RunningService<RoleClient, ()>;

/// One live session with a server; dropping it ends the session and stops a child.
pub struct Connection {
    service: Session,
    name: ServerName,
    config: ServerConfig,
    login_command: String,
    login: Option<Login>,
    refused: Refused,
}

impl Connection {
    /// Also once its token is stale: a call would be refused, and then has no known
    /// outcome. A new connection refreshes it first.
    pub fn is_closed(&self) -> bool {
        self.service.is_closed()
            || self.service.is_transport_closed()
            || self.login.as_ref().is_some_and(|l| l.tokens.are_stale())
    }

    pub async fn list_tools(&self) -> Result<Vec<ToolInfo>, ListError> {
        let listed =
            tokio::time::timeout(self.config.call_timeout(), self.service.list_all_tools())
                .await
                .map_err(|_| {
                    ListError::Failed(format!("timed out after {}ms", self.config.call_timeout_ms))
                })?
                .map_err(|err| match &self.config.endpoint {
                    Endpoint::Http(server) if self.refused.get() => {
                        if server.sets_authorization() {
                            ListError::Failed(HEADER_REFUSED.to_owned())
                        } else {
                            ListError::NeedsAuth {
                                server: self.name.clone(),
                                login: self.login_command.clone(),
                            }
                        }
                    }
                    _ => ListError::Failed(self.scrubbed(&err.to_string())),
                })?;
        Ok(listed
            .into_iter()
            .map(|tool| {
                let annotations = tool.annotations.as_ref();
                let input_schema = Value::Object(tool.input_schema.as_ref().clone());
                ToolInfo {
                    schema: SchemaHash::of_tool(tool.description.as_deref(), &input_schema),
                    read_only_hint: annotations.and_then(|a| a.read_only_hint),
                    destructive_hint: annotations.and_then(|a| a.destructive_hint),
                    name: tool.name.into_owned(),
                    description: tool.description.map(|text| text.into_owned()),
                    input_schema,
                }
            })
            .collect())
    }

    /// Writes one request and waits up to the call timeout. Never resends: the `_once`
    /// methods drive no input-required rounds, each of which would be a send.
    pub async fn call(
        &self,
        target: &Target,
        args: &Map<String, Value>,
    ) -> Result<CallReply, SendError> {
        if self.is_closed() {
            // Nothing is written to a transport already known to be closed.
            return Err(SendError::NotSent(format!(
                "connection to {} closed before the call",
                self.name
            )));
        }
        let answered = tokio::time::timeout(self.config.call_timeout(), self.request(target, args))
            .await
            .map_err(|_| SendError::Unknown {
                cause: UnknownCause::Timeout,
                detail: format!("no reply within {}ms", self.config.call_timeout_ms),
            })?;
        match answered {
            Ok(reply) => reply,
            // Only ever the server's own words: `http.rs` stops the one error rmcp makes up
            // for a request it sent and that looks like this one, and for a `tools/call`
            // also what came with a failed HTTP status.
            Err(ServiceError::McpError(error)) => Ok(CallReply {
                is_error: true,
                result: json!({ "error": error }),
            }),
            // The request was handed to the transport; a lost or undecodable reply says
            // nothing about whether the server applied it.
            Err(other) => Err(SendError::Unknown {
                cause: UnknownCause::TransportLost,
                detail: self.scrubbed(&other.to_string()),
            }),
        }
    }

    /// Error text without the configured values and the token of this connection.
    fn scrubbed(&self, text: &str) -> String {
        let tokens = self.login.iter().map(|login| login.tokens.access.as_str());
        scrub(&self.config, &Scrubber::new(tokens).scrub_str(text))
    }

    async fn request(
        &self,
        target: &Target,
        args: &Map<String, Value>,
    ) -> Result<Result<CallReply, SendError>, ServiceError> {
        Ok(match target {
            Target::Fs { .. } => Err(SendError::NotSent(format!("{target} is on no server"))),
            Target::Tool { tool, .. } => {
                let params = CallToolRequestParams::new(tool.as_str().to_owned())
                    .with_arguments(args.clone());
                match self.service.call_tool_once(params).await? {
                    CallToolResponse::Complete(result) => {
                        reply(result.is_error == Some(true), &result)
                    }
                    CallToolResponse::InputRequired(_) => Ok(input_required()),
                    // The server took the call and goes on with it.
                    CallToolResponse::Task(_) => Err(unfinished("task")),
                    _ => Err(unfinished("non-final")),
                }
            }
            Target::Resource { uri, .. } => {
                let params = ReadResourceRequestParams::new(uri.as_str());
                match self.service.read_resource_once(params).await? {
                    ReadResourceResponse::Complete(result) => reply(false, &result),
                    _ => Ok(input_required()),
                }
            }
            Target::Prompt { prompt, .. } => {
                let params =
                    GetPromptRequestParams::new(prompt.as_str()).with_arguments(args.clone());
                match self.service.get_prompt_once(params).await? {
                    GetPromptResponse::Complete(result) => reply(false, &result),
                    _ => Ok(input_required()),
                }
            }
        })
    }
}

fn reply(is_error: bool, result: &impl Serialize) -> Result<CallReply, SendError> {
    let result = serde_json::to_value(result).map_err(|err| SendError::Unknown {
        cause: UnknownCause::TransportLost,
        detail: format!("reply not representable as JSON: {err}"),
    })?;
    Ok(CallReply { is_error, result })
}

fn input_required() -> CallReply {
    CallReply {
        is_error: true,
        result: json!({ "error": "upstream replied with an input_required result, which toolweir does not drive" }),
    }
}

fn unfinished(kind: &str) -> SendError {
    SendError::Unknown {
        cause: UnknownCause::TransportLost,
        detail: format!("upstream replied with a {kind} result, which toolweir does not drive"),
    }
}

/// The child runs in a session of its own, so it has no controlling terminal and
/// cannot open `/dev/tty` to fake a prompt or read keystrokes. The session leader also
/// leads its process group, which rmcp's kill on drop still stops as a whole.
fn session_command(server: &StdioServer) -> CommandWrap {
    let mut command = CommandWrap::from(child_command(server));
    #[cfg(unix)]
    command.wrap(rmcp::transport::child_process::process_wrap::tokio::ProcessSession);
    command
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn child_leads_its_own_session() {
        let server = StdioServer {
            command: "python3".to_owned(),
            args: ["-c", "import os; print(os.getsid(0) == os.getpid())"]
                .map(str::to_owned)
                .to_vec(),
            env: BTreeMap::new(),
        };
        let mut command = session_command(&server);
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
