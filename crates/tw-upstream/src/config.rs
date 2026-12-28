//! `servers.toml`: one `[servers.<name>]` table per upstream. Unknown keys, and keys of
//! the other transport, are refused, so a typo never silently drops a limit.

use std::collections::BTreeMap;
use std::time::Duration;

use http::{HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tw_model::ServerName;
use url::{Host, Url};

use crate::transport::child_env;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid servers file: {0}")]
    Parse(#[from] toml::de::Error),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServersFile {
    #[serde(default)]
    pub servers: BTreeMap<ServerName, ServerConfig>,
}

impl ServersFile {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }
}

/// How a server is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Stdio(StdioServer),
    Http(HttpServer),
}

/// `transport = "stdio"`: a child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioServer {
    pub command: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// `transport = "http"`: Streamable HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpServer {
    pub url: Url,
    /// Sent with every request to `url`. Every value is taken for a credential and scrubbed
    /// from results. With an `authorization` header no login is used.
    pub headers: BTreeMap<String, String>,
    pub oauth: OAuthConfig,
}

impl HttpServer {
    /// Whether its headers take the place of a login.
    pub(crate) fn sets_authorization(&self) -> bool {
        self.headers.contains_key("authorization")
    }
}

/// `[servers.<name>.oauth]`: what `tw oauth login` does not find out by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    /// A public client registered by hand; without it, one is registered at login.
    pub client_id: Option<String>,
    /// Requested instead of the scopes the server names.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Loopback port of the redirect; any free one without it.
    pub redirect_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "ServerTable")]
pub struct ServerConfig {
    pub endpoint: Endpoint,
    /// Extra sends after a `NotSent` (or a Read's `Unknown`); never after a write that
    /// may have reached the server.
    pub max_retries: u32,
    pub retry_backoff_ms: u64,
    /// Consecutive failed calls that open the breaker; 0 disables it.
    pub circuit_breaker_threshold: u32,
    pub circuit_breaker_cooldown_ms: u64,
    /// Sends per sliding minute; 0 disables the limit.
    pub max_calls_per_minute: u32,
    /// Bounds connect and each `tools/call`; a call past it is `Unknown(Timeout)`.
    pub call_timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Stdio,
    Http,
}

/// A `[servers.<name>]` table as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerTable {
    transport: Transport,
    command: Option<String>,
    args: Option<Vec<String>>,
    env: Option<BTreeMap<String, String>>,
    url: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    oauth: Option<OAuthConfig>,
    #[serde(default)]
    max_retries: u32,
    #[serde(default = "default_retry_backoff_ms")]
    retry_backoff_ms: u64,
    #[serde(default)]
    circuit_breaker_threshold: u32,
    #[serde(default = "default_circuit_breaker_cooldown_ms")]
    circuit_breaker_cooldown_ms: u64,
    #[serde(default)]
    max_calls_per_minute: u32,
    #[serde(default = "default_call_timeout_ms")]
    call_timeout_ms: u64,
}

impl TryFrom<ServerTable> for ServerConfig {
    type Error = String;

    fn try_from(table: ServerTable) -> Result<Self, String> {
        let endpoint = match table.transport {
            Transport::Stdio => {
                let foreign = [
                    ("url", table.url.is_some()),
                    ("headers", table.headers.is_some()),
                    ("oauth", table.oauth.is_some()),
                ];
                refuse_foreign("stdio", foreign)?;
                Endpoint::Stdio(StdioServer {
                    command: table.command.ok_or("missing field `command`")?,
                    args: table.args.unwrap_or_default(),
                    env: table.env.unwrap_or_default(),
                })
            }
            Transport::Http => {
                let foreign = [
                    ("command", table.command.is_some()),
                    ("args", table.args.is_some()),
                    ("env", table.env.is_some()),
                ];
                refuse_foreign("http", foreign)?;
                Endpoint::Http(HttpServer {
                    url: server_url(&table.url.ok_or("missing field `url`")?)?,
                    headers: checked_headers(table.headers.unwrap_or_default())?,
                    oauth: table.oauth.unwrap_or_default(),
                })
            }
        };
        Ok(Self {
            endpoint,
            max_retries: table.max_retries,
            retry_backoff_ms: table.retry_backoff_ms,
            circuit_breaker_threshold: table.circuit_breaker_threshold,
            circuit_breaker_cooldown_ms: table.circuit_breaker_cooldown_ms,
            max_calls_per_minute: table.max_calls_per_minute,
            call_timeout_ms: table.call_timeout_ms,
        })
    }
}

fn refuse_foreign(transport: &str, keys: [(&str, bool); 3]) -> Result<(), String> {
    match keys.into_iter().find(|(_, set)| *set) {
        Some((key, _)) => Err(format!(
            "`{key}` is not a key of a server with transport \"{transport}\""
        )),
        None => Ok(()),
    }
}

/// Credentials go to it, so it is https, or a loopback host.
fn server_url(text: &str) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|err| format!("`url` is not a URL: {err}"))?;
    if !is_https(&url) && !is_loopback(&url) {
        return Err("`url` must be https, or http to a loopback host".to_owned());
    }
    if has_userinfo(&url) || url.fragment().is_some() {
        return Err("`url` must have no user, password, or fragment".to_owned());
    }
    Ok(url)
}

/// Names the transport sets itself would be refused at every request.
fn checked_headers(headers: BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    const RESERVED: [&str; 6] = [
        "accept",
        "content-length",
        "content-type",
        "host",
        "last-event-id",
        "transfer-encoding",
    ];
    let mut checked = BTreeMap::new();
    for (name, value) in headers {
        let parsed = HeaderName::try_from(name.as_str())
            .map_err(|_| format!("`{name}` is not a header name"))?;
        if RESERVED.contains(&parsed.as_str()) || parsed.as_str().starts_with("mcp-") {
            return Err(format!("header `{name}` is set by tw"));
        }
        if HeaderValue::try_from(value.as_str()).is_err() {
            return Err(format!("the value of header `{name}` cannot be sent"));
        }
        if checked.insert(parsed.as_str().to_owned(), value).is_some() {
            return Err(format!("header `{name}` is set twice"));
        }
    }
    Ok(checked)
}

pub(crate) fn is_https(url: &Url) -> bool {
    url.scheme() == "https"
}

/// Plain http to this machine.
pub(crate) fn is_loopback(url: &Url) -> bool {
    let local = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    url.scheme() == "http" && local
}

pub(crate) fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

impl ServerConfig {
    /// Whether `tw oauth login` can make a login that a connection then uses.
    pub fn takes_login(&self) -> bool {
        matches!(&self.endpoint, Endpoint::Http(server) if !server.sets_authorization())
    }

    pub fn call_timeout(&self) -> Duration {
        Duration::from_millis(self.call_timeout_ms)
    }

    /// What selects the program and the account a request reaches. Limits and timeouts do
    /// not, so changing them leaves it as it was. Holds credentials.
    ///
    /// Of a child: the command, and the environment and working directory it gets from this
    /// process when started now, but not the files it reads; `None` when the working
    /// directory cannot be read. Over HTTP: the URL, the headers, and the id of the `login`.
    pub(crate) fn identity(&self, login: Option<&str>) -> Option<Value> {
        let server = match &self.endpoint {
            Endpoint::Stdio(server) => server,
            Endpoint::Http(server) => {
                return Some(json!({
                    "transport": "http",
                    "url": server.url.as_str(),
                    "headers": server.headers,
                    "login": login,
                }));
            }
        };
        // As bytes: neither a path nor a value has to be UTF-8.
        let env: Vec<_> = child_env(server)
            .iter()
            .map(|(name, value)| {
                [name.as_encoded_bytes(), value.as_encoded_bytes()].map(Value::from)
            })
            .collect();
        let dir = std::env::current_dir().ok()?;
        Some(json!({
            "transport": "stdio",
            "command": server.command,
            "args": server.args,
            "env": env,
            "dir": dir.as_os_str().as_encoded_bytes(),
        }))
    }

    /// Configured values that may be credentials; scrubbed from error text.
    pub(crate) fn sensitive_values(&self) -> impl Iterator<Item = &str> {
        let values = match &self.endpoint {
            Endpoint::Stdio(server) => server.env.values(),
            Endpoint::Http(server) => server.headers.values(),
        };
        values.map(String::as_str)
    }
}

fn default_retry_backoff_ms() -> u64 {
    200
}

fn default_circuit_breaker_cooldown_ms() -> u64 {
    30_000
}

fn default_call_timeout_ms() -> u64 {
    30_000
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn http(keys: &str) -> Result<ServerConfig, String> {
        let text = format!("[servers.s]\ntransport = \"http\"\n{keys}\n");
        ServersFile::parse(&text)
            .map(|mut file| file.servers.pop_first().unwrap().1)
            .map_err(|err| err.to_string())
    }

    #[test]
    fn http_server_reads_url_headers_and_oauth() {
        let got = http(
            "url = \"https://mcp.example/v1\"\nheaders = { X-Key = \"abc\" }\n\
             [servers.s.oauth]\nclient_id = \"id\"\nscopes = [\"a\"]\nredirect_port = 7777",
        )
        .unwrap();

        let expected = HttpServer {
            url: Url::parse("https://mcp.example/v1").unwrap(),
            headers: BTreeMap::from([("x-key".to_owned(), "abc".to_owned())]),
            oauth: OAuthConfig {
                client_id: Some("id".to_owned()),
                scopes: vec!["a".to_owned()],
                redirect_port: Some(7777),
            },
        };
        assert_eq!(got.endpoint, Endpoint::Http(expected));
    }

    #[test]
    fn unsafe_or_foreign_http_keys_are_refused() {
        let refused = [
            ("", "missing field `url`"),
            (
                "url = \"http://mcp.example/\"",
                "`url` must be https, or http to a loopback host",
            ),
            (
                "url = \"https://u:p@mcp.example/\"",
                "`url` must have no user, password, or fragment",
            ),
            (
                "url = \"https://mcp.example/\"\ncommand = \"x\"",
                "`command` is not a key of a server with transport \"http\"",
            ),
            (
                "url = \"https://mcp.example/\"\nheaders = { Mcp-Session-Id = \"x\" }",
                "header `Mcp-Session-Id` is set by tw",
            ),
            (
                "url = \"https://mcp.example/\"\nheaders = { a = \"1\", A = \"2\" }",
                "header `a` is set twice",
            ),
        ];
        for (keys, message) in refused {
            let err = http(keys).unwrap_err();
            assert!(err.contains(message), "{keys}: {err}");
        }
        assert!(http("url = \"http://127.0.0.1:8080/mcp\"").is_ok());
        assert!(http("url = \"http://127.0.0.1.evil.example/mcp\"").is_err());
    }
}
