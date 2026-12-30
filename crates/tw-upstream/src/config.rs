//! `servers.toml`: one `[servers.<name>]` table per upstream. Unknown keys, and keys of
//! the other transport, are refused, so a typo never silently drops a limit.
//!
//! What a query value in `url` costs is said at [`HttpServer::url`]. Values of `env` and
//! `headers`, `args`, and query values of `url` may hold `${secret:<name>}`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use http::{HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tw_model::{SecretName, ServerName};
use tw_secrets::{SecretValue, Vault};
use url::{Host, Url};

use crate::reference::{self, Filled};
use crate::transport::child_env;

#[derive(Debug, Error)]
pub enum ConfigError {
    /// Quotes nothing of the file, neither a value nor a key: either may hold a credential.
    #[error("invalid servers file: line {line}: {message}")]
    Parse { line: usize, message: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServersFile {
    #[serde(default)]
    pub servers: BTreeMap<ServerName, ServerConfig>,
}

impl ServersFile {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|err| {
            let before = err.span().and_then(|span| text.get(..span.start));
            ConfigError::Parse {
                line: before.unwrap_or_default().matches('\n').count() + 1,
                message: without_values(err.message()),
            }
        })
    }
}

/// `message` without the text of the file that serde and a refused server name quote. What
/// was expected instead comes last and is no such text; the quote may look like it.
fn without_values(message: &str) -> String {
    const QUOTING: [(&str, &str); 5] = [
        ("invalid type", ", expected "),
        ("invalid value", ", expected "),
        ("unknown variant", ", expected "),
        ("unknown field", ", expected "),
        ("server name", " must "),
    ];
    let quoting = QUOTING
        .into_iter()
        .find(|(kind, _)| message.starts_with(kind));
    let Some((kind, before)) = quoting else {
        return message.to_owned();
    };
    match message.rsplit_once(before) {
        Some((_, expected)) => format!("{kind}{before}{expected}"),
        None => kind.to_owned(),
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
    /// Every value in its query but `true` and `false` is taken for a credential, like those
    /// of `headers`. With `?mode=full`, `full` is `[REDACTED]` in every result, and `tw.fs`
    /// refuses to read or write a file that holds it. A write that carries the marker on is
    /// refused, so text read from such a server may not be fit to be written back.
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

    /// Everything in it that may be a credential, as written and decoded. `true` and
    /// `false` in the query are none, and too common in results to be scrubbed.
    pub(crate) fn credentials(&self) -> Vec<String> {
        let mut found = Vec::new();
        for value in self.headers.values() {
            // The token of `Bearer <token>` may come back alone.
            found.extend(value.rsplit(' ').next().map(str::to_owned));
            found.push(value.clone());
        }
        let pairs = self.url.query().unwrap_or_default().split('&');
        let pairs = pairs.filter(|pair| !pair.is_empty());
        for (raw, (name, value)) in pairs.zip(self.url.query_pairs()) {
            // `?<key>` alone is a name without a value.
            let (raw, decoded) = match raw.split_once('=') {
                Some((_, raw)) => (raw, value),
                None => (raw, name),
            };
            if matches!(raw, "true" | "false") {
                continue;
            }
            // Not every server reads `+` as a space.
            found.extend([raw.to_owned(), decoded.replace(' ', "+")]);
            found.push(decoded.into_owned());
        }
        found
    }

    /// [`Self::credentials`] with the `known` secrets in place of their references. A header
    /// or query value that refers to another secret, which is unset or put in by a proxy, is
    /// left out: this process does not know what is sent there.
    pub(crate) fn known_credentials(&self, known: &[(SecretName, SecretValue)]) -> Vec<String> {
        let mut bound = self.clone();
        bound.headers.clear();
        for (name, value) in &self.headers {
            if let Some(value) = reference::fill_known(value, known, str::to_owned) {
                bound.headers.insert(name.clone(), value);
            }
        }
        let pairs = self.url.query().unwrap_or_default().split('&');
        let pairs: Vec<_> = pairs
            .filter_map(|pair| reference::fill_known(pair, known, reference::query_encoded))
            .collect();
        bound.url.set_query(Some(&pairs.join("&")));
        bound.credentials()
    }
}

/// `[servers.<name>.oauth]`: what `toolweir oauth login` does not find out by itself.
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
    /// What its references stood for, once bound.
    filled: Filled,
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
        check_references(&endpoint)?;
        Ok(Self {
            endpoint,
            max_retries: table.max_retries,
            retry_backoff_ms: table.retry_backoff_ms,
            circuit_breaker_threshold: table.circuit_breaker_threshold,
            circuit_breaker_cooldown_ms: table.circuit_breaker_cooldown_ms,
            max_calls_per_minute: table.max_calls_per_minute,
            call_timeout_ms: table.call_timeout_ms,
            filled: Filled::default(),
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

/// Refuses a malformed reference, and one where nothing puts the value in its place.
fn check_references(endpoint: &Endpoint) -> Result<(), String> {
    let elsewhere = match endpoint {
        Endpoint::Stdio(server) => reference::is_in(&server.command).then_some("command"),
        Endpoint::Http(server) => {
            let client = server.oauth.client_id.iter();
            let mut oauth = client.chain(&server.oauth.scopes);
            oauth.any(|text| reference::is_in(text)).then_some("oauth")
        }
    };
    if let Some(key) = elsewhere {
        return Err(format!("`{key}` cannot refer to a secret"));
    }
    for text in referring(endpoint) {
        reference::names(text)?;
    }
    Ok(())
}

/// The texts of `endpoint` in which a reference is replaced.
fn referring(endpoint: &Endpoint) -> Vec<&str> {
    match endpoint {
        Endpoint::Stdio(server) => {
            let texts = server.args.iter().chain(server.env.values());
            texts.map(String::as_str).collect()
        }
        Endpoint::Http(server) => {
            let headers = server.headers.values().map(String::as_str);
            headers.chain(server.url.query()).collect()
        }
    }
}

/// Credentials go to it, so it is https, or a loopback host.
fn server_url(text: &str) -> Result<Url, String> {
    // Looked for in the text: parsing encodes the braces outside of the query.
    let (before, query) = text.split_once('?').unwrap_or((text, ""));
    let (query, fragment) = query.split_once('#').unwrap_or((query, ""));
    let mut names = query.split('&').map(|pair| pair.split('=').next());
    if reference::is_in(before)
        || reference::is_in(fragment)
        || names.any(|name| name.is_some_and(reference::is_in))
    {
        return Err("`url` can refer to a secret only in the values of its query".to_owned());
    }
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
            .map_err(|_| "a key of `headers` is not a header name")?;
        if let Some(reserved) = RESERVED.into_iter().find(|it| *it == parsed.as_str()) {
            return Err(format!("header `{reserved}` is set by toolweir"));
        }
        if parsed.as_str().starts_with("mcp-") {
            return Err("headers that start with `mcp-` are set by toolweir".to_owned());
        }
        check_header_value(&value)?;
        if checked.insert(parsed.as_str().to_owned(), value).is_some() {
            return Err("a header is set twice".to_owned());
        }
    }
    Ok(checked)
}

fn check_header_value(value: &str) -> Result<(), String> {
    match HeaderValue::try_from(value) {
        Ok(_) => Ok(()),
        Err(_) => Err("a value in `headers` cannot be sent".to_owned()),
    }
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
    /// Whether `toolweir oauth login` can make a login that a connection then uses.
    pub fn takes_login(&self) -> bool {
        matches!(&self.endpoint, Endpoint::Http(server) if !server.sets_authorization())
    }

    pub fn call_timeout(&self) -> Duration {
        Duration::from_millis(self.call_timeout_ms)
    }

    /// The secrets it refers to.
    pub(crate) fn secret_names(&self) -> BTreeSet<SecretName> {
        // Parsing refused every malformed reference.
        let names = referring(&self.endpoint).into_iter();
        names
            .filter_map(|text| reference::names(text).ok())
            .flatten()
            .collect()
    }

    /// This server with the vault's values in place of its references.
    pub(crate) fn bind(&self, vault: &Vault) -> Result<Self, String> {
        let mut filled = Filled::default();
        let mut bound = self.clone();
        match &mut bound.endpoint {
            Endpoint::Stdio(server) => {
                for text in server.args.iter_mut().chain(server.env.values_mut()) {
                    *text = filled.fill(text, vault, str::to_owned)?;
                }
            }
            Endpoint::Http(server) => {
                for value in server.headers.values_mut() {
                    *value = filled.fill(value, vault, str::to_owned)?;
                    check_header_value(value)?;
                }
                let query = server.url.query().filter(|query| reference::is_in(query));
                if let Some(query) = query.map(str::to_owned) {
                    let query = filled.fill(&query, vault, reference::query_encoded)?;
                    server.url.set_query(Some(&query));
                }
            }
        }
        bound.filled = filled;
        Ok(bound)
    }

    /// The values [`Self::bind`] put in.
    pub(crate) fn bound_values(&self) -> impl Iterator<Item = &str> {
        self.filled.values.iter().map(|value| value.expose())
    }

    /// What selects the program and the account a request reaches. Limits and timeouts do
    /// not, so changing them leaves it as it was. Holds credentials.
    ///
    /// Of a child: the command, and the environment and working directory it gets from this
    /// process when started now, but not the files it reads; `None` when the working
    /// directory cannot be read. Over HTTP: the URL, the headers, and the id of the `login`.
    /// `None` also when a proxy puts in a value this process does not know.
    pub(crate) fn identity(&self, login: Option<&str>) -> Option<Value> {
        if self.filled.has_placeholder {
            return None;
        }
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
    pub(crate) fn sensitive_values(&self) -> Vec<String> {
        let mut values = match &self.endpoint {
            Endpoint::Stdio(server) => server.env.values().cloned().collect(),
            Endpoint::Http(server) => server.credentials(),
        };
        values.extend(self.bound_values().map(str::to_owned));
        values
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
    fn a_parse_error_does_not_quote_the_file() {
        let http_errors = [
            "url = \"https://mcp.example/?key=s3cret\" x",
            "url = [\"https://mcp.example/?key=s3cret\"]",
            "url = \"http://mcp.example/?key=s3cret\"",
            "url = \"https://u:s3cret@mcp.example/\"",
            "headers = \"Bearer s3cret, expected a map\"",
            "max_retries = \"s3cret\"",
            "max_retries = -5371",
            "s3cret = 1",
            "\"Bearer `s3cret`, expected `x`\" = 1",
            "url = \"https://mcp.example/\"\nheaders = { \"Bearer s3cret\" = \"x\" }",
            "url = \"https://mcp.example/\"\nheaders = { mcp-s3cret = \"x\" }",
            "url = \"https://mcp.example/\"\nheaders = { x = \"s3cret\\n\" }",
            "url = \"https://mcp.example/\"\nheaders = { s3cret = \"x\", S3cret = \"x\" }",
        ]
        .map(|keys| http(keys).unwrap_err());
        let other_errors = [
            "\n[servers.s]\ntransport = \"s3cret\"",
            "\n[servers.\"s3cret \\\" must match\"]\ntransport = \"stdio\"\ncommand = \"x\"",
            "\n[s3cret]",
        ]
        .map(|text| ServersFile::parse(text).unwrap_err().to_string());

        let table_keys = "`transport`, `command`, `args`, `env`, `url`, `headers`, `oauth`, \
                          `max_retries`, `retry_backoff_ms`, `circuit_breaker_threshold`, \
                          `circuit_breaker_cooldown_ms`, `max_calls_per_minute`, `call_timeout_ms`";
        let expected = [
            "line 3: unexpected key or value, expected newline, `#`",
            "line 3: invalid type, expected a string",
            "line 1: `url` must be https, or http to a loopback host",
            "line 1: `url` must have no user, password, or fragment",
            "line 3: invalid type, expected a map",
            "line 3: invalid type, expected u32",
            "line 3: invalid value, expected u32",
            &format!("line 3: unknown field, expected one of {table_keys}"),
            &format!("line 3: unknown field, expected one of {table_keys}"),
            "line 1: a key of `headers` is not a header name",
            "line 1: headers that start with `mcp-` are set by toolweir",
            "line 1: a value in `headers` cannot be sent",
            "line 1: a header is set twice",
            "line 3: unknown variant, expected `stdio` or `http`",
            "line 2: server name must match ^[a-z][a-z0-9_]{0,63}$",
            "line 2: unknown field, expected `servers`",
        ]
        .map(|error| format!("invalid servers file: {error}"));
        assert_eq!([&http_errors[..], &other_errors[..]].concat(), expected);
    }

    #[test]
    fn credentials_are_header_values_and_query_values() {
        let config = http(
            "url = \"https://mcp.example/?a=x%2Fy+z&&read_only=true&b=k==&lone%21&c=\"\n\
             headers = { X-Key = \"Token abc\" }",
        )
        .unwrap();

        let expected = [
            "abc",
            "Token abc",
            "x%2Fy+z",
            "x/y+z",
            "x/y z",
            "k==",
            "k==",
            "k==",
            "lone%21",
            "lone!",
            "lone!",
            "",
            "",
            "",
        ];
        assert_eq!(config.sensitive_values(), expected);
    }

    #[test]
    fn a_secret_is_referred_to_only_where_its_value_is_put_in() {
        let malformed = "line 1: a secret is referred to as ${secret:<name>}";
        let outside = "line 1: `url` can refer to a secret only in the values of its query";
        let refused = [
            ("url = \"https://${secret:a}.example/\"", outside),
            ("url = \"https://mcp.example/${secret:a}\"", outside),
            ("url = \"https://mcp.example/?${secret:a}=b\"", outside),
            ("url = \"https://mcp.example/?a=b#${secret:a}\"", outside),
            (
                "url = \"https://mcp.example/?a=${secret:s3cret-}\"",
                malformed,
            ),
            (
                "url = \"https://mcp.example/\"\nheaders = { x = \"${secret:S3cret}\" }",
                malformed,
            ),
            (
                "url = \"https://mcp.example/\"\noauth = { client_id = \"${secret:a}\" }",
                "line 1: `oauth` cannot refer to a secret",
            ),
        ];
        let command = "[servers.s]\ntransport = \"stdio\"\ncommand = \"${secret:a}\"";

        let got = refused.map(|(keys, _)| http(keys).unwrap_err());
        let in_command = ServersFile::parse(command).unwrap_err().to_string();

        let expected = refused.map(|(_, error)| format!("invalid servers file: {error}"));
        assert_eq!(got, expected);
        assert_eq!(
            in_command,
            "invalid servers file: line 1: `command` cannot refer to a secret"
        );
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
                "headers that start with `mcp-` are set by toolweir",
            ),
            (
                "url = \"https://mcp.example/\"\nheaders = { a = \"1\", A = \"2\" }",
                "a header is set twice",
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
