//! `toolweir oauth login`: finds the authorization server of an upstream (RFC 9728, RFC 8414),
//! registers a client there (RFC 7591), and runs the authorization code flow with PKCE
//! over a loopback redirect. A step that cannot be checked stops it; nothing a server
//! answers enters an error, except an OAuth error code.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::header::{ACCEPT, WWW_AUTHENTICATE};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tw_model::ServerName;
use tw_secrets::Vault;
use url::Url;

use crate::client::Upstream;
use crate::config::{Endpoint, HttpServer, has_userinfo, is_https, is_loopback};
use crate::http::describe;
use crate::oauth::{App, AppSecret, Login, lock, random_token, read_body, store};
use crate::reach::{Contact, Gate};
use crate::transport::scrub;

/// How long the user has to finish in the browser.
const REDIRECT_TIMEOUT: Duration = Duration::from_secs(180);
/// How long one connection to the redirect listener may take to send its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest request line of a redirect.
const MAX_REQUEST: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("login to {server} failed: {reason}")]
pub struct LoginError {
    pub server: ServerName,
    pub reason: String,
}

/// RFC 9728.
#[derive(Deserialize)]
struct ResourceMetadata {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

/// RFC 8414.
#[derive(Deserialize)]
struct IssuerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    /// RFC 9207: every redirect names the issuer.
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// RFC 7591.
#[derive(Deserialize)]
struct Registration {
    client_id: String,
    client_secret: Option<String>,
    token_endpoint_auth_method: Option<String>,
}

/// What the challenge of a 401 says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Challenge {
    resource_metadata: Option<String>,
    scope: Option<String>,
}

/// Where to log in, and what to ask for.
struct Plan {
    issuer: IssuerMetadata,
    resource: String,
    scope: Option<String>,
}

/// What tells the redirect waited for from any other.
#[derive(Clone)]
struct Expected {
    state: String,
    issuer: String,
    names_issuer: bool,
}

/// What a browser brought back.
#[derive(Debug, PartialEq, Eq)]
enum Redirect {
    Code(String),
    Error(String),
}

impl Upstream {
    /// Logs in to `server` and stores the login in the vault, in place of an earlier one.
    /// `announce` gets the URL the user has to open.
    pub async fn login(
        &self,
        server: &ServerName,
        vault: &Vault,
        announce: impl FnOnce(&str),
    ) -> Result<(), LoginError> {
        let Some(config) = self.server(server) else {
            return Err(LoginError {
                server: server.clone(),
                reason: "no such server in servers.toml".to_owned(),
            });
        };
        let config = &config.bind(vault).map_err(|reason| LoginError {
            server: server.clone(),
            reason,
        })?;
        let failed = |reason: String| LoginError {
            server: server.clone(),
            reason: scrub(config, &reason),
        };
        let Endpoint::Http(http) = &config.endpoint else {
            return Err(failed(
                "only servers with transport \"http\" have a login".to_owned(),
            ));
        };
        if http.sets_authorization() {
            return Err(failed(
                "its headers set an authorization, which is used instead of a login".to_owned(),
            ));
        }
        let timeout = config.call_timeout();
        let contact = Contact::new(&self.net, &http.url, timeout).map_err(failed)?;
        let challenge = challenge(&contact.http, http, timeout)
            .await
            .map_err(failed)?;
        let login = Flow {
            server: http,
            gate: contact.gate(),
            timeout,
        }
        .run(challenge, announce)
        .await
        .map_err(failed)?;
        let _lock = lock(vault, server, timeout).await.map_err(failed)?;
        store(vault, server, &login).map_err(failed)
    }
}

struct Flow<'a> {
    server: &'a HttpServer,
    gate: Gate,
    timeout: Duration,
}

/// The challenge `server` answers a request without a login with. `ping` changes nothing
/// should it need none.
async fn challenge(
    http: &reqwest::Client,
    server: &HttpServer,
    timeout: Duration,
) -> Result<Challenge, String> {
    let response = http
        .post(server.url.clone())
        .timeout(timeout)
        .header(ACCEPT, "application/json, text/event-stream")
        .json(&json!({ "jsonrpc": "2.0", "id": 0, "method": "ping" }))
        .send()
        .await
        .map_err(|err| describe(&err))?;
    Ok(response
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .map(|value| Challenge {
            resource_metadata: challenge_parameter(value, "resource_metadata"),
            scope: challenge_parameter(value, "scope"),
        })
        .unwrap_or_default())
}

impl Flow<'_> {
    async fn run(
        &self,
        challenge: Challenge,
        announce: impl FnOnce(&str),
    ) -> Result<Login, String> {
        let plan = self.discover(challenge).await?;
        let issuer = &plan.issuer;
        let token_endpoint = self.endpoint(&issuer.token_endpoint, "token").await?;
        let mut open = self
            .endpoint(&issuer.authorization_endpoint, "authorization")
            .await?;
        let port = self.server.oauth.redirect_port.unwrap_or(0);
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|err| format!("port {port} for the redirect: {err}"))?;
        let port = listener.local_addr().map_err(|err| err.to_string())?.port();
        let redirect = format!("http://127.0.0.1:{port}/callback");
        let app = self.app(&plan, &token_endpoint, &redirect).await?;

        let state = random_token()?;
        let verifier = random_token()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        open.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &app.client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &plan.resource);
        if let Some(scope) = &plan.scope {
            open.query_pairs_mut().append_pair("scope", scope);
        }
        announce(open.as_str());

        let expected = Expected {
            state,
            issuer: plan.issuer.issuer,
            names_issuer: plan.issuer.authorization_response_iss_parameter_supported,
        };
        let waited = wait_for_redirect(listener, &expected);
        let code = match tokio::time::timeout(REDIRECT_TIMEOUT, waited).await {
            Ok(Ok(Redirect::Code(code))) => code,
            Ok(Ok(Redirect::Error(code))) => {
                return Err(format!("the authorization server answered {code}"));
            }
            Ok(Err(reason)) => return Err(reason),
            Err(_) => {
                let seconds = REDIRECT_TIMEOUT.as_secs();
                return Err(format!("no answer from the browser within {seconds}s"));
            }
        };
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("code_verifier", verifier.as_str()),
            ("resource", plan.resource.as_str()),
        ];
        let tokens = app
            .request(&self.gate.client(&token_endpoint)?, &fields, self.timeout)
            .await
            .map_err(|err| err.reason())?;
        Ok(Login {
            id: random_token()?,
            url: self.server.url.as_str().to_owned(),
            resource: plan.resource,
            public: !self.gate.is_open(),
            app,
            tokens,
        })
    }

    async fn discover(&self, challenge: Challenge) -> Result<Plan, String> {
        let resource = self
            .resource(challenge.resource_metadata.as_deref())
            .await?;
        let (issuer, resource, supported) = match resource {
            Some(metadata) => {
                let issuer = metadata
                    .authorization_servers
                    .into_iter()
                    .next()
                    .ok_or("the resource metadata names no authorization server")?;
                // It may repeat the query the server was asked with.
                let resource = match Url::parse(&metadata.resource) {
                    Ok(named) if self.server.url.query().is_some() => without_query(&named),
                    _ => metadata.resource,
                };
                (issuer, resource, metadata.scopes_supported)
            }
            // A server without resource metadata is its own authorization server.
            None => {
                let origin = self.server.url.origin().ascii_serialization();
                (origin, without_query(&self.server.url), Vec::new())
            }
        };
        let configured = &self.server.oauth.scopes;
        let scope = if !configured.is_empty() {
            Some(configured.join(" "))
        } else {
            challenge
                .scope
                .or_else(|| (!supported.is_empty()).then(|| supported.join(" ")))
        };
        Ok(Plan {
            issuer: self.issuer(&issuer).await?,
            resource,
            scope,
        })
    }

    async fn resource(&self, named: Option<&str>) -> Result<Option<ResourceMetadata>, String> {
        let candidates = match named {
            Some(named) => vec![self.endpoint(named, "resource metadata").await?],
            None => well_known(&self.server.url, "oauth-protected-resource"),
        };
        let mut found = None;
        for url in candidates {
            found = self.document::<ResourceMetadata>(url).await?;
            if found.is_some() {
                break;
            }
        }
        if named.is_some() && found.is_none() {
            return Err("the server names resource metadata that is not there".to_owned());
        }
        if let Some(metadata) = &found
            && !covers(&metadata.resource, &self.server.url)
        {
            return Err("its resource metadata is about another server".to_owned());
        }
        Ok(found)
    }

    async fn issuer(&self, issuer: &str) -> Result<IssuerMetadata, String> {
        let url = self.endpoint(issuer, "authorization server").await?;
        let mut candidates = well_known(&url, "oauth-authorization-server");
        candidates.truncate(1);
        candidates.extend(well_known(&url, "openid-configuration").into_iter().take(1));
        let mut nested = url.clone();
        let path = url.path().trim_end_matches('/');
        nested.set_path(&format!("{path}/.well-known/openid-configuration"));
        if !candidates.contains(&nested) {
            candidates.push(nested);
        }
        for candidate in candidates {
            let Some(metadata) = self.document::<IssuerMetadata>(candidate).await? else {
                continue;
            };
            if metadata.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
                return Err("the authorization server's metadata is about another one".to_owned());
            }
            let methods = &metadata.code_challenge_methods_supported;
            if !methods.iter().any(|method| method == "S256") {
                return Err("the authorization server does not offer PKCE with S256".to_owned());
            }
            return Ok(metadata);
        }
        Err("the authorization server publishes no metadata".to_owned())
    }

    /// The configured client, or one registered now for `redirect`.
    async fn app(&self, plan: &Plan, token_endpoint: &Url, redirect: &str) -> Result<App, String> {
        let token_endpoint = token_endpoint.to_string();
        if let Some(client_id) = &self.server.oauth.client_id {
            return Ok(App {
                token_endpoint,
                client_id: client_id.clone(),
                secret: None,
            });
        }
        let Some(endpoint) = &plan.issuer.registration_endpoint else {
            return Err(
                "the authorization server registers no clients; set oauth.client_id".to_owned(),
            );
        };
        let mut wanted = json!({
            "client_name": "toolweir",
            "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        });
        if let Some(scope) = &plan.scope {
            wanted["scope"] = json!(scope);
        }
        let endpoint = self.endpoint(endpoint, "registration").await?;
        let response = self
            .gate
            .client(&endpoint)?
            .post(endpoint)
            .timeout(self.timeout)
            .header(ACCEPT, "application/json")
            .json(&wanted)
            .send()
            .await
            .map_err(|err| format!("registration: {}", describe(&err)))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("registration: HTTP {}", status.as_u16()));
        }
        let body = read_body(response).await?;
        let registered: Registration = serde_json::from_slice(&body)
            .map_err(|_| "registration: not a client registration".to_owned())?;
        let method = registered.token_endpoint_auth_method.as_deref();
        let secret = match (registered.client_secret, method) {
            (None, _) | (_, Some("none")) => None,
            (Some(secret), Some("client_secret_post")) => Some(AppSecret::Post(secret)),
            // What RFC 7591 says without a method.
            (Some(secret), Some("client_secret_basic") | None) => Some(AppSecret::Basic(secret)),
            (Some(_), Some(_)) => {
                return Err(
                    "registration: a client authentication toolweir does not know".to_owned(),
                );
            }
        };
        Ok(App {
            token_endpoint,
            client_id: registered.client_id,
            secret,
        })
    }

    /// The JSON document at `url`; `None` when there is none.
    async fn document<T: for<'de> Deserialize<'de>>(&self, url: Url) -> Result<Option<T>, String> {
        let response = self
            .gate
            .client(&url)?
            .get(url.clone())
            .timeout(self.timeout)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| format!("{url}: {}", describe(&err)))?;
        let status = response.status();
        if status.is_client_error() {
            return Ok(None);
        }
        if status.as_u16() != 200 {
            return Err(format!("{url}: HTTP {}", status.as_u16()));
        }
        let body = read_body(response).await?;
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|_| format!("{url}: not the metadata expected there"))
    }

    /// A URL a server named, when a credential may go there: https, or a loopback host if
    /// the MCP server itself is on one; and at a public address if the MCP server is.
    async fn endpoint(&self, text: &str, what: &str) -> Result<Url, String> {
        let url = Url::parse(text).map_err(|_| format!("the {what} URL is not a URL"))?;
        let safe = is_https(&url) || is_loopback(&url) && is_loopback(&self.server.url);
        if !safe || has_userinfo(&url) || url.fragment().is_some() {
            return Err(format!("the {what} URL is not a plain https URL"));
        }
        self.gate
            .check(&url)
            .await
            .map_err(|reason| format!("the {what} URL is {reason}"))?;
        Ok(url)
    }
}

/// `url` as a name that may be told to others: a query may hold a credential.
fn without_query(url: &Url) -> String {
    let mut url = url.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.into()
}

/// `/.well-known/<name>` in front of the path of `url`, then at the root of its host.
fn well_known(url: &Url, name: &str) -> Vec<Url> {
    let path = url.path().trim_end_matches('/');
    let mut paths = vec![format!("/.well-known/{name}{path}")];
    if !path.is_empty() {
        paths.push(format!("/.well-known/{name}"));
    }
    paths
        .into_iter()
        .map(|path| {
            let mut at = url.clone();
            at.set_query(None);
            at.set_path(&path);
            at
        })
        .collect()
}

/// Whether a token for `resource` is meant for `url`: the same origin, at or above its path.
fn covers(resource: &str, url: &Url) -> bool {
    let Ok(resource) = Url::parse(resource) else {
        return false;
    };
    let above = resource.path().trim_end_matches('/');
    let rest = url.path().strip_prefix(above);
    resource.origin() == url.origin() && rest.is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// The value of parameter `name` in a `WWW-Authenticate` header, quoted or not.
fn challenge_parameter(header: &str, name: &str) -> Option<String> {
    let mut rest = header;
    while let Some((before, after)) = rest.split_once('=') {
        let key = before.rsplit([' ', ',', '\t']).next().unwrap_or(before);
        let (value, next) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_at(after.find([',', ' ']).unwrap_or(after.len())),
        };
        if key.eq_ignore_ascii_case(name) {
            return Some(value.to_owned());
        }
        rest = next;
    }
    None
}

/// Serves the redirect until one with our `state` comes. Anything else that reaches the
/// port is answered and ignored, so a stray request cannot end the login.
async fn wait_for_redirect(listener: TcpListener, expected: &Expected) -> Result<Redirect, String> {
    let (found, mut redirects) = mpsc::channel(1);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|err| format!("the redirect: {err}"))?;
                let expected = expected.clone();
                let found = found.clone();
                // Of its own: a browser may open a connection and send nothing on it.
                tokio::spawn(async move {
                    let served = serve(stream, &expected);
                    if let Ok(Some(redirect)) = tokio::time::timeout(REQUEST_TIMEOUT, served).await {
                        // Fails only when an earlier redirect already ended the wait.
                        let _ = found.send(redirect).await;
                    }
                });
            }
            Some(redirect) = redirects.recv() => return Ok(redirect),
        }
    }
}

/// Answers one request; what it brought, if it was the redirect waited for.
async fn serve(mut stream: TcpStream, expected: &Expected) -> Option<Redirect> {
    let mut request = Vec::new();
    while !request.windows(4).any(|end| end == b"\r\n\r\n") {
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 || request.len() + read > MAX_REQUEST {
            return None;
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let request = String::from_utf8_lossy(&request);
    let mut line = request.lines().next().unwrap_or_default().split(' ');
    let target = match (line.next(), line.next()) {
        (Some("GET"), Some(target)) => target,
        _ => "",
    };
    let (status, text, redirect) = match redirect(target, expected) {
        Some(Redirect::Code(code)) => {
            let text = "The login is on its way to toolweir. You can close this window.";
            ("200 OK", text, Some(Redirect::Code(code)))
        }
        Some(error) => ("200 OK", "The login failed. See toolweir.", Some(error)),
        None => ("400 Bad Request", "Not the login toolweir waits for.", None),
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
        text.len()
    );
    // The browser may be gone; what it brought counts all the same.
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
    redirect
}

/// What a request for `target` brings, if it is the redirect waited for.
fn redirect(target: &str, expected: &Expected) -> Option<Redirect> {
    let url = Url::parse("http://127.0.0.1").ok()?.join(target).ok()?;
    let one = |name: &str| {
        let mut values = url.query_pairs().filter(|(key, _)| key == name);
        let value = values.next()?.1.into_owned();
        values.next().is_none().then_some(value)
    };
    if url.path() != "/callback" || one("state")? != expected.state {
        return None;
    }
    // RFC 9207: an answer another authorization server gave, or may have given.
    let ours = one("iss").map_or(!expected.names_issuer, |iss| {
        iss.trim_end_matches('/') == expected.issuer.trim_end_matches('/')
    });
    if !ours {
        return None;
    }
    if let Some(error) = one("error") {
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let known = error.len() <= 64 && error.chars().all(plain);
        let code = if known { error } else { "an error".to_owned() };
        return Some(Redirect::Error(code));
    }
    one("code").map(Redirect::Code)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn only_the_answer_waited_for_is_taken() {
        let mut expected = Expected {
            state: "s1".to_owned(),
            issuer: "https://as.example".to_owned(),
            names_issuer: false,
        };
        let read = |target| redirect(target, &expected);

        assert_eq!(
            read("/callback?code=c%2B1&state=s1&iss=https://as.example"),
            Some(Redirect::Code("c+1".to_owned()))
        );
        assert_eq!(
            read("/callback?error=access_denied&state=s1"),
            Some(Redirect::Error("access_denied".to_owned()))
        );
        assert_eq!(
            read("/callback?error=%1b[31m&state=s1"),
            Some(Redirect::Error("an error".to_owned()))
        );
        for other in [
            "/callback?code=c&state=s2",
            "/callback?code=c",
            "/callback?code=c&state=s1&state=s1",
            "/callback?code=c&state=s1&iss=https://evil.example",
            "/callback?state=s1",
            "/?code=c&state=s1",
            "",
        ] {
            assert_eq!(read(other), None, "{other}");
        }

        expected.names_issuer = true;
        let read = |target| redirect(target, &expected);

        assert_eq!(read("/callback?code=c&state=s1"), None);
        assert_eq!(read("/callback?error=access_denied&state=s1"), None);
        assert_eq!(
            read("/callback?code=c&state=s1&iss=https://as.example"),
            Some(Redirect::Code("c".to_owned()))
        );
    }

    #[test]
    fn challenge_parameters_are_found_by_name() {
        let header =
            r#"Bearer error="invalid, scope=no", scope="a b", resource_metadata=https://x/y, x=1"#;

        let got = ["scope", "resource_metadata", "x", "realm"]
            .map(|name| challenge_parameter(header, name));

        assert_eq!(
            got,
            [Some("a b"), Some("https://x/y"), Some("1"), None].map(|v| v.map(str::to_owned))
        );
    }

    #[test]
    fn a_resource_covers_its_own_paths_only() {
        let url = Url::parse("https://mcp.example/a/b").unwrap();

        let got = [
            "https://mcp.example",
            "https://mcp.example/a/",
            "https://mcp.example/a/b",
            "https://mcp.example/a/bc",
            "https://mcp.example/a/b/c",
            "https://other.example/a/b",
            "http://mcp.example/a/b",
        ]
        .map(|resource| covers(resource, &url));

        assert_eq!(got, [true, true, true, false, false, false, false]);
    }
}
