use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};

use crate::clock::{self, unix_secs as now_unix};
use crate::config::{OAuthConfig, UpstreamServerConfig};
use crate::store::AssetError;
use crate::types::{AppPaths, ServerName};

const CALLBACK_PATH: &str = "/callback";

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("server '{0}' has no [servers.{0}.oauth] configuration")]
    OAuthNotConfigured(ServerName),
    #[error("failed to read OAuth token file {path}: {source}")]
    ReadToken {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse OAuth token JSON: {0}")]
    TokenJson(#[from] serde_json::Error),
    #[error("failed to write OAuth token file: {0}")]
    WriteToken(#[from] crate::store::AssetError),
    #[error("OAuth callback listener failed: {0}")]
    CallbackListener(String),
    #[error("OAuth login timed out waiting for browser callback")]
    CallbackTimeout,
    #[error("OAuth callback returned error: {0}")]
    CallbackError(String),
    #[error("OAuth state mismatch in callback")]
    StateMismatch,
    #[error("OAuth token endpoint request failed: {0}")]
    TokenEndpoint(String),
    #[error("OAuth metadata discovery failed: {0}")]
    Discovery(String),
    #[error("failed to read OS randomness: {0}")]
    Random(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredOAuthToken {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_oauth: Option<OAuthConfig>,
}

fn default_token_type() -> String {
    "Bearer".to_owned()
}

impl StoredOAuthToken {
    pub fn is_expired(&self, skew_secs: u64) -> bool {
        let Some(exp) = self.expires_at_unix else {
            return false;
        };
        now_unix().saturating_add(skew_secs) >= exp
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthStatusEntry {
    pub server: String,
    pub status: String,
    pub has_refresh_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

pub fn generate_pkce_pair() -> Result<PkcePair, AuthError> {
    let verifier = base64url_encode(&random_bytes::<32>()?);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = base64url_encode(&digest);
    Ok(PkcePair {
        verifier,
        challenge,
    })
}

pub fn build_authorization_url(
    cfg: &OAuthConfig,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> String {
    let mut params = vec![
        ("response_type", "code".to_owned()),
        ("client_id", cfg.client_id.clone()),
        ("redirect_uri", redirect_uri.to_owned()),
        ("code_challenge", code_challenge.to_owned()),
        ("code_challenge_method", "S256".to_owned()),
        ("state", state.to_owned()),
    ];
    if !cfg.scopes.is_empty() {
        params.push(("scope", cfg.scopes.join(" ")));
    }
    let query: String = params
        .into_iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(&v)))
        .collect::<Vec<_>>()
        .join("&");
    let sep = if cfg.authorization_url.contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{}{sep}{query}", cfg.authorization_url)
}

pub fn token_path(paths: &AppPaths, server: &ServerName) -> PathBuf {
    paths.data_dir.join("tokens").join(format!("{server}.json"))
}

pub fn save_token(
    paths: &AppPaths,
    server: &ServerName,
    token: &StoredOAuthToken,
) -> Result<PathBuf, AuthError> {
    let path = token_path(paths, server);
    let bytes = serde_json::to_vec_pretty(token)?;
    write_private(&path, &bytes)?;
    Ok(path)
}

pub fn load_token(
    paths: &AppPaths,
    server: &ServerName,
) -> Result<Option<StoredOAuthToken>, AuthError> {
    let path = token_path(paths, server);
    if !path.exists() {
        return Ok(None);
    }
    read_token_file(&path).map(Some)
}

fn read_token_file(path: &Path) -> Result<StoredOAuthToken, AuthError> {
    let raw = fs::read_to_string(path).map_err(|source| AuthError::ReadToken {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn delete_token(paths: &AppPaths, server: &ServerName) -> Result<bool, AuthError> {
    let path = token_path(paths, server);
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(&path).map_err(|source| AuthError::ReadToken { path, source })?;
    Ok(true)
}

/// Collects all stored OAuth access and refresh tokens under `data_dir/tokens/` so
/// `SecretScrubber` redacts them if an upstream server ever echoes them. A token that
/// cannot be read is reported and skipped: it cannot be sent upstream either.
pub fn collect_stored_token_secrets(paths: &AppPaths) -> Vec<String> {
    let dir = paths.data_dir.join("tokens");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            tracing::warn!(path = %dir.display(), error = %err, "failed to list stored tokens");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(err) => {
                tracing::warn!(path = %dir.display(), error = %err, "failed to list a stored token");
                continue;
            }
        };
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let tok = match read_token_file(&path) {
            Ok(tok) => tok,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "failed to read a stored token");
                continue;
            }
        };
        if !tok.access_token.is_empty() {
            out.push(tok.access_token);
        }
        if let Some(refresh) = tok.refresh_token
            && !refresh.is_empty()
        {
            out.push(refresh);
        }
    }
    out
}

/// Loads a valid OAuth access token for `server`, refreshing and persisting it automatically
/// if expired and a `refresh_token` is present (using either configured or discovered OAuth metadata).
pub async fn load_valid_access_token(
    paths: &AppPaths,
    server: &ServerName,
    oauth_cfg: Option<&OAuthConfig>,
) -> Result<Option<String>, AuthError> {
    let Some(token) = load_token(paths, server)? else {
        return Ok(None);
    };
    if !token.is_expired(60) {
        return Ok(Some(token.access_token));
    }
    let Some(refresh_tok) = token.refresh_token.as_deref() else {
        return Ok(None);
    };
    let effective_cfg = oauth_cfg.or(token.discovered_oauth.as_ref());
    let Some(cfg) = effective_cfg else {
        return Ok(None);
    };
    let mut refreshed = refresh_access_token(cfg, refresh_tok).await?;
    if refreshed.refresh_token.is_none() {
        refreshed.refresh_token = token.refresh_token;
    }
    if refreshed.discovered_oauth.is_none() {
        refreshed.discovered_oauth = token.discovered_oauth;
    }
    save_token(paths, server, &refreshed)?;
    Ok(Some(refreshed.access_token))
}

#[derive(Debug, Deserialize)]
struct ProtectedResourceMetadata {
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AuthServerMetadata {
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DynamicRegistrationResponse {
    client_id: String,
}

/// Discovers OAuth 2.1 endpoints for an HTTP MCP server via RFC 9728 protected-resource
/// metadata, RFC 8414 authorization-server metadata, and RFC 7591 dynamic client registration.
pub async fn discover_oauth_config(
    mcp_url: &str,
    redirect_uri: &str,
) -> Result<OAuthConfig, AuthError> {
    let origin = url_origin(mcp_url)?;
    let client = reqwest::Client::new();

    let prm_url = format!("{origin}/.well-known/oauth-protected-resource");
    let mut auth_server_base = origin.clone();
    let mut discovered_scopes = Vec::new();

    // Protected-resource metadata is optional: any failure keeps the origin as the
    // authorization server.
    if let Ok(resp) = client.get(&prm_url).send().await
        && resp.status().is_success()
        && let Ok(prm) = resp.json::<ProtectedResourceMetadata>().await
    {
        if let Some(first) = prm.authorization_servers.into_iter().next() {
            auth_server_base = first.trim_end_matches('/').to_owned();
        }
        discovered_scopes = prm.scopes_supported;
    }

    let asm_url = format!("{auth_server_base}/.well-known/oauth-authorization-server");
    let asm_resp = client
        .get(&asm_url)
        .send()
        .await
        .map_err(|e| AuthError::Discovery(format!("GET {asm_url}: {e}")))?;
    if !asm_resp.status().is_success() {
        return Err(AuthError::Discovery(format!(
            "GET {asm_url} returned HTTP {}",
            asm_resp.status()
        )));
    }
    let asm: AuthServerMetadata = asm_resp
        .json()
        .await
        .map_err(|e| AuthError::Discovery(format!("invalid metadata JSON from {asm_url}: {e}")))?;

    let client_id = if let Some(reg_url) = &asm.registration_endpoint {
        register_dynamic_client(&client, reg_url, redirect_uri).await?
    } else {
        "toolweir".to_owned()
    };

    let scopes = if !discovered_scopes.is_empty() {
        discovered_scopes
    } else {
        asm.scopes_supported
    };

    Ok(OAuthConfig {
        authorization_url: asm.authorization_endpoint,
        token_url: asm.token_endpoint,
        client_id,
        scopes,
        redirect_port: None,
    })
}

async fn register_dynamic_client(
    client: &reqwest::Client,
    registration_url: &str,
    redirect_uri: &str,
) -> Result<String, AuthError> {
    let payload = serde_json::json!({
        "client_name": "toolweir",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none"
    });
    let resp = client
        .post(registration_url)
        .header("content-type", "application/json")
        .body(payload.to_string())
        .send()
        .await
        .map_err(|e| AuthError::Discovery(format!("POST {registration_url}: {e}")))?;
    if !resp.status().is_success() {
        return Err(AuthError::Discovery(format!(
            "dynamic client registration at {registration_url} failed with HTTP {}",
            resp.status()
        )));
    }
    let parsed: DynamicRegistrationResponse = resp
        .json()
        .await
        .map_err(|e| AuthError::Discovery(format!("invalid registration JSON: {e}")))?;
    Ok(parsed.client_id)
}

fn url_origin(url: &str) -> Result<String, AuthError> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(AuthError::Discovery(format!("invalid URL {url:?}")));
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(AuthError::Discovery(format!("missing host in URL {url:?}")));
    }
    Ok(format!("{scheme}://{authority}"))
}

pub async fn exchange_authorization_code(
    cfg: &OAuthConfig,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<StoredOAuthToken, AuthError> {
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", cfg.client_id.as_str()),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ];
    post_token_endpoint(&cfg.token_url, &form).await
}

pub async fn refresh_access_token(
    cfg: &OAuthConfig,
    refresh_token: &str,
) -> Result<StoredOAuthToken, AuthError> {
    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", cfg.client_id.as_str()),
        ("refresh_token", refresh_token),
    ];
    post_token_endpoint(&cfg.token_url, &form).await
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    token_type: Option<String>,
}

async fn post_token_endpoint(
    token_url: &str,
    form: &[(&str, &str)],
) -> Result<StoredOAuthToken, AuthError> {
    let encoded: String = form
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let client = reqwest::Client::new();
    let resp = client
        .post(token_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(encoded)
        .send()
        .await
        .map_err(|e| AuthError::TokenEndpoint(e.to_string()))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| AuthError::TokenEndpoint(e.to_string()))?;
    if !status.is_success() {
        // The body can echo the code or tokens of the request, so it is not reported.
        return Err(AuthError::TokenEndpoint(format!("HTTP {status}")));
    }

    // The serde message can quote values of the body; only the position is reported.
    let parsed: TokenEndpointResponse = serde_json::from_str(&body).map_err(|e| {
        AuthError::TokenEndpoint(format!(
            "invalid token response JSON at line {} column {}",
            e.line(),
            e.column()
        ))
    })?;
    let expires_at_unix = parsed
        .expires_in
        .map(|secs| now_unix().saturating_add(secs));
    Ok(StoredOAuthToken {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        expires_at_unix,
        token_type: parsed.token_type.unwrap_or_else(default_token_type),
        discovered_oauth: None,
    })
}

/// Runs an interactive OAuth 2.1 PKCE login using a local loopback callback server.
/// When `explicit_cfg` is `None`, auto-discovers OAuth metadata from `mcp_url`.
pub async fn run_pkce_login(
    paths: &AppPaths,
    server: &ServerName,
    explicit_cfg: Option<&OAuthConfig>,
    mcp_url: Option<&str>,
    open_browser: bool,
) -> Result<StoredOAuthToken, AuthError> {
    let port = explicit_cfg.and_then(|c| c.redirect_port).unwrap_or(0);
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .map_err(|e| AuthError::CallbackListener(e.to_string()))?;
    let actual_port = listener
        .local_addr()
        .map_err(|e| AuthError::CallbackListener(e.to_string()))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{actual_port}{CALLBACK_PATH}");

    let (cfg, was_discovered) = match explicit_cfg {
        Some(c) => (c.clone(), false),
        None => {
            let url = mcp_url.ok_or_else(|| AuthError::OAuthNotConfigured(server.clone()))?;
            (discover_oauth_config(url, &redirect_uri).await?, true)
        }
    };

    let pkce = generate_pkce_pair()?;
    let expected_state = base64url_encode(&random_bytes::<16>()?);
    let auth_url = build_authorization_url(&cfg, &redirect_uri, &pkce.challenge, &expected_state);

    eprintln!("Open this URL to authorize '{server}':\n{auth_url}");
    if open_browser {
        try_open_browser(&auth_url);
    }

    let (code, returned_state) = wait_for_callback(listener, Duration::from_secs(180)).await?;
    if returned_state != expected_state {
        return Err(AuthError::StateMismatch);
    }

    let mut token = exchange_authorization_code(&cfg, &code, &redirect_uri, &pkce.verifier).await?;
    if was_discovered {
        token.discovered_oauth = Some(cfg);
    }
    save_token(paths, server, &token)?;
    Ok(token)
}

/// Waits for the first request on `/callback`; other paths get 404 and do not end the wait.
async fn wait_for_callback(
    listener: TcpListener,
    timeout: Duration,
) -> Result<(String, String), AuthError> {
    let (tx, rx) = oneshot::channel::<Result<(String, String), String>>();
    let sender = Arc::new(Mutex::new(Some(tx)));

    let received = tokio::time::timeout(timeout, async {
        tokio::select! {
            received = rx => received.map_err(|_| "callback channel closed".to_owned()),
            err = accept_callbacks(listener, sender) => Err(err.to_string()),
        }
    })
    .await;
    received
        .map_err(|_| AuthError::CallbackTimeout)?
        .map_err(AuthError::CallbackListener)?
        .map_err(AuthError::CallbackError)
}

type CallbackSender = Mutex<Option<oneshot::Sender<Result<(String, String), String>>>>;

/// Serves connections until accepting one fails, and returns that failure.
async fn accept_callbacks(listener: TcpListener, sender: Arc<CallbackSender>) -> std::io::Error {
    loop {
        match listener.accept().await {
            // One task per connection: an idle one must not hold back the redirect.
            Ok((stream, _)) => {
                tokio::spawn(serve_callback(stream, Arc::clone(&sender)));
            }
            Err(err) => return err,
        }
    }
}

async fn serve_callback(stream: TcpStream, sender: Arc<CallbackSender>) {
    let service = service_fn(move |req: Request<Incoming>| {
        let sender = Arc::clone(&sender);
        async move { Ok::<_, Infallible>(answer_callback(&req, &sender).await) }
    });
    if let Err(err) = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await
    {
        tracing::debug!(error = %err, "OAuth callback connection closed");
    }
}

async fn answer_callback(
    req: &Request<Incoming>,
    sender: &CallbackSender,
) -> Response<Full<Bytes>> {
    if req.uri().path() != CALLBACK_PATH {
        return callback_response(StatusCode::NOT_FOUND, "not found");
    }
    let params = parse_query_params(req.uri().query().unwrap_or_default());
    let result = if let Some(err) = params.get("error") {
        Err(err.clone())
    } else if let (Some(code), Some(state)) = (params.get("code"), params.get("state")) {
        Ok((code.clone(), state.clone()))
    } else {
        Err("missing code or state in callback".to_owned())
    };
    let body = if result.is_ok() {
        "Authorization complete. You may close this tab."
    } else {
        "Authorization failed. Check the toolweir terminal output."
    };
    if let Some(tx) = sender.lock().await.take() {
        // Fails only when the waiter already gave up, which it has reported.
        let _ = tx.send(result);
    }
    callback_response(StatusCode::OK, body)
}

fn callback_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    response
}

pub fn auth_statuses(
    paths: &AppPaths,
    servers: &BTreeMap<ServerName, UpstreamServerConfig>,
) -> Vec<AuthStatusEntry> {
    let mut out = Vec::new();
    for (name, cfg) in servers {
        if cfg.oauth.is_none() {
            continue;
        }
        let entry = match load_token(paths, name) {
            Ok(Some(tok)) => {
                let status = if !tok.is_expired(60) {
                    "authenticated".to_owned()
                } else if tok.refresh_token.is_some() {
                    "expired (refreshable)".to_owned()
                } else {
                    "expired".to_owned()
                };
                AuthStatusEntry {
                    server: name.to_string(),
                    status,
                    has_refresh_token: tok.refresh_token.is_some(),
                    expires_at_unix: tok.expires_at_unix,
                }
            }
            Ok(None) => AuthStatusEntry {
                server: name.to_string(),
                status: "not logged in".to_owned(),
                has_refresh_token: false,
                expires_at_unix: None,
            },
            Err(err) => AuthStatusEntry {
                server: name.to_string(),
                status: format!("error: {err}"),
                has_refresh_token: false,
                expires_at_unix: None,
            },
        };
        out.push(entry);
    }
    out
}

/// Opening the browser is a convenience: the caller already printed the URL.
fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let spawned = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let spawned = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let spawned = std::process::Command::new("cmd")
        .args(["/C", "start", url])
        .spawn();
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    if let Err(err) = spawned {
        eprintln!("Could not open a browser ({err}); open the URL above by hand.");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let _ = url;
}

/// Atomically writes a secret to a file that is owner-only from the moment it exists.
pub(crate) fn write_private(path: &Path, content: &[u8]) -> Result<(), AssetError> {
    let io_error = |path: &Path, source| AssetError::Io {
        path: path.to_path_buf(),
        source,
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let nonce = clock::unix_nanos();
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp_path)
        .map_err(|source| io_error(&tmp_path, source))?;
    file.write_all(content)
        .and_then(|()| fs::rename(&tmp_path, path))
        .map_err(|source| {
            // Cleanup only: the write error is what the caller needs, so a failure
            // to remove the temporary file is deliberately dropped.
            let _ = fs::remove_file(&tmp_path);
            io_error(path, source)
        })
}

fn random_bytes<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| AuthError::Random(e.to_string()))?;
    Ok(bytes)
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(percent_decode(k), percent_decode(v));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use tokio::net::{TcpListener, TcpStream};

    use super::wait_for_callback;

    #[cfg(unix)]
    #[test]
    fn private_files_are_owner_only_without_a_later_chmod() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tokens/linear.json");

        super::write_private(&path, b"first").expect("create");
        super::write_private(&path, b"secret").expect("replace");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        let entries = std::fs::read_dir(dir.path().join("tokens"))
            .expect("read dir")
            .count();
        assert_eq!(
            (mode & 0o777, std::fs::read(&path).expect("read"), entries),
            (0o600, b"secret".to_vec(), 1)
        );
    }

    #[tokio::test]
    async fn callback_listener_answers_only_the_callback_path() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let waiting = tokio::spawn(wait_for_callback(listener, Duration::from_secs(5)));
        // A browser preconnect that never sends a request must not stall the callback.
        let idle = TcpStream::connect(addr).await.expect("idle connection");

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("client");
        let mut statuses = Vec::new();
        for target in [
            "/favicon.ico",
            "/?code=stray&state=stray",
            "/callback?code=abc&state=xyz",
        ] {
            let response = client.get(format!("http://{addr}{target}")).send().await;
            statuses.push(response.map(|r| r.status().as_u16()).ok());
        }
        drop(idle);

        let received = waiting.await.expect("join").map_err(|e| e.to_string());
        assert_eq!(
            (statuses, received),
            (
                vec![Some(404), Some(404), Some(200)],
                Ok(("abc".to_owned(), "xyz".to_owned()))
            )
        );
    }
}
