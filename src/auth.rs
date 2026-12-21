use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};

use crate::config::{OAuthConfig, UpstreamServerConfig};
use crate::store::atomic_write;
use crate::types::{AppPaths, ServerName};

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

pub fn generate_pkce_pair() -> PkcePair {
    let verifier = base64url_encode(&random_bytes(32));
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = base64url_encode(&digest);
    PkcePair {
        verifier,
        challenge,
    }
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
    atomic_write(&path, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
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
    let raw = fs::read_to_string(&path).map_err(|source| AuthError::ReadToken { path, source })?;
    let token: StoredOAuthToken = serde_json::from_str(&raw)?;
    Ok(Some(token))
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
/// `SecretScrubber` redacts them if an upstream server ever echoes them.
pub fn collect_stored_token_secrets(paths: &AppPaths) -> Vec<String> {
    let dir = paths.data_dir.join("tokens");
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(tok) = serde_json::from_str::<StoredOAuthToken>(&raw) else {
            continue;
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
        return Err(AuthError::TokenEndpoint(format!("HTTP {status}: {body}")));
    }

    let parsed: TokenEndpointResponse =
        serde_json::from_str(&body).map_err(|e| AuthError::TokenEndpoint(e.to_string()))?;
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
    let redirect_uri = format!("http://127.0.0.1:{actual_port}/callback");

    let (cfg, was_discovered) = match explicit_cfg {
        Some(c) => (c.clone(), false),
        None => {
            let url = mcp_url.ok_or_else(|| AuthError::OAuthNotConfigured(server.clone()))?;
            (discover_oauth_config(url, &redirect_uri).await?, true)
        }
    };

    let pkce = generate_pkce_pair();
    let expected_state = base64url_encode(&random_bytes(16));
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

async fn wait_for_callback(
    listener: TcpListener,
    timeout: Duration,
) -> Result<(String, String), AuthError> {
    let (tx, rx) = oneshot::channel::<Result<(String, String), String>>();
    let sender = Arc::new(Mutex::new(Some(tx)));

    let accept_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let tx_holder = Arc::clone(&sender);
            let _ = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req: Request<Incoming>| {
                        let tx_holder = Arc::clone(&tx_holder);
                        async move {
                            let query = req.uri().query().unwrap_or_default();
                            let params = parse_query_params(query);
                            let result = if let Some(err) = params.get("error") {
                                Err(err.clone())
                            } else if let (Some(code), Some(state)) =
                                (params.get("code"), params.get("state"))
                            {
                                Ok((code.clone(), state.clone()))
                            } else {
                                Err("missing code or state in callback".to_owned())
                            };
                            let body = if result.is_ok() {
                                "Authorization complete. You may close this tab."
                            } else {
                                "Authorization failed. Check the toolweir terminal output."
                            };
                            if let Some(tx) = tx_holder.lock().await.take() {
                                let _ = tx.send(result);
                            }
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/plain")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        }
                    }),
                )
                .await;
        }
    });

    let outcome = tokio::time::timeout(timeout, rx)
        .await
        .map_err(|_| AuthError::CallbackTimeout)?
        .map_err(|_| AuthError::CallbackListener("callback channel closed".to_owned()))?;
    accept_task.abort();
    outcome.map_err(AuthError::CallbackError)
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

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", url])
        .spawn();
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_bytes(len: usize) -> Vec<u8> {
    #[cfg(unix)]
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let mut buf = vec![0u8; len];
        if file.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let seed = format!("{:?}-{}", SystemTime::now(), std::process::id());
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u64;
    while out.len() < len {
        let digest = Sha256::digest(format!("{seed}-{counter}").as_bytes());
        out.extend_from_slice(&digest);
        counter += 1;
    }
    out.truncate(len);
    out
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
