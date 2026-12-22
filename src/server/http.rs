use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::TcpListener;

use super::ToolweirServer;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HttpServerError {
    #[error(
        "refusing to bind HTTP server to non-loopback address {0} without --allow-non-loopback"
    )]
    NonLoopbackRefused(SocketAddr),
    #[error("bearer token is empty; set a non-empty token or leave it unset")]
    EmptyBearerToken,
    #[error("refusing to bind HTTP server to non-loopback address {0} without a bearer token")]
    TokenRequired(SocketAddr),
}

#[derive(Debug, Clone)]
pub struct HttpBindConfig {
    pub addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub bearer_token: Option<String>,
}

/// Validates that the HTTP listener binds to loopback unless explicitly opted in.
pub fn validate_bind_addr(cfg: &HttpBindConfig) -> Result<(), HttpServerError> {
    if !cfg.addr.ip().is_loopback() && !cfg.allow_non_loopback {
        return Err(HttpServerError::NonLoopbackRefused(cfg.addr));
    }
    validate_bearer_token(cfg.addr, cfg.bearer_token.as_deref())
}

/// Rejects a blank token, and a missing one on a non-loopback address.
fn validate_bearer_token(addr: SocketAddr, token: Option<&str>) -> Result<(), HttpServerError> {
    match token {
        Some(t) if t.trim().is_empty() => Err(HttpServerError::EmptyBearerToken),
        None if !addr.ip().is_loopback() => Err(HttpServerError::TokenRequired(addr)),
        _ => Ok(()),
    }
}

/// Serves `ToolweirServer` over Streamable HTTP/SSE at `/mcp` and exposes `/healthz`
/// using `hyper 1` + `hyper-util`. Shuts down cleanly on SIGINT/SIGTERM.
///
/// Fails on a blank token, or on a non-loopback listener without one. The `Host` header is
/// checked against loopback names only when the listener is loopback.
pub async fn serve_http(
    listener: TcpListener,
    server: ToolweirServer,
    bearer_token: Option<String>,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    validate_bearer_token(addr, bearer_token.as_deref())?;
    let mut config = StreamableHttpServerConfig::default();
    if !addr.ip().is_loopback() {
        // Clients reach this listener under names it cannot know. The required bearer
        // token is what stops DNS rebinding here.
        config = config.disable_allowed_hosts();
    }
    let health_server = server.clone();
    let shutdown_server = server.clone();
    let mcp_service = Arc::new(StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    ));
    let expected_auth: Option<Arc<String>> = bearer_token.map(|t| Arc::new(format!("Bearer {t}")));

    loop {
        let accept = tokio::select! {
            res = listener.accept() => res?,
            () = shutdown_signal() => {
                tracing::info!("received shutdown signal; stopping HTTP server");
                shutdown_server.shutdown().await;
                return Ok(());
            }
        };
        let (stream, peer_addr) = accept;
        let io = TokioIo::new(stream);
        let svc = Arc::clone(&mcp_service);
        let auth = expected_auth.clone();
        let health = health_server.clone();

        tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let svc = Arc::clone(&svc);
                let auth = auth.clone();
                let health = health.clone();
                async move {
                    Ok::<_, Infallible>(route_request(req, &svc, &health, auth.as_deref()).await)
                }
            });

            if let Err(err) = AutoBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                tracing::debug!(peer = %peer_addr, error = %err, "HTTP connection closed");
            }
        });
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sig.recv().await;
            }
        };
        tokio::select! {
            () = ctrl_c => {}
            () = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn route_request(
    req: Request<Incoming>,
    mcp_service: &StreamableHttpService<ToolweirServer, LocalSessionManager>,
    health_server: &ToolweirServer,
    expected_auth: Option<&String>,
) -> Response<BoxBody<Bytes, Infallible>> {
    if req.uri().path() == "/healthz" {
        let payload = serde_json::json!({
            "status": "ok",
            "tools": health_server.current_tools().len(),
        })
        .to_string();
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(payload)).boxed())
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()));
    }

    if req.uri().path() != "/mcp" {
        return text_response(StatusCode::NOT_FOUND, "not found", None);
    }

    if let Some(expected) = expected_auth {
        let provided = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if !provided.is_some_and(|provided| matches_secret(provided, expected)) {
            return text_response(StatusCode::UNAUTHORIZED, "unauthorized", Some("Bearer"));
        }
    }

    mcp_service.handle(req).await
}

/// Compares in time independent of where the values first differ; only the length can leak.
fn matches_secret(provided: &str, expected: &str) -> bool {
    provided.as_bytes().ct_eq(expected.as_bytes()).into()
}

fn text_response(
    status: StatusCode,
    body: &'static str,
    www_auth: Option<&'static str>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    if let Some(scheme) = www_auth {
        builder = builder.header(header::WWW_AUTHENTICATE, scheme);
    }
    builder
        .body(Full::new(Bytes::from_static(body.as_bytes())).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

#[cfg(test)]
mod tests {
    use super::matches_secret;

    #[test]
    fn only_the_exact_value_matches_the_secret() {
        let matched = ["Bearer abc", "Bearer abd", "Bearer ab", "Bearer abcd", ""]
            .map(|provided| matches_secret(provided, "Bearer abc"));

        assert_eq!(matched, [true, false, false, false, false]);
    }
}
