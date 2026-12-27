//! Streamable HTTP at `/mcp`. Adapted from the legacy `src/server/http.rs`: loopback
//! unless opted out, a bearer token compared in constant time, and a `Host` check.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};

use crate::cli::note;
use crate::mcp::Server;

type Mcp = StreamableHttpService<Server, LocalSessionManager>;

/// Pause after a failed `accept`, which fails again at once while its cause lasts.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

#[derive(Debug, Error, PartialEq, Eq)]
enum BindError {
    #[error("refusing to listen on {0}, which other hosts can reach, without --allow-non-loopback")]
    NonLoopback(SocketAddr),
    #[error("TW_HTTP_TOKEN is empty; set a token or unset it")]
    EmptyToken,
    #[error("refusing to listen on {0}, which other hosts can reach, without TW_HTTP_TOKEN")]
    TokenRequired(SocketAddr),
}

fn check_bind(addr: SocketAddr, allowed: bool, token: Option<&str>) -> Result<(), BindError> {
    let loopback = addr.ip().is_loopback();
    if !loopback && !allowed {
        return Err(BindError::NonLoopback(addr));
    }
    match token {
        Some(token) if token.trim().is_empty() => Err(BindError::EmptyToken),
        None if !loopback => Err(BindError::TokenRequired(addr)),
        _ => Ok(()),
    }
}

/// Serves until SIGINT or SIGTERM.
pub(crate) async fn serve(
    addr: SocketAddr,
    allow_non_loopback: bool,
    token: Option<String>,
    server: Server,
) -> anyhow::Result<()> {
    check_bind(addr, allow_non_loopback, token.as_deref())?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on {addr}"))?;
    note(&format!(
        "tw: serving MCP at http://{}/mcp",
        listener.local_addr()?
    ));
    let mut config = StreamableHttpServerConfig::default();
    if !addr.ip().is_loopback() {
        // Clients reach this listener under names it cannot know. The required bearer
        // token is what stops DNS rebinding here.
        config = config.disable_allowed_hosts();
    }
    let mcp = Arc::new(StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    ));
    let expected: Option<Arc<str>> = token.map(|token| format!("Bearer {token}").into());
    let mut shutdown = std::pin::pin!(shutdown_signal());
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    tokio::spawn(serve_connection(stream, Arc::clone(&mcp), expected.clone()));
                }
                Err(error) => {
                    note(&format!("tw: cannot accept a connection: {error}"));
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            },
            signal = &mut shutdown => {
                return signal.context("cannot listen for shutdown signals");
            }
        }
    }
}

async fn serve_connection(stream: TcpStream, mcp: Arc<Mcp>, expected: Option<Arc<str>>) {
    let service = service_fn(move |request| {
        let (mcp, expected) = (Arc::clone(&mcp), expected.clone());
        async move { Ok::<_, Infallible>(route(request, &mcp, expected.as_deref()).await) }
    });
    // A broken connection concerns only its client, which sees it too.
    let _ = Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

/// Resolves on SIGINT or SIGTERM, or with the error of a handler that cannot be installed.
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            interrupted = tokio::signal::ctrl_c() => interrupted,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

async fn route(
    request: Request<Incoming>,
    mcp: &Mcp,
    expected: Option<&str>,
) -> Response<BoxBody<Bytes, Infallible>> {
    if request.uri().path() != "/mcp" {
        return text(StatusCode::NOT_FOUND, "not found");
    }
    if let Some(expected) = expected {
        let provided = request.headers().get(header::AUTHORIZATION);
        if !provided.is_some_and(|provided| matches_secret(provided.as_bytes(), expected)) {
            let mut response = text(StatusCode::UNAUTHORIZED, "unauthorized");
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return response;
        }
    }
    mcp.handle(request).await
}

/// Compares in time independent of where the values first differ; only the length can leak.
fn matches_secret(provided: &[u8], expected: &str) -> bool {
    provided.ct_eq(expected.as_bytes()).into()
}

fn text(status: StatusCode, body: &'static str) -> Response<BoxBody<Bytes, Infallible>> {
    let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())).boxed());
    *response.status_mut() = status;
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_value_matches_the_secret() {
        let matched = ["Bearer abc", "Bearer abd", "Bearer ab", "Bearer abcd", ""]
            .map(|provided| matches_secret(provided.as_bytes(), "Bearer abc"));

        assert_eq!(matched, [true, false, false, false, false]);
    }

    #[test]
    fn reachable_address_needs_the_flag_and_a_token() {
        let local: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let open: SocketAddr = "0.0.0.0:1".parse().unwrap();

        assert_eq!(
            [
                check_bind(local, false, None),
                check_bind(local, false, Some(" ")),
                check_bind(open, false, Some("t")),
                check_bind(open, true, None),
                check_bind(open, true, Some("t")),
            ],
            [
                Ok(()),
                Err(BindError::EmptyToken),
                Err(BindError::NonLoopback(open)),
                Err(BindError::TokenRequired(open)),
                Ok(()),
            ]
        );
    }
}
