//! Streamable HTTP at `/mcp`: loopback
//! unless opted out, a bearer token compared in constant time, and a `Host` check. `/healthz`
//! answers without a token and says nothing but which daemon this is and whether it is ready.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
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
use serde_json::json;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};

use crate::cli::note;
use crate::mcp::Server;

type Mcp = StreamableHttpService<Server, LocalSessionManager>;

/// Pause after a failed `accept`, which fails again at once while its cause lasts.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);
const NO_SIGNALS: &str = "cannot listen for shutdown signals";
const STARTING: &str = "nothing was run: the server first settles calls an earlier process left open; try again in a moment";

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

/// The listener of a server. It answers from the start, and passes calls on once
/// [`Self::serve`] is called.
pub(crate) struct Front {
    listener: TcpListener,
    door: Arc<Door>,
    shutdown: Shutdown,
}

/// What every connection of a [`Front`] shares.
struct Door {
    /// Empty while the server is starting.
    mcp: OnceLock<Mcp>,
    /// The `Authorization` header a client must send.
    expected: Option<String>,
    /// The id `toolweir daemon` knows the server by.
    daemon: Option<String>,
}

impl Front {
    /// Listens on `addr`. From here on a shutdown signal ends the process only through
    /// [`Self::wait_for`] and [`Self::serve`].
    pub(crate) async fn bind(
        addr: SocketAddr,
        allow_non_loopback: bool,
        token: Option<String>,
        daemon: Option<String>,
    ) -> anyhow::Result<Self> {
        check_bind(addr, allow_non_loopback, token.as_deref())?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr}"))?;
        Ok(Self {
            listener,
            door: Arc::new(Door {
                mcp: OnceLock::new(),
                expected: token.map(|token| format!("Bearer {token}")),
                daemon,
            }),
            shutdown: Shutdown::listen().context(NO_SIGNALS)?,
        })
    }

    /// Answers that the server is starting until `work` is done. A shutdown signal sets
    /// `stopping` and `work` still ends by itself; true when there was one.
    pub(crate) async fn wait_for(
        &mut self,
        work: impl Future<Output = anyhow::Result<()>>,
        stopping: &AtomicBool,
    ) -> anyhow::Result<bool> {
        let shutdown = &mut self.shutdown;
        let work_or_signal = async {
            let mut work = std::pin::pin!(work);
            tokio::select! {
                done = &mut work => return done.map(|()| false),
                signal = shutdown.received() => signal.context(NO_SIGNALS)?,
            }
            stopping.store(true, Ordering::Relaxed);
            note("toolweir: stopping once the call being settled has ended");
            work.await.map(|()| true)
        };
        tokio::select! {
            done = work_or_signal => done,
            never = accept(&self.listener, &self.door) => match never {},
        }
    }

    /// Passes calls on to `server` until a shutdown signal.
    pub(crate) async fn serve(mut self, server: Server) -> anyhow::Result<()> {
        let addr = self.listener.local_addr()?;
        let mut config = StreamableHttpServerConfig::default();
        if !addr.ip().is_loopback() {
            // Clients reach this listener under names it cannot know. The required bearer
            // token is what stops DNS rebinding here.
            config = config.disable_allowed_hosts();
        }
        self.door.mcp.get_or_init(|| {
            StreamableHttpService::new(
                move || Ok(server.clone()),
                Arc::new(LocalSessionManager::default()),
                config,
            )
        });
        note(&format!("toolweir: serving MCP at http://{addr}/mcp"));
        tokio::select! {
            signal = self.shutdown.received() => signal.context(NO_SIGNALS),
            never = accept(&self.listener, &self.door) => match never {},
        }
    }
}

async fn accept(listener: &TcpListener, door: &Arc<Door>) -> Infallible {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(serve_connection(stream, Arc::clone(door)));
            }
            Err(error) => {
                note(&format!("toolweir: cannot accept a connection: {error}"));
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

async fn serve_connection(stream: TcpStream, door: Arc<Door>) {
    let service = service_fn(move |request| {
        let door = Arc::clone(&door);
        async move { Ok::<_, Infallible>(door.answer(request).await) }
    });
    // A broken connection concerns only its client, which sees it too.
    let _ = Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

/// SIGINT and SIGTERM, which do not end the process once this exists.
#[cfg(unix)]
struct Shutdown {
    interrupt: Signal,
    terminate: Signal,
}

#[cfg(unix)]
impl Shutdown {
    fn listen() -> std::io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn received(&mut self) -> std::io::Result<()> {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
        Ok(())
    }
}

#[cfg(not(unix))]
struct Shutdown;

#[cfg(not(unix))]
impl Shutdown {
    fn listen() -> std::io::Result<Self> {
        Ok(Self)
    }

    async fn received(&mut self) -> std::io::Result<()> {
        tokio::signal::ctrl_c().await
    }
}

impl Door {
    async fn answer(&self, request: Request<Incoming>) -> Response<BoxBody<Bytes, Infallible>> {
        match request.uri().path() {
            "/mcp" => {}
            "/healthz" => return Response::new(Full::new(self.health()).boxed()),
            _ => return text(StatusCode::NOT_FOUND, "not found"),
        }
        if let Some(expected) = &self.expected {
            let provided = request.headers().get(header::AUTHORIZATION);
            if !provided.is_some_and(|provided| matches_secret(provided.as_bytes(), expected)) {
                let mut response = text(StatusCode::UNAUTHORIZED, "unauthorized");
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                return response;
            }
        }
        match self.mcp.get() {
            Some(mcp) => mcp.handle(request).await,
            None => text(StatusCode::SERVICE_UNAVAILABLE, STARTING),
        }
    }

    fn health(&self) -> Bytes {
        let status = match self.mcp.get() {
            Some(_) => "ok",
            None => "starting",
        };
        let mut health = json!({ "status": status });
        if let Some(daemon) = &self.daemon {
            health["daemon"] = daemon.as_str().into();
        }
        health.to_string().into()
    }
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
