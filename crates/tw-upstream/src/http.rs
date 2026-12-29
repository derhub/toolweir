//! The Streamable HTTP transport: rmcp's client over reqwest, made to POST each message
//! at most once, to say when the server wants a login, to report a lost reply and an error
//! under a failed HTTP status as lost, and to keep what a server wrote in an error
//! response out of error text.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::stream::BoxStream;
use http::{HeaderName, HeaderValue, StatusCode};
use rmcp::model::{ClientJsonRpcMessage, ClientRequest, ServerJsonRpcMessage};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::{
    AuthRequiredError, InsufficientScopeError, SseError, StreamableHttpClient,
    StreamableHttpClientTransportConfig, StreamableHttpError, StreamableHttpPostResponse,
    StreamableHttpResponseLimits,
};
use sse_stream::Sse;
use url::Url;

use crate::config::{HttpServer, is_loopback};

tokio::task_local! {
    /// The HTTP status of the response to the POST under way, which rmcp drops when the
    /// body is a JSON-RPC error.
    static STATUS: Cell<Option<StatusCode>>;
}

/// No retries. The classifier is asked about each response, always says that it needs no
/// retry, and is the one place that sees the status without sending requests past rmcp.
fn no_retries() -> reqwest::retry::Builder {
    reqwest::retry::never().classify_fn(|response| {
        // Fails outside a POST, where nobody asks for the status.
        let _ = STATUS.try_with(|status| status.set(response.status()));
        response.success()
    })
}

/// A client for requests that carry credentials: no redirects, which could lead them
/// elsewhere, no retries, and no proxy in front of this machine.
pub(crate) fn client(url: &Url, timeout: Duration) -> Result<reqwest::Client, String> {
    builder(url, timeout).build().map_err(|err| describe(&err))
}

/// What [`client`] is built from.
pub(crate) fn builder(url: &Url, timeout: Duration) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(no_retries())
        .connect_timeout(timeout);
    if is_loopback(url) {
        builder.no_proxy()
    } else {
        builder
    }
}

/// An error with its causes and without the URL, whose query may hold a credential.
pub(crate) fn describe(err: &reqwest::Error) -> String {
    let what = if err.is_timeout() {
        "timed out"
    } else if err.is_connect() {
        "connection failed"
    } else {
        "request failed"
    };
    let mut text = what.to_owned();
    let mut cause = std::error::Error::source(err);
    while let Some(err) = cause {
        text = format!("{text}: {err}");
        cause = err.source();
    }
    text
}

/// The error of a stream that could not be opened or resumed. rmcp answers a request whose
/// stream ends in `SessionExpired` with a JSON-RPC error of its own, which looks like the
/// server's reply; after any other error it tries again or says that the transport closed.
fn stream_lost(err: HttpError) -> HttpError {
    match err {
        StreamableHttpError::SessionExpired => StreamableHttpError::ServerDoesNotSupportSse,
        other => other,
    }
}

fn is_tool_call(message: &ClientJsonRpcMessage) -> bool {
    matches!(message, ClientJsonRpcMessage::Request(request)
        if matches!(request.request, ClientRequest::CallToolRequest(_)))
}

/// The reply to a `tools/call`, unless it is a JSON-RPC error under an HTTP status other
/// than success: a gateway can write one after the server applied the call. An unseen
/// status counts as failed.
fn answered(
    reply: StreamableHttpPostResponse,
    status: Option<StatusCode>,
) -> Result<StreamableHttpPostResponse, HttpError> {
    let is_error = matches!(
        reply,
        StreamableHttpPostResponse::Json(ServerJsonRpcMessage::Error(_), _)
    );
    if !is_error || status.is_some_and(|status| status.is_success()) {
        return Ok(reply);
    }
    let text = status.map_or("HTTP status unknown".to_owned(), |status| {
        format!("HTTP {status}")
    });
    Err(StreamableHttpError::UnexpectedServerResponse(text.into()))
}

/// Whether the server answered a message with "log in first".
#[derive(Debug, Clone, Default)]
pub(crate) struct Refused(Arc<AtomicBool>);

impl Refused {
    pub(crate) fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// The transport to `server` with `token`, and whether the server refuses that.
pub(crate) fn transport(
    server: &HttpServer,
    token: Option<&str>,
    timeout: Duration,
) -> Result<(StreamableHttpClientTransport<Client>, Refused), String> {
    let refused = Refused::default();
    let client = Client {
        inner: client(&server.url, timeout)?,
        refused: refused.clone(),
    };
    let mut headers = HashMap::new();
    for (name, value) in &server.headers {
        let name = HeaderName::try_from(name.as_str()).map_err(|err| err.to_string())?;
        let mut value = HeaderValue::try_from(value.as_str()).map_err(|err| err.to_string())?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    // Off: rmcp would open a new session after a 404 and POST the message again.
    let mut config = StreamableHttpClientTransportConfig::with_uri(server.url.as_str())
        .reinit_on_expired_session(false)
        .custom_headers(headers);
    if let Some(token) = token {
        config = config.auth_header(token);
    }
    let transport = StreamableHttpClientTransport::with_client(client, config);
    Ok((transport, refused))
}

#[derive(Clone)]
pub(crate) struct Client {
    inner: reqwest::Client,
    refused: Refused,
}

type HttpError = StreamableHttpError<reqwest::Error>;

impl Client {
    /// `err` without the text the server chose; notes a refused login.
    fn checked(&self, err: HttpError) -> HttpError {
        match err {
            StreamableHttpError::AuthRequired(_) => {
                self.refuse();
                StreamableHttpError::AuthRequired(AuthRequiredError::new(String::new()))
            }
            StreamableHttpError::InsufficientScope(_) => {
                self.refuse();
                let err = InsufficientScopeError::new(String::new(), None);
                StreamableHttpError::InsufficientScope(err)
            }
            // `HTTP <status>: <body>`, also for a 401 that names no way to log in.
            StreamableHttpError::UnexpectedServerResponse(text) => {
                let status = text.split_once(':').map_or("", |(status, _)| status);
                if status.starts_with("HTTP 401") {
                    self.refuse();
                }
                let kept = if status.starts_with("HTTP ") {
                    status.to_owned()
                } else {
                    "not an MCP message".to_owned()
                };
                StreamableHttpError::UnexpectedServerResponse(kept.into())
            }
            StreamableHttpError::Client(err) => StreamableHttpError::Client(err.without_url()),
            other => other,
        }
    }

    fn refuse(&self) {
        self.refused.0.store(true, Ordering::Release);
    }
}

impl StreamableHttpClient for Client {
    type Error = reqwest::Error;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<StreamableHttpPostResponse, HttpError> {
        self.post_message_with_response_limits(
            uri,
            message,
            session_id,
            auth_header,
            custom_headers,
            StreamableHttpResponseLimits::default(),
        )
        .await
    }

    async fn post_message_with_response_limits(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        limits: StreamableHttpResponseLimits,
    ) -> Result<StreamableHttpPostResponse, HttpError> {
        let is_tool_call = is_tool_call(&message);
        let post = self.inner.post_message_with_response_limits(
            uri,
            message,
            session_id,
            auth_header,
            custom_headers,
            limits,
        );
        let (reply, status) = STATUS
            .scope(Cell::new(None), async {
                (post.await, STATUS.with(Cell::get))
            })
            .await;
        let reply = reply.map_err(|err| self.checked(err))?;
        if is_tool_call {
            answered(reply, status)
        } else {
            Ok(reply)
        }
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), HttpError> {
        self.inner
            .delete_session(uri, session_id, auth_header, custom_headers)
            .await
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxStream<'static, Result<Sse, SseError>>, HttpError> {
        self.inner
            .get_stream(uri, session_id, last_event_id, auth_header, custom_headers)
            .await
            .map_err(stream_lost)
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<BoxStream<'static, Result<Sse, SseError>>, HttpError> {
        self.inner
            .get_stream_with_max_sse_event_size(
                uri,
                session_id,
                last_event_id,
                auth_header,
                custom_headers,
                max_sse_event_size,
            )
            .await
            .map_err(stream_lost)
    }
}
