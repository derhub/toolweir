//! Upstream MCP client of the event-sourced core, over stdio and Streamable HTTP, with the
//! OAuth logins of HTTP servers. Only `tw-gateway` depends on this crate, so
//! `Gateway::invoke` is the single path to an upstream.
//!
//! A send fails as [`SendError::NotSent`] or [`SendError::NeedsAuth`] only before the
//! `tools/call` request is written; every later failure is [`SendError::Unknown`], a
//! refused login included.

mod client;
mod config;
mod http;
mod login;
mod oauth;
mod reach;
mod reference;
mod transport;

pub use client::{CallReply, Connection, ToolInfo, Upstream};
pub use config::{
    ConfigError, Endpoint, HttpServer, OAuthConfig, ServerConfig, ServersFile, StdioServer,
};
pub use login::LoginError;
pub use transport::{ListError, SendError};
