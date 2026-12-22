//! Upstream MCP client of the event-sourced core: stdio servers only (HTTP and OAuth
//! land with S9). Only `tw-gateway` depends on this crate, so `Gateway::invoke` is the
//! single path to an upstream.
//!
//! A send fails as [`SendError::NotSent`] only when spawn or connect fails before the
//! `tools/call` request is written; every later failure is [`SendError::Unknown`].

mod client;
mod config;
mod transport;

pub use client::{CallReply, Connection, ToolInfo, Upstream};
pub use config::{ConfigError, ServerConfig, ServersFile, Transport};
pub use transport::{ListError, SendError};
