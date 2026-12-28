//! Send errors typed by the phase they happened in, the child environment filter, and
//! scrubbing of configured values from error text.
//!
//! A `tools/call` is written once: over stdio by the client, over HTTP because `http.rs`
//! turns off every way the transport would POST it again.

use std::collections::BTreeMap;
use std::ffi::OsString;

use thiserror::Error;
use tokio::process::Command;
use tw_model::{HTTP_TOKEN_ENVS, ServerName, UnknownCause};

use crate::config::{ServerConfig, StdioServer};

const REDACTED: &str = "[REDACTED]";
/// Every shell sets these anew; they do not tell one account from another.
const SHELL_BOOKKEEPING: [&str; 4] = ["PWD", "OLDPWD", "SHLVL", "_"];
/// Shorter values would redact ordinary words.
const MIN_SECRET_LEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SendError {
    /// Spawn or connect failed before the `tools/call` request was written.
    #[error("not sent: {0}")]
    NotSent(String),
    /// The server wants a login that is missing, expired, or refused; the `tools/call`
    /// request was not written.
    #[error("upstream server {0} needs a login; run tw oauth login {0}")]
    NeedsAuth(ServerName),
    /// The request may have reached the server; its outcome is not known.
    #[error("outcome unknown ({cause:?}): {detail}")]
    Unknown { cause: UnknownCause, detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ListError {
    #[error("listing tools failed: {0}")]
    Failed(String),
    #[error("upstream server {0} needs a login; run tw oauth login {0}")]
    NeedsAuth(ServerName),
}

/// The child's command: configured args and env, without the bearer tokens of the HTTP
/// servers unless the server's own `env` sets them.
pub(crate) fn child_command(server: &StdioServer) -> Command {
    let mut cmd = Command::new(&server.command);
    cmd.args(&server.args);
    for name in HTTP_TOKEN_ENVS {
        cmd.env_remove(name);
    }
    for (key, value) in &server.env {
        cmd.env(key, value);
    }
    cmd
}

/// The environment [`child_command`] gives the server, without inherited shell
/// bookkeeping. Holds credentials.
pub(crate) fn child_env(server: &StdioServer) -> BTreeMap<OsString, OsString> {
    let mut env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    for name in HTTP_TOKEN_ENVS.into_iter().chain(SHELL_BOOKKEEPING) {
        env.remove(std::ffi::OsStr::new(name));
    }
    env.extend(
        server
            .env
            .iter()
            .map(|(name, value)| (name.into(), value.into())),
    );
    env
}

/// Replaces every configured sensitive value in `text`, longest first so a value that
/// contains another is redacted whole.
pub(crate) fn scrub(config: &ServerConfig, text: &str) -> String {
    let mut values: Vec<&str> = config
        .sensitive_values()
        .filter(|v| v.len() >= MIN_SECRET_LEN)
        .collect();
    values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    values
        .into_iter()
        .fold(text.to_owned(), |out, value| out.replace(value, REDACTED))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::{Endpoint, ServersFile};

    fn stdio(env: &[(&str, &str)]) -> StdioServer {
        StdioServer {
            command: "/usr/bin/env".to_owned(),
            args: Vec::new(),
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    fn config(env: &[(&str, &str)]) -> ServerConfig {
        let mut file =
            ServersFile::parse("[servers.s]\ntransport = \"stdio\"\ncommand = \"/bin/sh\"\n")
                .unwrap();
        let mut config = file.servers.pop_first().unwrap().1;
        config.endpoint = Endpoint::Stdio(stdio(env));
        config
    }

    #[test]
    fn scrub_redacts_configured_values_longest_first() {
        let config = config(&[("A", "secret"), ("B", "secret-token"), ("C", "abc")]);

        let got = scrub(&config, "spawn secret-token failed; secret; abc");

        assert_eq!(got, "spawn [REDACTED] failed; [REDACTED]; abc");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn child_env_drops_daemon_token() {
        for name in ["TW_HTTP_TOKEN", "TOOLWEIR_HTTP_TOKEN"] {
            // SAFETY: no other thread of this test binary reads or writes these variables.
            unsafe { std::env::set_var(name, "do-not-leak") };
        }
        let server = stdio(&[("KEEP", "kept")]);

        let out = child_command(&server).output().await.unwrap();
        let env = String::from_utf8(out.stdout).unwrap();

        assert_eq!(
            (
                env.contains("do-not-leak"),
                env.lines().any(|l| l == "KEEP=kept")
            ),
            (false, true)
        );
    }
}
