//! Send errors typed by the phase they happened in, the child environment filter, and
//! scrubbing of configured values from error text.
//!
//! Over stdio a `tools/call` is written once. The streamable HTTP client (S9) re-POSTs
//! a request once after a session-expired 404; the server answered that 404 without
//! running the call, so it is not a second send of an applied write.

use thiserror::Error;
use tokio::process::Command;
use tw_model::UnknownCause;

use crate::config::ServerConfig;

/// Kept from upstream children so a server cannot read the toolweir daemon's token.
const HTTP_TOKEN_ENV: &str = "TOOLWEIR_HTTP_TOKEN";
const REDACTED: &str = "[REDACTED]";
/// Shorter values would redact ordinary words.
const MIN_SECRET_LEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SendError {
    /// Spawn or connect failed before the `tools/call` request was written.
    #[error("not sent: {0}")]
    NotSent(String),
    /// The request may have reached the server; its outcome is not known.
    #[error("outcome unknown ({cause:?}): {detail}")]
    Unknown { cause: UnknownCause, detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("listing tools failed: {0}")]
pub struct ListError(pub String);

/// The child's command: configured args and env, without the daemon token unless the
/// server's own `env` sets it.
pub(crate) fn child_command(config: &ServerConfig) -> Command {
    let mut cmd = Command::new(&config.command);
    cmd.args(&config.args).env_remove(HTTP_TOKEN_ENV);
    for (key, value) in &config.env {
        cmd.env(key, value);
    }
    cmd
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
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::ServersFile;

    fn config(env: &[(&str, &str)]) -> ServerConfig {
        let mut file =
            ServersFile::parse("[servers.s]\ntransport = \"stdio\"\ncommand = \"/bin/sh\"\n")
                .unwrap();
        let mut config = file.servers.pop_first().unwrap().1;
        config.env = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>();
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
        // SAFETY: no other thread of this test binary reads or writes this variable.
        unsafe { std::env::set_var(HTTP_TOKEN_ENV, "do-not-leak") };
        let mut cmd = config(&[("KEEP", "kept")]);
        cmd.command = "/usr/bin/env".to_owned();

        let out = child_command(&cmd).output().await.unwrap();
        let env = String::from_utf8(out.stdout).unwrap();

        assert_eq!(
            (
                env.lines().any(|l| l.starts_with("TOOLWEIR_HTTP_TOKEN=")),
                env.lines().any(|l| l == "KEEP=kept")
            ),
            (false, true)
        );
    }
}
