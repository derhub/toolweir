//! The stored login of a server: which token a connection gets, and its refresh. Nothing a
//! token endpoint answers enters an error; every token joins the scrubber before its use.

use std::cell::RefCell;
use std::fs::File;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tw_model::ServerName;
use tw_secrets::{MIN_SECRET_LEN, Scrubber, SecretValue, Vault};
use url::{Url, form_urlencoded};

use crate::config::HttpServer;
use crate::http::{client, describe};
use crate::reach::{Gate, Net};
use crate::transport::SendError;

/// How long before its end a token is replaced, or half its life if that is shorter.
const REFRESH_AHEAD_MS: i64 = 60_000;
const LOCK_POLL: Duration = Duration::from_millis(50);
/// Longest answer read from an OAuth endpoint.
const MAX_BODY: usize = 256 * 1024;

/// A login as the vault keeps it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Login {
    /// Minted per login and kept by a refresh: tells one account from another.
    pub(crate) id: String,
    /// The configured URL it was made for; its tokens are sent nowhere else.
    pub(crate) url: String,
    /// The `resource` its tokens were asked for.
    pub(crate) resource: String,
    /// Whether the server was at a public address, so that its token endpoint has to be.
    pub(crate) public: bool,
    pub(crate) app: App,
    pub(crate) tokens: Tokens,
}

impl Login {
    /// Its tokens are sent only to the URL it was made for.
    pub(crate) fn is_for(&self, server: &HttpServer) -> bool {
        self.url == server.url.as_str()
    }

    /// What must not show up in what a server answers.
    fn secrets(&self) -> impl Iterator<Item = &str> {
        let app = self.app.secret.as_ref().map(|secret| match secret {
            AppSecret::Basic(secret) | AppSecret::Post(secret) => secret,
        });
        let tokens = [Some(&self.tokens.access), self.tokens.refresh.as_ref(), app];
        tokens.into_iter().flatten().map(String::as_str)
    }
}

/// The OAuth client toolweir is to an authorization server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct App {
    pub(crate) token_endpoint: String,
    pub(crate) client_id: String,
    pub(crate) secret: Option<AppSecret>,
}

/// A secret a dynamic registration returned, and where it goes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AppSecret {
    Basic(String),
    Post(String),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Tokens {
    pub(crate) access: String,
    pub(crate) refresh: Option<String>,
    /// From when on `access` is not used any more; `None` when the server named no end.
    pub(crate) stale_at: Option<i64>,
}

impl Tokens {
    pub(crate) fn are_stale(&self) -> bool {
        self.stale_at.is_some_and(|at| now_ms() >= at)
    }
}

/// Why a token endpoint gave no tokens.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TokenError {
    /// It refused the grant or the client; asking again changes nothing.
    Refused(String),
    Failed(String),
}

impl TokenError {
    pub(crate) fn reason(self) -> String {
        match self {
            Self::Refused(reason) | Self::Failed(reason) => reason,
        }
    }
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    token_type: String,
    refresh_token: Option<String>,
    /// Seconds.
    expires_in: Option<u32>,
}

impl App {
    /// Asks the token endpoint once with the form `fields`.
    pub(crate) async fn request(
        &self,
        http: &reqwest::Client,
        fields: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Tokens, TokenError> {
        let failed = |reason: String| TokenError::Failed(format!("token endpoint: {reason}"));
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields);
        let mut request = http
            .post(&self.token_endpoint)
            .timeout(timeout)
            .header("accept", "application/json")
            .header("content-type", "application/x-www-form-urlencoded");
        match &self.secret {
            // RFC 6749 section 2.3.1: both parts are form-encoded first.
            Some(AppSecret::Basic(secret)) => {
                request = request.basic_auth(encoded(&self.client_id), Some(encoded(secret)));
            }
            Some(AppSecret::Post(secret)) => {
                form.append_pair("client_id", &self.client_id);
                form.append_pair("client_secret", secret);
            }
            None => {
                form.append_pair("client_id", &self.client_id);
            }
        }
        let asked_at = now_ms();
        let response = request
            .body(form.finish())
            .send()
            .await
            .map_err(|err| failed(describe(&err)))?;
        let status = response.status().as_u16();
        if matches!(status, 400 | 401 | 403) {
            return Err(TokenError::Refused(format!(
                "token endpoint: HTTP {status}"
            )));
        }
        if status != 200 {
            return Err(failed(format!("HTTP {status}")));
        }
        let body = read_body(response).await.map_err(failed)?;
        tokens(&body, asked_at).map_err(failed)
    }
}

/// The tokens in an answer to a request made at `asked_at`.
fn tokens(body: &[u8], asked_at: i64) -> Result<Tokens, String> {
    let answer: TokenAnswer =
        serde_json::from_slice(body).map_err(|_| "not a token response".to_owned())?;
    if !answer.token_type.eq_ignore_ascii_case("bearer") {
        return Err("not a bearer token".to_owned());
    }
    let refresh = answer.refresh_token.filter(|token| !token.is_empty());
    let is_short = |token: &String| token.len() < MIN_SECRET_LEN;
    if is_short(&answer.access_token) || refresh.as_ref().is_some_and(is_short) {
        return Err("a token too short to be found again in what a server answers".to_owned());
    }
    let stale_at = answer.expires_in.map(|seconds| {
        let life = i64::from(seconds) * 1000;
        // Without a refresh token there is nothing to do ahead of the end.
        let ahead = refresh
            .as_ref()
            .map_or(0, |_| REFRESH_AHEAD_MS.min(life / 2));
        asked_at.saturating_add(life - ahead)
    });
    Ok(Tokens {
        access: answer.access_token,
        refresh,
        stale_at,
    })
}

/// The whole body, up to [`MAX_BODY`].
pub(crate) async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| describe(&err))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(format!("the answer is longer than {MAX_BODY} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn encoded(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// 256 random bits, safe in a URL.
pub(crate) fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| format!("random source failed: {err}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn now_ms() -> i64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
}

/// The logins of one server, for one connect.
pub(crate) struct Logins<'a> {
    pub(crate) server: &'a ServerName,
    pub(crate) config: &'a HttpServer,
    pub(crate) vault: &'a Vault,
    pub(crate) scrubber: &'a RefCell<Scrubber>,
    pub(crate) net: &'a Net,
    pub(crate) timeout: Duration,
}

impl Logins<'_> {
    /// The login to connect with, refreshed when its token is stale or is the one the
    /// server just `refused`. `None` when there is none for this URL: the server may not
    /// want one.
    pub(crate) async fn current(
        &self,
        refused: Option<&Login>,
    ) -> Result<Option<Login>, SendError> {
        let usable = |login: &Login| {
            let access = &login.tokens.access;
            !login.tokens.are_stale() && refused.is_none_or(|old| old.tokens.access != *access)
        };
        let Some(login) = self.read()? else {
            return Ok(None);
        };
        if usable(&login) {
            return Ok(Some(login));
        }
        if login.tokens.refresh.is_none() {
            return Err(self.needs_auth());
        }
        let _lock = lock(self.vault, self.server, self.timeout)
            .await
            .map_err(|reason| self.not_sent(&reason))?;
        // Someone else may have refreshed it, or logged in, meanwhile.
        let Some(login) = self.read()? else {
            return Ok(None);
        };
        if usable(&login) {
            return Ok(Some(login));
        }
        self.refresh(login).await.map(Some)
    }

    async fn refresh(&self, mut login: Login) -> Result<Login, SendError> {
        let Some(refresh) = login.tokens.refresh.clone() else {
            return Err(self.needs_auth());
        };
        let endpoint = Url::parse(&login.app.token_endpoint).map_err(|_| self.needs_auth())?;
        let http = self
            .token_client(&login, &endpoint)
            .await
            .map_err(|reason| {
                let reason = format!("the login was not refreshed: token endpoint: {reason}");
                self.not_sent(&reason)
            })?;
        let fields = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("resource", login.resource.as_str()),
        ];
        let mut tokens = match login.app.request(&http, &fields, self.timeout).await {
            Ok(tokens) => tokens,
            Err(TokenError::Refused(_)) => return Err(self.needs_auth()),
            Err(TokenError::Failed(reason)) => {
                return Err(self.not_sent(&format!("the login was not refreshed: {reason}")));
            }
        };
        // A server that does not rotate it leaves it out.
        if tokens.refresh.is_none() {
            tokens.refresh = Some(refresh);
        }
        login.tokens = tokens;
        self.add_to_scrubber(&login);
        store(self.vault, self.server, &login).map_err(|reason| self.not_sent(&reason))?;
        Ok(login)
    }

    async fn token_client(&self, login: &Login, endpoint: &Url) -> Result<reqwest::Client, String> {
        let open = match login.public {
            true => None,
            false => Some(client(endpoint, self.timeout)?),
        };
        let gate = Gate::new(self.net, self.timeout, open);
        gate.check(endpoint).await?;
        gate.client(endpoint)
    }

    fn read(&self) -> Result<Option<Login>, SendError> {
        let login = stored(self.vault, self.server)
            .map_err(|reason| self.not_sent(&reason))?
            .filter(|login| login.is_for(self.config));
        if let Some(login) = &login {
            self.add_to_scrubber(login);
        }
        Ok(login)
    }

    fn add_to_scrubber(&self, login: &Login) {
        let mut scrubber = self.scrubber.borrow_mut();
        for value in login.secrets() {
            scrubber.add(value);
        }
    }

    pub(crate) fn needs_auth(&self) -> SendError {
        SendError::NeedsAuth {
            server: self.server.clone(),
            login: login_command(self.vault, self.server),
        }
    }

    fn not_sent(&self, reason: &str) -> SendError {
        SendError::NotSent(format!(
            "failed to connect to upstream server {}: {}",
            self.server,
            self.scrubber.borrow().scrub_str(reason)
        ))
    }
}

/// The command that makes a login to `server`.
pub(crate) fn login_command(vault: &Vault, server: &ServerName) -> String {
    vault.command(&format!("oauth login {server}"))
}

/// The login of `server`; one this toolweir cannot read counts as none.
pub(crate) fn stored(vault: &Vault, server: &ServerName) -> Result<Option<Login>, String> {
    let text = vault.login(server).map_err(|err| err.to_string())?;
    Ok(text.and_then(|text| serde_json::from_str(text.expose()).ok()))
}

/// The secrets in the login of `server`, whatever URL it was made for. One this toolweir
/// cannot read is an error here: its secrets could not be found in a text.
pub(crate) fn stored_secrets(
    vault: &Vault,
    server: &ServerName,
    config: &HttpServer,
) -> Result<Vec<String>, String> {
    let Some(text) = vault.login(server).map_err(|err| err.to_string())? else {
        return Ok(Vec::new());
    };
    // Its error may quote the login.
    let login: Login = serde_json::from_str(text.expose()).map_err(|_| {
        // `oauth login` replaces it, but refuses a server whose headers set an authorization.
        let step = match config.sets_authorization() {
            true => format!("delete {}", vault.login_entry(server)),
            false => format!("run {}", login_command(vault, server)),
        };
        format!("its stored login cannot be read; {step}")
    })?;
    Ok(login.secrets().map(str::to_owned).collect())
}

pub(crate) fn store(vault: &Vault, server: &ServerName, login: &Login) -> Result<(), String> {
    let text = serde_json::to_string(login).map_err(|_| "the login is not JSON".to_owned())?;
    vault
        .set_login(server, &SecretValue::new(text))
        .map_err(|err| format!("the login was not stored: {err}"))
}

/// Waits for the lock on the login of `server`.
pub(crate) async fn lock(
    vault: &Vault,
    server: &ServerName,
    timeout: Duration,
) -> Result<File, String> {
    let waited = tokio::time::timeout(timeout, async {
        loop {
            match vault.try_lock_login(server) {
                Ok(Some(lock)) => return Ok(lock),
                Ok(None) => tokio::time::sleep(LOCK_POLL).await,
                Err(err) => return Err(err.to_string()),
            }
        }
    });
    waited
        .await
        .map_err(|_| "someone else is changing its login".to_owned())?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn token_answers_are_read_strictly() {
        let read =
            |body: &str| tokens(body.as_bytes(), 1_000).map(|t| (t.access, t.refresh, t.stale_at));
        let some = |text: &str| Some(text.to_owned());

        let got = [
            r#"{"access_token":"acc-1","token_type":"Bearer","refresh_token":"ref-1","expires_in":3600}"#,
            r#"{"access_token":"acc-1","token_type":"bearer","refresh_token":"ref-1","expires_in":10}"#,
            r#"{"access_token":"acc-1","token_type":"bearer","expires_in":10}"#,
            r#"{"access_token":"acc-1","token_type":"bearer"}"#,
        ]
        .map(read);

        let acc = || "acc-1".to_owned();
        assert_eq!(
            got,
            [
                Ok((acc(), some("ref-1"), Some(3_541_000))),
                Ok((acc(), some("ref-1"), Some(6_000))),
                Ok((acc(), None, Some(11_000))),
                Ok((acc(), None, None)),
            ]
        );
        let refused = [
            (
                r#"{"access_token":"acc-1","token_type":"mac"}"#,
                "not a bearer token",
            ),
            (
                r#"{"access_token":"acc-1","token_type":"bearer","expires_in":"9"}"#,
                "not a token response",
            ),
            (
                r#"{"access_token":"acc-1","token_type":"bearer","expires_in":1.5}"#,
                "not a token response",
            ),
            (
                r#"{"access_token":"abc","token_type":"bearer"}"#,
                "a token too short to be found again in what a server answers",
            ),
            ("oops acc-1", "not a token response"),
        ];
        for (body, message) in refused {
            assert_eq!(read(body), Err(message.to_owned()), "{body}");
        }
    }
}
