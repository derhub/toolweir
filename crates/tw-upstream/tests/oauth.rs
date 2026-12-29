//! Login, refresh, and calls over Streamable HTTP, against a local server that is its own
//! OAuth provider. Logins are kept in keyring-core's mock store.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod fixtures;

use std::cell::RefCell;
use std::collections::BTreeSet;

use fixtures::{FakeHttp, browse};
use serde_json::{Value, json};
use tempfile::TempDir;
use tw_model::{PromptName, ServerName, Target, ToolName, UnknownCause};
use tw_secrets::{Keyring, Scrubber, SecretsFile, Vault};
use tw_upstream::{CallReply, Connection, ListError, LoginError, SendError, ServersFile, Upstream};

struct Fixture {
    fake: FakeHttp,
    vault: Vault,
    scrubber: RefCell<Scrubber>,
    dir: TempDir,
}

fn server() -> ServerName {
    ServerName::parse("notes").unwrap()
}

fn needs_auth() -> SendError {
    SendError::NeedsAuth {
        server: server(),
        login: "toolweir oauth login notes".to_owned(),
    }
}

fn failed(reason: &str) -> Result<(), LoginError> {
    Err(LoginError {
        server: server(),
        reason: reason.to_owned(),
    })
}

impl Fixture {
    fn new(mode: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let store = keyring_core::mock::Store::new().unwrap();
        Self {
            fake: FakeHttp::start(dir.path(), mode),
            vault: Vault::new(
                Box::new(Keyring::new(store)),
                dir.path().join("keys.lock"),
                SecretsFile::default(),
            ),
            scrubber: RefCell::default(),
            dir,
        }
    }

    fn upstream_at(&self, path: &str, keys: &str) -> Upstream {
        let text = format!(
            "[servers.notes]\ntransport = \"http\"\nurl = \"{}{path}\"\n\
             call_timeout_ms = 10000\n{keys}\n",
            self.fake.url
        );
        Upstream::new(ServersFile::parse(&text).unwrap().servers)
    }

    fn upstream(&self) -> Upstream {
        self.upstream_at("/mcp", "")
    }

    async fn login(&self) -> Result<(), LoginError> {
        self.login_to(&self.upstream(), |_| ()).await
    }

    /// `seen` gets the URL shown to the user.
    async fn login_to(
        &self,
        upstream: &Upstream,
        seen: impl FnOnce(&str),
    ) -> Result<(), LoginError> {
        let mut browser = None;
        let done = upstream
            .login(&server(), &self.vault, |url| {
                seen(url);
                browser = Some(browse(url));
            })
            .await;
        if let Some(mut browser) = browser {
            browser.wait().unwrap();
        }
        done
    }

    async fn connect(&self) -> Result<Connection, SendError> {
        self.connect_to(&self.upstream()).await
    }

    async fn connect_to(&self, upstream: &Upstream) -> Result<Connection, SendError> {
        upstream
            .connect(&server(), &self.vault, &self.scrubber)
            .await
    }
}

async fn whoami(conn: &Connection) -> Result<Value, SendError> {
    let target = Target::Tool {
        server: server(),
        tool: ToolName::parse("whoami").unwrap(),
    };
    let args = json!({ "text": "hi" });
    let reply = conn.call(&target, args.as_object().unwrap()).await?;
    Ok(reply.result["content"][0]["text"].clone())
}

#[tokio::test]
async fn a_server_without_login_is_called_as_it_is() {
    let fixture = Fixture::new("open");
    let upstream = fixture.upstream_at("/mcp", "headers = { X-Key = \"Token header-secret\" }");

    let conn = fixture.connect_to(&upstream).await.unwrap();
    let said = whoami(&conn).await.unwrap();

    assert_eq!(said, json!("hi as  Token header-secret"));
    assert_eq!(
        fixture
            .scrubber
            .borrow()
            .scrub_str("Token header-secret; header-secret"),
        "[REDACTED]; [REDACTED]"
    );
}

#[tokio::test]
async fn a_login_is_asked_for_and_then_used() {
    for mode in ["", "bare", "secret"] {
        let fixture = Fixture::new(mode);
        assert_eq!(fixture.connect().await.err(), Some(needs_auth()), "{mode}");
        fixture.fake.set_mode(mode.replace("bare", "").as_str());

        assert_eq!(fixture.login().await, Ok(()), "{mode}");
        let conn = fixture.connect().await.unwrap();
        whoami(&conn).await.unwrap();

        assert_eq!(
            fixture.fake.calls(),
            [Some("Bearer access-token-1".to_owned())],
            "{mode}"
        );
    }
}

#[tokio::test]
async fn refreshed_token_scrubbed() {
    let fixture = Fixture::new("expires=0");
    fixture.login().await.unwrap();
    fixture.fake.set_mode("");

    let conn = fixture.connect().await.unwrap();
    let said = whoami(&conn).await.unwrap();

    assert_eq!(said, json!("hi as access-token-2 None"));
    let scrubber = fixture.scrubber.borrow().clone();
    assert_eq!(scrubber.scrub_json(&said), json!("hi as [REDACTED] None"));
    assert_eq!(
        scrubber.scrub_str("access-token-1 refresh-token-1 refresh-token-2"),
        "[REDACTED] [REDACTED] [REDACTED]"
    );
    // A later connect uses the refreshed one as it is.
    fixture.connect().await.unwrap();
    assert_eq!(fixture.fake.count("/token"), 2);
}

#[tokio::test]
async fn a_token_the_server_revoked_is_refreshed_once() {
    let fixture = Fixture::new("");
    fixture.login().await.unwrap();
    fixture.fake.set_mode("revoked");

    let conn = fixture.connect().await.unwrap();
    whoami(&conn).await.unwrap();

    assert_eq!(
        fixture.fake.calls(),
        [Some("Bearer access-token-2".to_owned())]
    );
}

#[tokio::test]
async fn a_refused_refresh_asks_for_a_login_and_a_failed_one_does_not() {
    let fixture = Fixture::new("expires=0");
    fixture.login().await.unwrap();

    fixture.fake.set_mode("refresh=400");
    assert_eq!(fixture.connect().await.err(), Some(needs_auth()));
    fixture.fake.set_mode("refresh=503");
    assert_eq!(
        fixture.connect().await.err(),
        Some(SendError::NotSent(
            "failed to connect to upstream server notes: the login was not refreshed: \
             token endpoint: HTTP 503"
                .to_owned()
        ))
    );
    // Neither lost the login.
    fixture.fake.set_mode("");
    assert!(fixture.connect().await.is_ok());
}

#[tokio::test]
async fn an_expired_token_without_refresh_asks_for_a_login() {
    let fixture = Fixture::new("expires=0 no-refresh");
    fixture.login().await.unwrap();

    assert_eq!(fixture.connect().await.err(), Some(needs_auth()));
}

#[tokio::test]
async fn two_connects_at_once_refresh_once() {
    let fixture = Fixture::new("expires=0");
    fixture.login().await.unwrap();
    fixture.fake.set_mode("");

    let (one, two) = tokio::join!(fixture.connect(), fixture.connect());

    assert!(one.is_ok() && two.is_ok());
    assert_eq!(fixture.fake.count("/token"), 2);
}

#[tokio::test]
async fn a_connection_closes_when_its_token_goes_stale() {
    let fixture = Fixture::new("expires=2 no-refresh");
    fixture.login().await.unwrap();
    let conn = fixture.connect().await.unwrap();
    assert!(!conn.is_closed());

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let reason = "connection to notes closed before the call".to_owned();
    assert_eq!(whoami(&conn).await, Err(SendError::NotSent(reason)));
    assert_eq!(fixture.fake.calls(), []);
}

#[tokio::test]
async fn a_login_is_not_sent_to_another_url() {
    let fixture = Fixture::new("");
    fixture.login().await.unwrap();
    let moved = fixture.upstream_at("/mcp?v=2", "");

    assert_eq!(fixture.connect_to(&moved).await.err(), Some(needs_auth()));
    assert_eq!(fixture.fake.count("/token"), 1);
}

#[tokio::test]
async fn a_failed_call_is_posted_once_and_has_no_known_outcome() {
    for (mode, detail) in [
        ("call=401", "HTTP 401 Unauthorized"),
        ("call=500", "HTTP 500"),
        ("gone", "Session expired"),
        // The write was applied and its reply lost; rmcp answers for the server.
        ("cut=404", "Transport closed"),
        ("cut=405", "Transport closed"),
        // The server took the call and has not finished it.
        ("task", "task result"),
    ] {
        let fixture = Fixture::new("");
        fixture.login().await.unwrap();
        let conn = fixture.connect().await.unwrap();
        fixture.fake.set_mode(mode);

        let Err(SendError::Unknown { cause, detail: got }) = whoami(&conn).await else {
            panic!("{mode}: not unknown");
        };

        assert_eq!(cause, UnknownCause::TransportLost, "{mode}");
        assert!(
            got.contains(detail) && !got.contains("access-token"),
            "{mode}: {got}"
        );
        assert_eq!(fixture.fake.calls().len(), 1, "{mode}");
    }
}

#[tokio::test]
async fn a_json_rpc_error_under_a_failed_http_status_is_no_answer_to_a_call() {
    for (mode, detail) in [
        ("error=500", "HTTP 500 Internal Server Error"),
        ("error=504", "HTTP 504 Gateway Timeout"),
        ("error=307", "HTTP 307 Temporary Redirect"),
        ("error=400", "HTTP 400 Bad Request"),
        ("error=408", "HTTP 408 Request Timeout"),
    ] {
        let fixture = Fixture::new("open");
        let conn = fixture.connect().await.unwrap();
        fixture.fake.set_mode(&format!("open {mode}"));

        let got = whoami(&conn).await;

        let Err(SendError::Unknown { cause, detail: got }) = got else {
            panic!("{mode}: {got:?}");
        };
        assert_eq!(cause, UnknownCause::TransportLost, "{mode}");
        assert!(
            got.contains(detail) && !got.contains("from the body"),
            "{mode}: {got}"
        );
        assert_eq!(fixture.fake.calls().len(), 1, "{mode}");
    }
}

#[tokio::test]
async fn a_json_rpc_error_under_http_200_is_the_answer_to_a_call() {
    let fixture = Fixture::new("open");
    let conn = fixture.connect().await.unwrap();
    fixture.fake.set_mode("open error=200");
    let target = Target::Tool {
        server: server(),
        tool: ToolName::parse("whoami").unwrap(),
    };

    let got = conn.call(&target, &serde_json::Map::new()).await;

    assert_eq!(
        got,
        Ok(CallReply {
            is_error: true,
            result: json!({ "error": { "code": -32000, "message": "from the body" } }),
        })
    );
}

#[tokio::test]
async fn an_error_the_server_replied_is_its_answer() {
    let fixture = Fixture::new("open");
    let conn = fixture.connect().await.unwrap();
    let target = Target::Prompt {
        server: server(),
        prompt: PromptName::parse("none").unwrap(),
    };

    let got = conn.call(&target, &serde_json::Map::new()).await;

    assert_eq!(
        got,
        Ok(CallReply {
            is_error: true,
            result: json!({ "error": { "code": -32601, "message": "no such method" } }),
        })
    );
}

#[tokio::test]
async fn a_refused_authorization_header_does_not_ask_for_a_login() {
    let fixture = Fixture::new("");
    let upstream = fixture.upstream_at("/mcp", "headers = { Authorization = \"Bearer stale-1\" }");

    let refused = fixture.connect_to(&upstream).await.err();

    assert_eq!(
        refused,
        Some(SendError::NotSent(
            "failed to connect to upstream server notes: it refused the authorization its \
             headers set in servers.toml"
                .to_owned()
        ))
    );

    fixture.fake.set_mode("open");
    let conn = fixture.connect_to(&upstream).await.unwrap();
    fixture.fake.set_mode("");
    assert_eq!(
        conn.list_tools().await,
        Err(ListError::Failed(
            "it refused the authorization its headers set in servers.toml".to_owned()
        ))
    );
}

#[tokio::test]
async fn a_redirect_without_the_promised_issuer_is_not_taken() {
    let fixture = Fixture::new("no-iss");
    let upstream = fixture.upstream();
    let (opened, browser) = tokio::sync::oneshot::channel();
    let server = server();
    let login = upstream.login(&server, &fixture.vault, |url| {
        opened.send(browse(url)).unwrap();
    });
    let browsed = async {
        let mut browser = browser.await.unwrap();
        tokio::task::spawn_blocking(move || browser.wait().unwrap())
            .await
            .unwrap()
    };

    tokio::select! {
        done = login => panic!("the login ended: {done:?}"),
        status = browsed => assert!(!status.success()),
    }

    assert_eq!(fixture.fake.count("/authorize"), 1);
    assert_eq!(fixture.fake.count("/token"), 0);
}

#[tokio::test]
async fn a_listing_the_server_refuses_asks_for_a_login() {
    let fixture = Fixture::new("");
    fixture.login().await.unwrap();
    let conn = fixture.connect().await.unwrap();
    fixture.fake.set_mode("revoked");

    assert_eq!(
        conn.list_tools().await,
        Err(ListError::NeedsAuth {
            server: server(),
            login: "toolweir oauth login notes".to_owned(),
        })
    );
}

#[tokio::test]
async fn each_login_and_no_refresh_changes_the_identity() {
    let fixture = Fixture::new("expires=0");
    let upstream = fixture.upstream();
    let identity = || upstream.identity(&server(), &fixture.vault, None).unwrap();
    let none = identity();
    fixture.login().await.unwrap();
    let first = identity();
    fixture.fake.set_mode("");
    let conn = fixture.connect().await.unwrap();
    let refreshed = identity();
    fixture.login().await.unwrap();
    let second = identity();
    let open = upstream.identity(&server(), &fixture.vault, Some(&conn));

    assert_eq!(none["login"], Value::Null);
    assert_eq!(first, refreshed);
    assert!(first != none && second != none && second != first);
    // What is sent over an open connection still goes out under the login it has.
    assert_eq!(open, Some(first));
}

#[tokio::test]
async fn a_provider_that_cannot_be_trusted_ends_the_login() {
    for (mode, reason) in [
        (
            "no-pkce",
            "the authorization server does not offer PKCE with S256",
        ),
        (
            "other-issuer",
            "the authorization server's metadata is about another one",
        ),
        (
            "other-resource",
            "its resource metadata is about another server",
        ),
    ] {
        let fixture = Fixture::new(mode);

        assert_eq!(fixture.login().await, failed(reason), "{mode}");
        assert_eq!(fixture.fake.count("/authorize"), 0, "{mode}");
    }
}

#[tokio::test]
async fn a_login_waits_for_whoever_changes_it() {
    let fixture = Fixture::new("expires=0");
    fixture.login().await.unwrap();
    let held = fixture.vault.try_lock_login(&server()).unwrap();
    assert!(held.is_some());
    let short = ServersFile::parse(&format!(
        "[servers.notes]\ntransport = \"http\"\nurl = \"{}/mcp\"\ncall_timeout_ms = 300\n",
        fixture.fake.url
    ))
    .unwrap();

    let got = fixture.connect_to(&Upstream::new(short.servers)).await;

    assert_eq!(
        got.err(),
        Some(SendError::NotSent(
            "failed to connect to upstream server notes: someone else is changing its login"
                .to_owned()
        ))
    );
    drop(held);
    assert!(fixture.connect().await.is_ok());
    assert!(fixture.dir.path().join("login-notes.lock").exists());
}

/// `query-secret/1` as a user may write it in a URL.
const SECRET_QUERY: &str = "/mcp?key=query-secret%2F1&read_only=true";

#[tokio::test]
async fn a_secret_in_the_query_of_the_url_is_scrubbed() {
    let fixture = Fixture::new("open");
    let upstream = fixture.upstream_at(SECRET_QUERY, "");

    let conn = fixture.connect_to(&upstream).await.unwrap();
    fixture.fake.set_mode("open quote-url");
    let listed = conn.list_tools().await;

    assert_eq!(
        fixture
            .scrubber
            .borrow()
            .scrub_str("query-secret%2F1; query-secret%2f1; query-secret/1; true"),
        "[REDACTED]; [REDACTED]; [REDACTED]; true"
    );
    assert_eq!(
        listed,
        Err(ListError::Failed(
            "Mcp error: -32000: bad request to /mcp?key=[REDACTED]&read_only=true or \
             /mcp?key=[REDACTED]&read_only=true"
                .to_owned()
        ))
    );
}

#[tokio::test]
async fn a_secret_in_the_query_of_the_url_goes_to_that_url_only() {
    for mode in ["no-resource", "resource-query=key=query-secret%2F1"] {
        let fixture = Fixture::new(&format!("{mode} expires=0"));
        let upstream = fixture.upstream_at(SECRET_QUERY, "");
        let mut shown = String::new();

        let done = fixture
            .login_to(&upstream, |url| url.clone_into(&mut shown))
            .await;
        fixture.fake.set_mode(mode);
        let connected = fixture.connect_to(&upstream).await.err();

        assert!(!shown.contains("query-secret"), "{shown}");
        assert_eq!((done, connected), (Ok(()), None), "{mode}");
        assert_eq!(fixture.fake.count("/token"), 2, "{mode}");
        assert_eq!(
            fixture.fake.told("query-secret"),
            BTreeSet::from(["/mcp".to_owned()]),
            "{mode}"
        );
    }
}

#[tokio::test]
async fn a_failed_login_does_not_name_a_secret_of_the_url() {
    let fixture = Fixture::new("");
    let base = &fixture.fake.url;
    let elsewhere = "/.well-known/oauth-authorization-server?key=query-secret%2F1";
    fixture
        .fake
        .set_mode(&format!("resource-at={base}{elsewhere}"));

    let done = fixture
        .login_to(&fixture.upstream_at(SECRET_QUERY, ""), |_| ())
        .await;

    let reason = format!(
        "{base}/.well-known/oauth-authorization-server?key=[REDACTED]: \
         not the metadata expected there"
    );
    assert_eq!(done, failed(&reason));
}
