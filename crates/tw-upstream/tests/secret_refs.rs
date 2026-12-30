//! `${secret:<name>}` in servers.toml, against a child process and a local HTTP server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod fixtures;

use std::cell::RefCell;

use fixtures::FakeHttp;
use serde_json::{Value, json};
use tempfile::TempDir;
use tw_model::{SecretName, ServerName, Target, ToolName};
use tw_secrets::{Keyring, Scrubber, SecretsFile, Vault};
use tw_upstream::{SendError, ServersFile, Upstream};

const VALUE: &str = "ghp value/42";

struct Fixture {
    dir: TempDir,
    vault: Vault,
    scrubber: RefCell<Scrubber>,
}

fn server() -> ServerName {
    ServerName::parse("notes").unwrap()
}

fn upstream(keys: &str) -> Upstream {
    let text = format!("[servers.notes]\n{keys}\n");
    Upstream::new(ServersFile::parse(&text).unwrap().servers)
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = keyring_core::mock::Store::new().unwrap();
        Self {
            vault: Vault::new(
                Box::new(Keyring::new(store)),
                dir.path().join("keys.lock"),
                SecretsFile::default(),
            ),
            scrubber: RefCell::default(),
            dir,
        }
    }

    fn set(&self, value: &str) {
        let name = SecretName::parse("notes_key").unwrap();
        self.vault.set_secret(&name, value).unwrap();
    }

    /// A child that writes its environment variable KEY and its last argument to `seen` and
    /// ends, so no connection to it is ever made.
    fn stdio(&self) -> (Upstream, std::path::PathBuf) {
        let seen = self.dir.path().join("seen");
        let keys = format!(
            "transport = \"stdio\"\ncommand = \"sh\"\n\
             args = [\"-c\", 'printf \"%s|%s\" \"$KEY\" \"$1\" > \"$0\"', {:?}, \"--key=${{secret:notes_key}}\"]\n\
             env = {{ KEY = \"a ${{secret:notes_key}} b\" }}",
            seen.to_str().unwrap()
        );
        (upstream(&keys), seen)
    }
}

#[tokio::test]
async fn a_child_gets_the_value_in_its_environment_and_arguments() {
    let it = Fixture::new();
    it.set(VALUE);
    let (upstream, seen) = it.stdio();

    let connected = upstream.connect(&server(), &it.vault, &it.scrubber).await;

    assert!(matches!(connected, Err(SendError::NotSent(_))));
    assert_eq!(
        std::fs::read_to_string(seen).unwrap(),
        "a ghp value/42 b|--key=ghp value/42"
    );
    assert_eq!(
        it.scrubber.borrow().scrub_str("got ghp value/42"),
        "got [REDACTED]"
    );
}

#[tokio::test]
async fn an_unset_secret_sends_nothing_and_is_named() {
    let it = Fixture::new();
    let (upstream, seen) = it.stdio();

    let connected = upstream.connect(&server(), &it.vault, &it.scrubber).await;

    let expected = "failed to connect to upstream server notes: secret notes_key is not set; \
                    run toolweir secret set notes_key";
    assert_eq!(
        connected.err(),
        Some(SendError::NotSent(expected.to_owned()))
    );
    assert!(!seen.exists());
}

#[tokio::test]
async fn an_http_server_gets_the_value_in_a_header_and_its_query() {
    let it = Fixture::new();
    it.set(VALUE);
    let fake = FakeHttp::start(it.dir.path(), "open");
    let upstream = upstream(&format!(
        "transport = \"http\"\nurl = \"{}/mcp?key=${{secret:notes_key}}\"\n\
         headers = {{ Authorization = \"Bearer ${{secret:notes_key}}\" }}",
        fake.url
    ));
    let target = Target::Tool {
        server: server(),
        tool: ToolName::parse("note").unwrap(),
    };
    let args = json!({ "text": "a" }).as_object().unwrap().clone();

    let connected = upstream.connect(&server(), &it.vault, &it.scrubber).await;
    connected.unwrap().call(&target, &args).await.unwrap();

    let log = std::fs::read_to_string(it.dir.path().join("requests.jsonl")).unwrap();
    let call = log.lines().find(|line| line.contains("tools/call"));
    let call: Value = serde_json::from_str(call.unwrap()).unwrap();
    assert_eq!(
        (&call["auth"], &call["query"]),
        (
            &json!("Bearer ghp value/42"),
            &json!("key=ghp%20value%2F42")
        )
    );
}

#[tokio::test]
async fn what_a_request_reaches_changes_with_the_value() {
    let it = Fixture::new();
    let (upstream, _) = it.stdio();
    let identity = || upstream.identity(&server(), &it.vault, None);

    let unset = identity();
    it.set(VALUE);
    let (first, same) = (identity(), identity());
    it.set("another-value");
    let changed = identity();

    assert!(unset.is_none() && first.is_some());
    assert_eq!((first == same, first == changed), (true, false));
}

#[test]
fn credentials_are_known_without_a_connection() {
    let it = Fixture::new();
    let upstream = upstream(
        "transport = \"http\"\nurl = \"http://127.0.0.1:1/mcp?a=lit-1&b=${secret:notes_key}\"\n\
         headers = { X-One = \"Bearer lit-2\", X-Two = \"id ${secret:notes_key}\" }",
    );
    let credentials = || {
        let known = it.vault.known_values(&upstream.secret_names()).unwrap();
        upstream.credentials(&it.vault, &known).unwrap()
    };

    let unset = credentials();
    it.set(VALUE);
    let set = credentials();

    // Of each header its last word too, of each query value how it is written in the URL,
    // with `+` for a space, and decoded.
    assert_eq!(
        (unset, set),
        (
            ["lit-2", "Bearer lit-2", "lit-1", "lit-1", "lit-1"]
                .map(str::to_owned)
                .to_vec(),
            [
                "lit-2",
                "Bearer lit-2",
                "value/42",
                "id ghp value/42",
                "lit-1",
                "lit-1",
                "lit-1",
                "ghp%20value%2F42",
                "ghp+value/42",
                "ghp value/42",
            ]
            .map(str::to_owned)
            .to_vec()
        )
    );
}
