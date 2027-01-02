//! Calls to a server that wants a login the user has not made, or has made as someone else.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "../../tw-upstream/tests/fixtures/mod.rs"]
mod fixtures;

use std::sync::Arc;

use common::{Fixture, NeverAsked, call, events, sandbox};
use fixtures::{FakeHttp, browse};
use serde_json::{Value, json};
use tw_gateway::{
    ApprovalRequest, Approver, CallRequest, Delivered, Gateway, NEEDS_AUTH_RULE, Rollback,
    RollbackRequest, ServersFile, Standing,
};
use tw_model::{RunId, SchemaHash, SecretName, ServerName, Target, ToolName, Waiting};
use tw_policy::Manifest;
use tw_sandbox::End;
use tw_secrets::{Keyring, SecretsFile, Vault};

const NOTE_ONCE: &str = r#"
    const { content } = await tw.call("notes.note", { text: "a" });
    return content[0].text;
"#;

const PAY_ONCE: &str = r#"
    const { content } = await tw.call("notes.note", { text: { $secret: "pay" } });
    return content[0].text;
"#;

const KEY_IN_TEXT: &str = "upstream_key = { arg = \"/text\", window_hours = 24 }\n";
const MAY_PAY: &str = "secrets = [\"pay\"]\n";
const PAY_BACK: &str = "secrets = [\"pay\"]\n\
    compensate = { tool = \"note\", args = { text = { \"$secret\" = \"pay\" } } }\n";
const OWN_HEADER: &str = "headers = { Authorization = \"Bearer header-token\" }\n";

/// Agrees to every call, and from then on the server refuses to list its tools.
struct AgreesThenUnlists(std::path::PathBuf);

impl Approver for AgreesThenUnlists {
    fn approve(&self, _: &ApprovalRequest<'_>) -> bool {
        std::fs::write(self.0.join("mode"), "no-list expires=0").unwrap();
        true
    }
}

/// The server `notes`, reached with a mock keychain that every gateway of a test shares.
struct Notes {
    fake: FakeHttp,
    fx: Fixture,
    keys: Arc<keyring_core::CredentialStore>,
    dir: tempfile::TempDir,
}

fn server() -> ServerName {
    ServerName::parse("notes").unwrap()
}

impl Notes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self {
            fake: FakeHttp::start(dir.path(), ""),
            fx: Fixture::at(dir.path()),
            keys: keyring_core::mock::Store::new().unwrap(),
            dir,
        }
    }

    fn servers(&self) -> String {
        format!(
            "[servers.notes]\ntransport = \"http\"\nurl = \"{}/mcp\"\ncall_timeout_ms = 10000\n",
            self.fake.url
        )
    }

    /// Sends `note` without asking.
    fn gateway(&self) -> Gateway {
        self.gateway_with("")
    }

    /// [`Self::gateway`] with `more` policy keys for `note`.
    fn gateway_with(&self, more: &str) -> Gateway {
        self.gateway_of(("allow", more), "", NeverAsked)
    }

    /// A gateway with this decision and `more` policy keys for `note`, and `more_server` keys
    /// for its server.
    fn gateway_of(
        &self,
        (decision, more): (&str, &str),
        more_server: &str,
        approver: impl Approver + 'static,
    ) -> Gateway {
        let schema = json!({"type": "object", "properties": {"text": {"type": "string"}}});
        let schema = SchemaHash::of_tool(None, &schema);
        let policy = format!(
            "[server.notes.tool.note]\nclass = \"write\"\ndecision = \"{decision}\"\n\
             schema = \"{schema}\"\n{more}"
        );
        let keys = Keyring::new(self.keys.clone());
        let servers = self.servers() + more_server;
        self.fx
            .gateway_keyed(&[], &policy, &servers, approver, keys)
    }

    fn vault(&self) -> Vault {
        Vault::new(
            Box::new(Keyring::new(self.keys.clone())),
            self.dir.path().join("keys.lock"),
            SecretsFile::default(),
        )
    }

    /// Stores the secret `pay`.
    fn keep_secret(&self) {
        let pay = SecretName::parse("pay").unwrap();
        self.vault().set_secret(&pay, "pay-secret-value").unwrap();
    }

    async fn login(&self) {
        let vault = self.vault();
        let servers = ServersFile::parse(&self.servers()).unwrap();
        let mut browser = None;
        tw_gateway::login(servers, &server(), &vault, |url| {
            browser = Some(browse(url));
        })
        .await
        .unwrap();
        browser.unwrap().wait().unwrap();
    }

    /// Makes one write with a key whose answer is lost.
    async fn lose_answer(&self, gateway: Gateway) {
        let run = gateway.start_run(None, &Value::Null).unwrap();
        let lost = gateway.invoke(&run, note(None)).await.unwrap();
        assert!(matches!(lost, Delivered::Unknown { .. }), "{lost:?}");
        gateway.release(&run).unwrap();
    }
}

/// Whether the lost write is settled now.
async fn settles(gateway: Gateway) -> bool {
    let mut settled = false;
    gateway
        .settle_unknowns(None, |_| settled = true)
        .await
        .unwrap();
    settled
}

async fn roll_back(gateway: &Gateway, run: &RunId) -> Result<Rollback, String> {
    let request = RollbackRequest {
        run,
        retry: &[],
        skip: &[],
        compensated: &[],
    };
    let done = gateway.rollback(&request).await;
    done.map_err(|err| err.to_string())
}

fn waits_for_login() -> Waiting {
    Waiting::Auth {
        call: call("c-1"),
        server: server(),
        login: None,
    }
}

fn note(text: Option<&str>) -> CallRequest {
    let args = text.map_or_else(|| json!({}), |text| json!({ "text": text }));
    let Value::Object(args) = args else {
        unreachable!();
    };
    CallRequest {
        target: Target::Tool {
            server: server(),
            tool: ToolName::parse("note").unwrap(),
        },
        args,
        label: None,
    }
}

#[tokio::test]
async fn a_script_waits_for_the_login_and_then_sends_its_write_once() {
    let notes = Notes::new();
    let gateway = notes.gateway();

    let first = sandbox()
        .execute(
            &gateway,
            r#"
            const { content } = await tw.call("notes.note", { text: "a" });
            await tw.call("notes.note", { text: "b" });
            return content[0].text;
        "#,
        )
        .await
        .unwrap();
    let too_early = sandbox().resume(&gateway, &first.run).await.unwrap();
    let before = (gateway.standing(&first.run).unwrap(), notes.fake.calls());
    notes.login().await;
    let after = gateway.standing(&first.run).unwrap();
    let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();

    assert_eq!(
        (first.end, too_early.end, before, after),
        (
            End::Suspended(waits_for_login()),
            End::Suspended(waits_for_login()),
            (Standing::Waits(waits_for_login()), vec![]),
            Standing::Ready,
        )
    );
    let bearer = || Some("Bearer access-token-1".to_owned());
    assert_eq!(
        (resumed.end, notes.fake.calls()),
        (
            End::Completed(json!("a as [REDACTED] None")),
            vec![bearer(), bearer()]
        )
    );
}

#[tokio::test]
async fn a_login_the_provider_no_longer_accepts_is_waited_for_again() {
    let notes = Notes::new();
    notes.login().await;
    notes.fake.set_mode("revoked refresh=400");
    let gateway = notes.gateway();

    let first = sandbox().execute(&gateway, NOTE_ONCE).await.unwrap();
    let End::Suspended(waiting @ Waiting::Auth { login: Some(_), .. }) = first.end else {
        panic!("{:?}", first.end);
    };
    let before = gateway.standing(&first.run).unwrap();
    notes.fake.set_mode("");
    notes.login().await;
    let after = gateway.standing(&first.run).unwrap();
    let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();

    assert_eq!(
        (before, after, resumed.end, notes.fake.calls()),
        (
            Standing::Waits(waiting),
            Standing::Ready,
            End::Completed(json!("a as [REDACTED] None")),
            vec![Some("Bearer access-token-2".to_owned())],
        )
    );
}

/// Policy allows a secret only for the schema it pins, which nobody knows before the login.
#[tokio::test]
async fn a_call_with_a_secret_waits_for_the_login() {
    let notes = Notes::new();
    notes.keep_secret();
    let gateway = notes.gateway_with(MAY_PAY);

    let first = sandbox().execute(&gateway, PAY_ONCE).await.unwrap();
    notes.login().await;
    let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();

    assert_eq!(
        (first.end, resumed.end, notes.fake.calls().len()),
        (
            End::Suspended(waits_for_login()),
            End::Completed(json!("[REDACTED] as [REDACTED] None")),
            1,
        )
    );
}

#[tokio::test]
async fn a_secret_policy_does_not_allow_is_refused_after_the_login() {
    let notes = Notes::new();
    notes.keep_secret();
    let gateway = notes.gateway();

    let first = sandbox().execute(&gateway, PAY_ONCE).await.unwrap();
    notes.login().await;
    let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();

    assert_eq!(first.end, End::Suspended(waits_for_login()));
    let End::Failed(message) = resumed.end else {
        panic!("{:?}", resumed.end);
    };
    assert!(message.contains("secret:not_allowed"), "{message}");
    assert_eq!(notes.fake.calls().len(), 0);
}

#[tokio::test]
async fn a_reviewed_script_with_a_secret_keeps_its_grant_over_the_login() {
    let notes = Notes::new();
    notes.keep_secret();
    notes.login().await;
    let gateway = notes.gateway_of(("approve", MAY_PAY), "", NeverAsked);
    let manifest = "name = \"remind\"\ndescription = \"d\"\nfile = \"remind.js\"\n\
                    [[grant]]\ntool = \"notes.note\"\nask = \"once\"\n";
    let manifest = Manifest::parse(manifest).unwrap();
    let review = gateway.draft_review(&manifest, PAY_ONCE).await.unwrap();
    gateway.record_review(&review, PAY_ONCE).unwrap();
    notes.fake.set_mode("revoked refresh=400");

    let first = sandbox()
        .execute(&gateway, r#"return await tw.run("remind");"#)
        .await
        .unwrap();
    notes.fake.set_mode("");
    notes.login().await;
    let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();

    assert!(
        matches!(first.end, End::Suspended(Waiting::Auth { .. })),
        "{:?}",
        first.end
    );
    assert_eq!(
        (resumed.end, notes.fake.calls().len()),
        (End::Completed(json!("[REDACTED] as [REDACTED] None")), 1)
    );
}

#[tokio::test]
async fn a_rollback_whose_compensator_carries_a_secret_names_the_missing_login() {
    let notes = Notes::new();
    notes.keep_secret();
    notes.login().await;
    let gateway = notes.gateway_with(PAY_BACK);
    let done = sandbox().execute(&gateway, NOTE_ONCE).await.unwrap();
    notes.fake.set_mode("revoked refresh=400");

    let too_early = roll_back(&gateway, &done.run).await;
    notes.fake.set_mode("");
    notes.login().await;
    let after = roll_back(&gateway, &done.run).await.unwrap();

    assert_eq!(
        too_early.unwrap_err(),
        format!(
            "run {} cannot be rolled back: say what to do with c-1 (notes.note): its compensator \
             would be refused (upstream:needs_auth); use --retry, --skip, or --compensated",
            done.run
        )
    );
    assert_eq!(
        (after.compensated, after.stuck, notes.fake.calls().len()),
        (vec![call("c-1")], None, 2)
    );
}

/// `toolweir oauth login` refuses a server with such a header, so no login would ever come.
#[tokio::test]
async fn a_header_set_instead_of_the_login_ends_the_wait() {
    for logged_in in [false, true] {
        let notes = Notes::new();
        if logged_in {
            notes.login().await;
            notes.fake.set_mode("revoked refresh=400");
        }
        let first = sandbox()
            .execute(&notes.gateway(), NOTE_ONCE)
            .await
            .unwrap();
        notes.fake.set_mode("open");
        let gateway = notes.gateway_of(("allow", ""), OWN_HEADER, NeverAsked);
        let standing = gateway.standing(&first.run).unwrap();
        let resumed = sandbox().resume(&gateway, &first.run).await.unwrap();

        assert!(
            matches!(first.end, End::Suspended(Waiting::Auth { .. })),
            "{:?}",
            first.end
        );
        assert_eq!(
            (standing, resumed.end, notes.fake.calls()),
            (
                Standing::Ready,
                End::Completed(json!("a as [REDACTED] None")),
                vec![Some("Bearer header-token".to_owned())],
            )
        );
    }
}

/// Only a script can be resumed after the login; the user makes any other call again.
#[tokio::test]
async fn a_call_outside_a_script_is_denied() {
    let notes = Notes::new();
    let gateway = notes.gateway();
    let run = gateway.start_run(None, &Value::Null).unwrap();

    let answer = gateway.invoke(&run, note(Some("a"))).await.unwrap();

    let Delivered::Denied { call: id, rule } = answer else {
        panic!("{answer:?}");
    };
    assert_eq!((id, rule.as_str()), (call("c-1"), NEEDS_AUTH_RULE));
    assert_eq!(events(&gateway, &run.run), ["started", "denied c-1"]);
}

#[tokio::test]
async fn a_call_with_a_secret_outside_a_script_is_denied_for_the_login() {
    let notes = Notes::new();
    notes.keep_secret();
    let gateway = notes.gateway_with(MAY_PAY);
    let run = gateway.start_run(None, &Value::Null).unwrap();
    let mut request = note(None);
    let pay = json!({ "$secret": "pay" });
    request.args.insert("text".to_owned(), pay);

    let answer = gateway.invoke(&run, request).await.unwrap();

    let Delivered::Denied { rule, .. } = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(rule.as_str(), NEEDS_AUTH_RULE);
}

/// Loses the answer to a write that carries a key, then sees whether it is sent again.
async fn resent_after(change: impl AsyncFnOnce(&Notes)) -> (bool, usize) {
    let notes = Notes::new();
    notes.login().await;
    notes.fake.set_mode("call=500");
    notes.lose_answer(notes.gateway_with(KEY_IN_TEXT)).await;
    notes.fake.set_mode("");
    change(&notes).await;

    let settled = settles(notes.gateway_with(KEY_IN_TEXT)).await;
    (settled, notes.fake.calls().len())
}

/// Another account may never have seen the key, so the write could be applied twice.
#[tokio::test]
async fn a_write_is_not_sent_again_by_its_key_with_another_login() {
    assert_eq!(resent_after(async |_| ()).await, (true, 2));
    assert_eq!(resent_after(Notes::login).await, (false, 1));
}

/// Its own `authorization` header is used in place of the login, so the login says nothing
/// about where the write went; the header does.
#[tokio::test]
async fn a_write_is_sent_again_by_its_key_with_the_same_header_whatever_login_is_stored() {
    let other = OWN_HEADER.replace("header-token", "other-token");
    for (header, expected) in [
        (OWN_HEADER, (true, 2)),
        (other.as_str(), (false, 1)),
        ("", (false, 1)),
    ] {
        let notes = Notes::new();
        notes.login().await;
        notes.fake.set_mode("open call=500");
        let gateway = |header| notes.gateway_of(("allow", KEY_IN_TEXT), header, NeverAsked);
        notes.lose_answer(gateway(OWN_HEADER)).await;
        notes.fake.set_mode("open");

        let settled = settles(gateway(header)).await;
        let again = settles(gateway(header)).await;

        assert_eq!(
            ((settled, notes.fake.calls().len()), again),
            (expected, false),
            "{header}"
        );
    }
}

/// A listing refused for want of a login is no failure of the server.
#[tokio::test]
async fn a_listing_that_needs_a_login_does_not_hold_back_the_resend_after_it() {
    let notes = Notes::new();
    notes.login().await;
    notes.fake.set_mode("call=500");
    notes.lose_answer(notes.gateway_with(KEY_IN_TEXT)).await;
    notes.fake.set_mode("no-list");
    let before = settles(notes.gateway_with(KEY_IN_TEXT)).await;
    notes.fake.set_mode("");
    let after = settles(notes.gateway_with(KEY_IN_TEXT)).await;

    assert_eq!((before, after, notes.fake.calls().len()), (false, true, 2));
}

#[tokio::test]
async fn a_login_found_missing_at_the_send_does_not_open_the_breaker() {
    let breaker = "circuit_breaker_threshold = 1\n";
    let notes = Notes::new();
    // Its connection is stale at once, so every send makes another.
    notes.fake.set_mode("expires=0");
    notes.login().await;
    let asking = AgreesThenUnlists(notes.dir.path().to_owned());
    let gateway = notes.gateway_of(("approve", ""), breaker, asking);
    let run = gateway.start_run(None, &Value::Null).unwrap();
    let refused = gateway.invoke(&run, note(Some("a"))).await.unwrap();
    notes.fake.set_mode("");
    let gateway = notes.gateway_of(("allow", ""), breaker, NeverAsked);
    let run = gateway.start_run(None, &Value::Null).unwrap();
    let sent = gateway.invoke(&run, note(Some("b"))).await.unwrap();

    assert!(matches!(sent, Delivered::Ok { .. }), "{sent:?}");
    assert_eq!(
        refused,
        Delivered::NotSent {
            call: call("c-1"),
            reason: "upstream server notes needs a login; run toolweir oauth login notes"
                .to_owned(),
        }
    );
    assert_eq!(notes.fake.calls().len(), 1);
}

#[tokio::test]
async fn a_review_needs_the_login_of_the_servers_it_names() {
    let notes = Notes::new();
    let gateway = notes.gateway();
    let manifest = "name = \"remind\"\ndescription = \"d\"\nfile = \"remind.js\"\n\
                    [[grant]]\ntool = \"notes.note\"\n";
    let manifest = Manifest::parse(manifest).unwrap();

    let refused = gateway.draft_review(&manifest, NOTE_ONCE).await;

    assert_eq!(
        refused.unwrap_err().to_string(),
        "remind cannot be reviewed: notes needs a login; run toolweir oauth login notes"
    );
}

#[tokio::test]
async fn the_catalog_names_the_missing_login_and_shows_no_token() {
    let notes = Notes::new();
    let without = notes.gateway().catalog().await;
    notes.login().await;
    let with = notes.gateway().catalog().await;

    assert_eq!(without.tools.len(), 0);
    assert_eq!(
        without.unavailable,
        [(
            server(),
            "upstream server notes needs a login; run toolweir oauth login notes".to_owned()
        )]
    );
    let described: Vec<_> = with
        .tools
        .iter()
        .map(|tool| (tool.tool.as_str(), tool.description.as_deref()))
        .collect();
    assert_eq!(
        described,
        [("whoami", Some("answers [REDACTED]")), ("note", None)]
    );
}
