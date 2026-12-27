#![cfg(feature = "failpoints")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

const WRITE: [&str; 4] = ["call", "fake.write_once", WRITE_ARGS, "--approve"];
const UNKNOWN_CRASH: &str = "target=fake.write_once class=write state=unknown cause=crash";

#[test]
fn crash_between_intent_and_send() {
    let home = Home::fake("");

    let out = home.tw_failing_at("after_intent_commit", &WRITE);
    let run = home.only_run();

    assert_eq!(
        (out.status.code(), home.calls(&run), home.call_log()),
        (None, vec![UNKNOWN_CRASH.to_owned()], Vec::<String>::new())
    );
}

#[test]
fn crash_after_send_before_completion() {
    let home = Home::fake("");

    let out = home.tw_failing_at("after_send", &WRITE);
    let log_at_crash = home.call_log();
    let run = home.only_run();
    let calls = home.calls(&run);

    let one_send = vec![r#"write_once {"n": 1}"#.to_owned()];
    assert_eq!(
        (out.status.code(), log_at_crash, calls, home.call_log()),
        (
            None,
            one_send.clone(),
            vec![UNKNOWN_CRASH.to_owned()],
            one_send
        )
    );
}

#[test]
fn crash_after_response_before_commit() {
    let home = Home::fake("");

    let out = home.tw_failing_at("after_response_before_commit", &WRITE);
    let run = home.only_run();

    assert_eq!(
        (out.status.code(), stdout(&out), home.calls(&run)),
        (None, String::new(), vec![UNKNOWN_CRASH.to_owned()])
    );
}

/// A script must not act on a result the log does not hold: its next line would run
/// again after a resume, with an outcome it may not get twice.
#[test]
fn result_after_commit() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let mut mcp = home
        .mcp(&[], &[("TW_FAILPOINT", "after_response_before_commit")])
        .initialize();
    let code = r#"await tw.call("fake.write_once", { n: 1 }); console.log("got the result");"#;

    let answer = mcp.call("execute", serde_json::json!({ "code": code }));
    let printed = mcp.finish();
    let run = home.only_run();

    assert_eq!(
        (
            answer,
            printed.contains("script:"),
            home.calls(&run),
            home.call_log()
        ),
        (
            None,
            false,
            vec![UNKNOWN_CRASH.to_owned()],
            vec![r#"write_once {"n": 1}"#.to_owned()]
        ),
        "{printed}"
    );
}

fn pin_read_thing(home: &Home, decision: &str) {
    let schema = tw_model::SchemaHash::of_tool(
        Some("read_thing"),
        &serde_json::json!({"type": "object", "properties": {}}),
    );
    let policy = format!(
        "[server.fake.tool.read_thing]\nclass = \"read\"\ndecision = \"{decision}\"\nschema = \"{schema}\"\n"
    );
    std::fs::write(home.path().join("policy.toml"), policy).unwrap();
}

const READ: [&str; 3] = ["call", "fake.read_thing", WRITE_ARGS];

#[test]
fn crashed_read_is_resent_when_still_allowed() {
    let home = Home::fake("");
    pin_read_thing(&home, "allow");

    let out = home.tw_failing_at("after_intent_commit", &READ);
    let run = home.only_run();

    assert_eq!(
        (out.status.code(), home.calls(&run), home.call_log()),
        (
            None,
            vec!["target=fake.read_thing class=read state=done".to_owned()],
            vec![r#"read_thing {"n": 1}"#.to_owned()]
        )
    );
}

#[test]
fn crashed_read_stays_unknown_when_policy_no_longer_allows_it() {
    let home = Home::fake("");
    pin_read_thing(&home, "allow");

    let out = home.tw_failing_at("after_intent_commit", &READ);
    pin_read_thing(&home, "approve");
    let run = home.only_run();

    assert_eq!(
        (out.status.code(), home.calls(&run), home.call_log()),
        (
            None,
            vec!["target=fake.read_thing class=read state=unknown cause=crash".to_owned()],
            Vec::<String>::new()
        )
    );
}

#[test]
fn bad_secret_does_not_block_settling_an_open_intent() {
    let home = Home::fake("");
    let schema = tw_model::SchemaHash::of_tool(
        Some("read_thing"),
        &serde_json::json!({"type": "object", "properties": {}}),
    );
    std::fs::write(
        home.path().join("policy.toml"),
        format!(
            "[server.fake.tool.read_thing]\nclass = \"read\"\ndecision = \"allow\"\nschema = \"{schema}\"\nsecrets = [\"github\"]\n"
        ),
    )
    .unwrap();
    home.tw_failing_at(
        "after_intent_commit",
        &["call", "fake.read_thing", WRITE_ARGS],
    );
    // A secret too short to scrub, written past `tw secret set`, which refuses it.
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    std::fs::write(
        home.keystore()
            .join(format!("{}.{}", hex("toolweir.tw.secret"), hex("github"))),
        "abc",
    )
    .unwrap();
    let run = home.only_run();

    let shown = home.tw(&["runs", "show", &run]);
    let call = stdout(&shown)
        .lines()
        .nth(1)
        .and_then(|line| line.split(' ').next())
        .and_then(|field| field.strip_prefix("call="))
        .unwrap_or_default()
        .to_owned();
    let resolved = home.tw(&["resolve", &run, &call, "done"]);

    assert_eq!(
        (
            shown.status.code(),
            resolved.status.code(),
            home.calls(&run),
            home.call_log()
        ),
        (
            Some(0),
            Some(0),
            vec!["target=fake.read_thing class=read state=done resolved_by=user".to_owned()],
            Vec::<String>::new()
        )
    );
}

#[test]
fn server_starts_when_nobody_reads_what_it_recovered() {
    let home = Home::fake("");
    home.tw_failing_at("after_send", &WRITE);

    let answer = home.mcp_unread(&[]).initialize().execute("return 1;");

    assert_eq!(answer["status"], "completed", "{answer}");
}

/// The resend may have been applied by then, so its crash leaves the write to the user.
#[test]
fn crash_during_a_keyed_resend_is_not_resent() {
    for (failpoint, sends) in [
        ("after_intent_commit", 1),
        ("after_send", 2),
        ("after_response_before_commit", 2),
    ] {
        // The server's own value hides that only the crashing process has the failpoint set.
        let env = r#"APPLIED = "{dir}/applied", TW_FAILPOINT = """#;
        let home = Home::fake_env(env, "");
        home.allow_keyed_write();
        let lost = home.tw(&["call", "fake.keyed_write", "{}"]);
        let run = field(&lost, "run");

        let crashed = home.tw_failing_at(failpoint, &["runs", "list"]);
        let calls = [home.calls(&run), home.calls(&run)];

        let unknown = "target=fake.keyed_write class=write state=unknown cause=crash";
        assert_eq!(
            (crashed.status.code(), calls, home.call_log().len()),
            (
                None,
                [vec![unknown.to_owned()], vec![unknown.to_owned()]],
                sends
            ),
            "{failpoint}"
        );
    }
}
