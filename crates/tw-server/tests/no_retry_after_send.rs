#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

const RETRYING: &str = "max_retries = 3\nretry_backoff_ms = 1\ncall_timeout_ms = 500\n";

#[test]
fn timeout_is_unknown_not_retried() {
    let home = Home::fake(RETRYING);

    let out = home.tw(&["call", "fake.slow", WRITE_ARGS, "--approve"]);
    let run = field(&out, "run");

    assert_eq!(
        (
            out.status.code(),
            field(&out, "cause"),
            home.call_log(),
            home.calls(&run)
        ),
        (
            Some(3),
            "timeout".to_owned(),
            vec![r#"slow {"n": 1}"#.to_owned()],
            vec!["target=fake.slow class=write state=unknown cause=timeout".to_owned()]
        )
    );
}

#[test]
fn transport_loss_is_unknown_not_retried() {
    let home = Home::fake(RETRYING);

    let out = home.tw(&["call", "fake.die_after_read", WRITE_ARGS, "--approve"]);
    let run = field(&out, "run");

    assert_eq!(
        (out.status.code(), home.call_log(), home.calls(&run)),
        (
            Some(3),
            vec![r#"die_after_read {"n": 1}"#.to_owned()],
            vec![
                "target=fake.die_after_read class=write state=unknown cause=transport_lost"
                    .to_owned()
            ]
        )
    );
}

#[test]
fn unlisted_server_is_refused_before_approval() {
    let home = Home::command("/nonexistent/tw-fake-server", "max_retries = 3\n");

    let out = home.tw(&["call", "fake.write_once", WRITE_ARGS, "--approve"]);
    let run = field(&out, "run");

    assert_eq!(
        (
            out.status.code(),
            field(&out, "rule"),
            home.intents_and_not_sent(&run),
            stderr(&out).contains("Approve toolweir upstream call")
        ),
        (Some(1), "upstream:unlisted".to_owned(), (0, 0), false)
    );
}

#[test]
fn tool_changed_after_reconnect_is_not_sent() {
    // The first spawn lists the decided schema and exits; every reconnect lists a
    // changed description, so no attempt may send.
    let home = Home::fake_env(
        r#"CHANGE_MARKER = "{dir}/changed""#,
        "max_retries = 3\nretry_backoff_ms = 1\n",
    );
    let schema = tw_model::SchemaHash::of_tool(
        Some("read_thing"),
        &serde_json::json!({"type": "object", "properties": {}}),
    );
    std::fs::write(
        home.path().join("policy.toml"),
        format!(
            "[server.fake.tool.read_thing]\nclass = \"read\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
        ),
    )
    .unwrap();

    let out = home.tw(&["call", "fake.read_thing", WRITE_ARGS]);
    let run = field(&out, "run");

    assert_eq!(
        (
            out.status.code(),
            home.call_log(),
            home.calls(&run),
            stderr(&out).contains("changed since it was classified; nothing was sent")
        ),
        (
            Some(1),
            Vec::<String>::new(),
            vec!["target=fake.read_thing class=read state=not_sent".to_owned()],
            true
        )
    );
}

#[test]
fn closed_connection_with_failed_reconnect_is_not_sent() {
    // The first spawn lists the tool and exits before the call; every respawn exits
    // before the handshake, so no attempt after the first can connect. The first send
    // may meet the dead pipe before the client notices the exit (`Unknown`, which a
    // Read retries) or after (`NotSent`); either way the call ends `NotSent` after
    // `1 + max_retries` attempts and the server never reads a request.
    let home = Home::fake_env(
        r#"CHANGE_MARKER = "{dir}/changed", RESPAWN_FAILS = "1""#,
        "max_retries = 3\nretry_backoff_ms = 1\n",
    );
    let schema = tw_model::SchemaHash::of_tool(
        Some("read_thing"),
        &serde_json::json!({"type": "object", "properties": {}}),
    );
    std::fs::write(
        home.path().join("policy.toml"),
        format!(
            "[server.fake.tool.read_thing]\nclass = \"read\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
        ),
    )
    .unwrap();

    let out = home.tw(&["call", "fake.read_thing", WRITE_ARGS]);
    let run = field(&out, "run");

    assert_eq!(
        (
            out.status.code(),
            stdout(&out).lines().next().unwrap().split(' ').next(),
            home.intents_and_not_sent(&run).0,
            home.call_log(),
            home.calls(&run)
        ),
        (
            Some(1),
            Some("not_sent"),
            4,
            Vec::<String>::new(),
            vec!["target=fake.read_thing class=read state=not_sent".to_owned()]
        )
    );
}

#[test]
fn upstream_stderr_is_not_shown() {
    let home = Home::fake_env(r#"STDERR_NOISE = "FAKE-PROMPT\u001b[2J""#, "");

    let out = home.tw(&["call", "fake.write_once", WRITE_ARGS, "--approve"]);
    let shown = stderr(&out);

    assert_eq!(
        (
            out.status.code(),
            shown.contains("FAKE-PROMPT"),
            shown.contains('\u{1b}')
        ),
        (Some(0), false, false)
    );
}
