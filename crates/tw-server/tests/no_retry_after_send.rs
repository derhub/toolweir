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
fn spawn_failure_is_not_sent() {
    let home = Home::command(
        "/nonexistent/tw-fake-server",
        "max_retries = 3\nretry_backoff_ms = 1\n",
    );

    let out = home.tw(&["call", "fake.write_once", WRITE_ARGS, "--approve"]);
    let run = field(&out, "run");

    // One Intended and one Completed(NotSent) per connect attempt, all with one call id.
    assert_eq!(
        (
            out.status.code(),
            stdout(&out).lines().next().unwrap().split(' ').next(),
            home.intents_and_not_sent(&run),
            home.calls(&run)
        ),
        (
            Some(1),
            Some("not_sent"),
            (4, 4),
            vec!["target=fake.write_once class=write state=not_sent".to_owned()]
        )
    );
}
