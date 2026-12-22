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
