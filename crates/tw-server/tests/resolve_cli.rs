#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

#[test]
fn resolve_clears_unknown() {
    let home = Home::fake("call_timeout_ms = 500\n");
    let out = home.tw(&["call", "fake.slow", WRITE_ARGS, "--approve"]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let (run, call) = (field(&out, "run"), field(&out, "call"));

    let resolved = home.tw(&["resolve", &run, &call, "done"]);
    let calls = home.calls(&run);
    let again = home.tw(&["resolve", &run, &call, "done"]);

    assert_eq!(
        (
            resolved.status.code(),
            calls,
            again.status.code(),
            stderr(&again)
        ),
        (
            Some(0),
            vec!["target=fake.slow class=write state=done resolved_by=user".to_owned()],
            Some(1),
            format!("tw: run {run} call {call}: no unknown record to move to done\n")
        )
    );
}
