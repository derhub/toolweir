#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Command;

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
            format!("toolweir: run {run} call {call}: no unknown record to move to done\n")
        )
    );
}

#[test]
fn call_blocked_by_an_unknown_one_says_how_to_settle_that() {
    let home = Home::fake("call_timeout_ms = 500\n");
    let args = [
        "call",
        "fake.slow",
        WRITE_ARGS,
        "--approve",
        "--step",
        "pay",
    ];
    let first = home.tw(&args);
    let (run, call) = (field(&first, "run"), field(&first, "call"));

    let blocked = home.tw(&args);
    home.tw(&["resolve", &run, &call, "done"]);
    let settled = home.tw(&args);

    let hint = format!(
        "That call may have been applied. Check it, then run: toolweir resolve {run} {call} done|not-done"
    );
    assert_eq!(
        [&blocked, &settled].map(|out| (
            out.status.code(),
            stdout(out).contains(&format!(" holder_run={run} holder_call={call}")),
            stderr(out).contains(&hint)
        )),
        [(Some(1), true, true), (Some(1), true, false)],
        "{}",
        stderr(&blocked)
    );
}

#[test]
fn resolve_result_is_what_the_script_receives() {
    let home = Home::fake("");
    home.decide(&[("die_after_read", "allow")]);
    let mut mcp = home.mcp(&[], &[]).initialize();
    let report = mcp.execute(r#"return (await tw.call("fake.die_after_read")).id;"#);
    let run = report["run"].as_str().unwrap().to_owned();
    drop(mcp);

    let wrong = home.tw(&["resolve", &run, "c-1", "not-done", "--result", "{}"]);
    let invalid = home.tw(&["resolve", &run, "c-1", "done", "--result", "{"]);
    let resolved = home.tw(&[
        "resolve",
        &run,
        "c-1",
        "done",
        "--result",
        r#"{"id":"pay-7"}"#,
    ]);

    assert_eq!(
        (stderr(&wrong), wrong.status.code(), invalid.status.code()),
        (
            "toolweir: --result goes with done; a call that was not done has no result\n"
                .to_owned(),
            Some(1),
            Some(1)
        )
    );
    assert_eq!(
        stdout(&resolved),
        format!("resolved run={run} call=c-1\ncompleted run={run}\n\"pay-7\"\n"),
        "{}",
        stderr(&resolved)
    );
}

#[test]
fn keyed_write_is_settled_by_the_next_command() {
    let home = Home::fake_env(r#"APPLIED = "{dir}/applied""#, "");
    home.allow_keyed_write();
    let lost = home.tw(&["call", "fake.keyed_write", "{}"]);
    let run = field(&lost, "run");

    let next = home.tw(&["runs", "list"]);

    assert_eq!(
        (lost.status.code(), stderr(&next), home.calls(&run)),
        (
            Some(3),
            format!("settled run={run} call=c-1 ok\n"),
            vec![
                "target=fake.keyed_write class=write state=done resolved_by=upstream_key_retry"
                    .to_owned()
            ]
        )
    );
}

#[test]
fn failed_resend_is_reported_once() {
    let home = Home::fake_env(r#"APPLIED = "{dir}/applied""#, "");
    home.allow_keyed_write();
    let lost = home.tw(&["call", "fake.keyed_write", r#"{"on_repeat": "die"}"#]);
    let run = field(&lost, "run");

    let next = home.tw(&["runs", "list"]);
    let after = home.tw(&["runs", "list"]);

    let told = format!(
        "resent run={run} call=c-1 unknown cause=transport_lost\n\
         The call was sent once more under its upstream key and is still unknown; it will \
         not be sent again. Check it, then run: toolweir resolve {run} c-1 done|not-done\n"
    );
    assert_eq!(
        (stderr(&next), stderr(&after), home.call_log().len()),
        (told, String::new(), 2)
    );
}

/// A new `toolweir call` of the same write asks about the lost send and leaves it unsettled, so
/// only the call the user made can be sent. The next command settles it, unless that call
/// sent the same content since.
#[test]
fn call_does_not_resend_a_lost_write_before_its_own() {
    let unsettled = "state=unknown cause=transport_lost";
    let settled = "state=done resolved_by=upstream_key_retry";
    let cases = [
        (
            &["--approve"][..],
            3,
            "Approved by --approve.",
            2,
            unsettled,
        ),
        (&[], 1, "Declined: stdin is not a terminal.", 1, settled),
    ];
    for (flags, code, answer, sends, later) in cases {
        let home = Home::fake_env(r#"APPLIED = "{dir}/applied""#, "");
        home.allow_keyed_write();
        let lost = home.tw(&["call", "fake.keyed_write", "{}"]);
        let run = field(&lost, "run");

        let again = home.tw(&[&["call", "fake.keyed_write", "{}"], flags].concat());

        let told = stderr(&again);
        let sent = home.call_log().len();
        // `toolweir runs show`, which settles first.
        let shown = home.calls(&run);
        assert_eq!(
            (
                again.status.code(),
                told.contains(&format!("Already sent: run {run} call c-1 at ")),
                told.contains(answer),
                told.contains("settled run="),
                sent,
                shown,
            ),
            (
                Some(code),
                true,
                true,
                false,
                sends,
                vec![format!("target=fake.keyed_write class=write {later}")]
            ),
            "{flags:?}: {told}"
        );
    }
}

/// The second run waits because the first may have sent the same write already.
#[test]
fn deciding_about_a_repeat_does_not_resend_the_first_send() {
    let decided = [
        (&["approve", "--yes"][..], "completed", 2),
        (&["deny"], "failed", 1),
    ];
    for (command, state, sends) in decided {
        let home = Home::fake_env(r#"UNDO = "{dir}/undo""#, "");
        home.decide(&[("undo_thing", "allow")]);
        home.resend_by_key("undo_thing");
        home.undo_fails("thing-1 die");
        let mut mcp = home.mcp(&[], &[]).initialize();
        let code = r#"await tw.call("fake.undo_thing", { id: "thing-1" });"#;
        mcp.execute(code);
        let waiting = mcp.execute(code)["run"].as_str().unwrap().to_owned();
        drop(mcp);
        home.undo_fails("");

        let out = home.tw(&[command, &[&waiting, "c-1"]].concat());

        assert_eq!(
            (
                stdout(&out).lines().next().map(ToOwned::to_owned),
                home.call_log().len(),
            ),
            (Some(format!("{state} run={waiting}")), sends),
            "{command:?}: {}",
            stderr(&out)
        );
    }
}

/// The approval was given while the first send was lost. It has been sent again since, so the
/// user has to agree to one more.
#[test]
fn approval_does_not_outlive_the_resend_of_the_write_it_repeats() {
    for settle_first in [&["runs", "list"][..], &[]] {
        let home = Home::fake_env(r#"UNDO = "{dir}/undo""#, "");
        home.decide(&[("undo_thing", "allow")]);
        home.resend_by_key("undo_thing");
        home.undo_fails("thing-1 die");
        let mut mcp = home.mcp(&[], &[]).initialize();
        let code = r#"await tw.call("fake.undo_thing", { id: "thing-1" });"#;
        mcp.execute(code);
        let waiting = mcp.execute(code)["run"].as_str().unwrap().to_owned();
        drop(mcp);
        home.undo_fails("");
        // `approve` logs the decision and then fails before it can go on with the run.
        let db = rusqlite::Connection::open(home.path().join("tw.db")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON events WHEN NEW.body LIKE '%resumed%'
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .unwrap();
        let cut_off = home.tw(&["approve", &waiting, "c-1", "--yes"]);
        db.execute_batch("DROP TRIGGER fail").unwrap();
        if !settle_first.is_empty() {
            home.tw(settle_first);
        }

        let resumed = home.tw(&["resume", &waiting]);

        assert_eq!(
            (
                cut_off.status.code(),
                stdout(&resumed),
                home.call_log().len()
            ),
            (
                Some(1),
                format!("awaiting_approval run={waiting} call=c-1\n"),
                2
            ),
            "{}",
            stderr(&resumed)
        );
    }
}

/// Sends of `keyed_write` after a `toolweir` start that `change` sets apart from the one that
/// lost the write.
fn sends_after(change: impl FnOnce(&Home, &mut Command)) -> usize {
    let home = Home::fake_env(r#"APPLIED = "{dir}/applied""#, "");
    home.allow_keyed_write();
    let _ = home.tw(&["call", "fake.keyed_write", "{}"]);
    let mut next = home.command_for(&["runs", "list"]);
    change(&home, &mut next);
    assert!(next.output().unwrap().status.success());
    home.call_log().len()
}

#[test]
fn keyed_write_is_not_resent_from_another_environment_or_directory() {
    let sends = [
        sends_after(|_, _| {}),
        sends_after(|_, next| {
            next.env("PAY_ACCOUNT", "two");
        }),
        sends_after(|home, next| {
            next.current_dir(home.path());
        }),
        sends_after(|_, next| {
            for name in [
                "PWD",
                "OLDPWD",
                "SHLVL",
                "_",
                "TW_HTTP_TOKEN",
                "TOOLWEIR_HTTP_TOKEN",
            ] {
                next.env(name, "7");
            }
        }),
    ];

    assert_eq!(sends, [2, 1, 1, 2]);
}
