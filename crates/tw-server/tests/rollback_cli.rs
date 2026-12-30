#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

/// A home whose run made two things, each reversible by `undo_thing`.
fn two_things() -> (Home, String) {
    let home = Home::fake_env(r#"UNDO = "{dir}/undo""#, "");
    home.decide(&[("undo_thing", "allow"), ("make_thing", "allow")]);
    let path = home.path().join("policy.toml");
    let policy = std::fs::read_to_string(&path).unwrap();
    let undo = "compensate = { tool = \"undo_thing\", args = { id = \"$result/id\" } }\n";
    std::fs::write(&path, policy + undo).unwrap();
    let report = home.mcp(&[], &[]).initialize().execute(
        r#"for (const n of [1, 2]) await tw.call("fake.make_thing", { n }, { step: `t${n}` });"#,
    );
    let run = report["run"].as_str().unwrap().to_owned();
    (home, run)
}

#[test]
fn rollback_reports_the_stuck_write_and_goes_on_when_told() {
    let (home, run) = two_things();
    home.undo_fails("thing-2 error");

    let stuck = home.tw(&["rollback", &run]);
    let shown = home.calls(&run);
    home.undo_fails("");
    let declined = home.tw(&["rollback", &run, "--retry", "c-2"]);
    let retried = home.tw(&["rollback", &run, "--retry", "c-2", "--approve"]);
    let by = |out| field_of_last_line(out, "rollback");

    let made =
        |state: &str| format!("target=fake.make_thing class=write state=done compensation={state}");
    assert_eq!(
        (stuck.status.code(), stdout(&stuck), stderr(&stuck), shown),
        (
            Some(1),
            format!(
                "compensation_stuck run={run} call=c-2 rollback={} outcome=tool_error\n\
                 {{\n  \"content\": [],\n  \"isError\": true\n}}\n",
                field(&stuck, "rollback")
            ),
            format!(
                "Nothing was sent for the writes before it. To go on, run: toolweir rollback {run} \
                 --retry c-2, or --skip or --compensated instead of --retry.\n"
            ),
            vec![
                "target=fake.make_thing class=write state=done".to_owned(),
                made("stuck"),
            ],
        )
    );
    assert_eq!(
        (
            declined.status.code(),
            stdout(&retried),
            home.calls(&run),
            home.calls(&by(&retried)),
            home.call_log().split_off(2),
        ),
        (
            Some(1),
            format!(
                "compensated run={run} call=c-2\ncompensated run={run} call=c-1\n\
                 rolled_back run={run} rollback={}\n",
                by(&retried)
            ),
            vec![made("done"), made("done")],
            ["c-2", "c-1"]
                .map(|call| format!(
                    "target=fake.undo_thing class=write state=done reverses_run={run} \
                     reverses_call={call}"
                ))
                .to_vec(),
            [2, 2, 1]
                .map(|n| format!(r#"undo_thing {{"id": "thing-{n}"}}"#))
                .to_vec(),
        )
    );
}

/// What a rollback says while [`lose_a_secret`] holds.
const SECRET_LOST: &str = "toolweir: cannot load secret github for scrubbing: varlock: \
     /nonexistent/varlock failed to start: ";

/// Makes a secret of `home` one that cannot be loaded, until the returned file is removed.
fn lose_a_secret(home: &Home) -> std::path::PathBuf {
    let secrets = home.path().join("secrets.toml");
    let text = "[varlock]\nbin = \"/nonexistent/varlock\"\ndir = \"/\"\n\
                [secret.github]\nvarlock = \"GITHUB_TOKEN\"\n";
    std::fs::write(&secrets, text).unwrap();
    secrets
}

/// The id and state of every run, the last started first.
fn states(home: &Home) -> Vec<String> {
    let list = stdout(&home.tw(&["runs", "list"]));
    let state = |line: &str| line.split(" lineage=").next().unwrap().to_owned();
    list.lines().map(state).collect()
}

#[test]
fn a_rollback_that_sends_nothing_is_refused_while_a_secret_cannot_be_loaded() {
    let (home, run) = two_things();
    let skip = ["rollback", &run, "--skip", "c-1", "--skip", "c-2"];
    let secrets = lose_a_secret(&home);

    let refused = home.tw(&skip);
    let while_lost = (states(&home), home.calls(&run));
    std::fs::remove_file(secrets).unwrap();
    let done = home.tw(&skip);

    let made = "target=fake.make_thing class=write state=done".to_owned();
    assert!(
        stderr(&refused).starts_with(SECRET_LOST),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        (refused.status.code(), stdout(&refused), while_lost),
        (
            Some(1),
            String::new(),
            (
                vec![format!("{run} state=completed")],
                vec![made.clone(), made]
            )
        )
    );
    let by = field(&done, "rollback");
    assert_eq!(
        (done.status.code(), stdout(&done), states(&home)),
        (
            Some(0),
            format!("rolled_back run={run} rollback={by}\n"),
            vec![
                format!("{by} state=completed"),
                format!("{run} state=completed")
            ]
        )
    );
}

#[test]
fn a_waiting_run_still_waits_after_a_rollback_refused_for_a_lost_secret() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let report = mcp.execute(r#"await tw.call("fake.write_once", { n: 1 });"#);
    mcp.finish();
    let run = report["run"].as_str().unwrap();
    let secrets = lose_a_secret(&home);

    let refused = home.tw(&["rollback", run]);
    let while_lost = states(&home);
    std::fs::remove_file(secrets).unwrap();
    let done = home.tw(&["rollback", run]);

    assert!(
        stderr(&refused).starts_with(SECRET_LOST),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        (refused.status.code(), stdout(&refused), while_lost),
        (
            Some(1),
            String::new(),
            vec![format!("{run} state=suspended")]
        )
    );
    let by = field(&done, "rollback");
    assert_eq!(
        (done.status.code(), stdout(&done), states(&home)),
        (
            Some(0),
            format!("rolled_back run={run} rollback={by}\n"),
            vec![
                format!("{by} state=completed"),
                format!("{run} state=superseded")
            ]
        )
    );
}

#[test]
fn purge_keeps_and_names_a_run_with_a_stuck_rollback() {
    let (home, run) = two_things();
    home.undo_fails("thing-2 error");
    home.tw(&["rollback", &run]);
    home.age(400);

    let purge = home.tw(&["purge"]);

    assert_eq!(
        (stdout(&purge), stderr(&purge), purge.status.code()),
        (
            "purged shredded_runs=0 event_runs=0 ledger_rows=0\n".to_owned(),
            format!(
                "Run {run} and those it belongs with are kept: call c-2 is not settled. \
                 Settle it with toolweir resolve {run} c-2 done|not-done, or toolweir rollback {run}.\n"
            ),
            Some(0)
        )
    );
}

#[test]
fn rollback_with_an_unknown_compensator_waits_for_resolve() {
    let (home, run) = two_things();
    home.undo_fails("thing-2 die");

    let halted = home.tw(&["rollback", &run]);
    let by = field(&halted, "rollback");
    let resolved = home.tw(&["resolve", &by, "c-1", "done"]);
    let rest = home.tw(&["rollback", &run]);

    assert_eq!(
        (
            halted.status.code(),
            stdout(&halted),
            stderr(&halted),
            resolved.status.code(),
            stdout(&rest).lines().next().map(ToOwned::to_owned),
        ),
        (
            Some(3),
            format!(
                "compensation_stuck run={run} call=c-2 rollback={by} outcome=unknown \
                 cause=transport_lost\n"
            ),
            format!(
                "The upstream may have applied the compensator. Check it, run: toolweir resolve {by} \
                 c-1 done|not-done, then roll back again.\n"
            ),
            Some(0),
            Some(format!("compensated run={run} call=c-1")),
        )
    );
}

/// Rolls back with `decision` while the outcome of the keyed compensator of c-2 is unknown,
/// and again once the user said it was not applied. Other commands may resend it under its
/// key; the user is deciding about it here, so a resend could reverse the write twice.
fn assert_waits_for_resolve(decision: &[&str], sent_when_settled: usize) {
    let (home, run) = two_things();
    home.resend_by_key("undo_thing");
    home.undo_fails("thing-2 die");
    let halted = home.tw(&["rollback", &run]);
    let by = field(&halted, "rollback");
    home.undo_fails("");
    let again = [&["rollback", &run], decision].concat();
    let undone = |thing: &str| {
        let of = format!("\"id\": \"{thing}\"");
        let log = home.call_log();
        log.iter()
            .filter(|line| line.starts_with("undo_thing") && line.contains(&of))
            .count()
    };

    let refused = home.tw(&again);
    let sent_when_refused = (undone("thing-2"), undone("thing-1"));
    let settled = home.tw(&["resolve", &by, "c-1", "not-done"]);
    let _ = home.tw(&again);

    assert_eq!(
        (
            refused.status.code(),
            stdout(&refused),
            stderr(&refused),
            sent_when_refused,
            settled.status.code(),
            undone("thing-2") - 1,
        ),
        (
            Some(1),
            String::new(),
            format!(
                "toolweir: run {run} cannot be rolled back: whether c-2 (fake.make_thing, step \"t2\") \
                 was compensated is unknown; settle it first with toolweir resolve {by} c-1 \
                 done|not-done\n"
            ),
            (1, 0),
            Some(0),
            sent_when_settled,
        ),
        "{decision:?}"
    );
}

#[test]
fn compensated_does_not_resend_an_unknown_compensator() {
    assert_waits_for_resolve(&["--compensated", "c-2"], 0);
}

#[test]
fn skip_does_not_resend_an_unknown_compensator() {
    assert_waits_for_resolve(&["--skip", "c-2"], 0);
}

#[test]
fn retry_sends_once_and_only_after_an_unknown_compensator_is_settled() {
    assert_waits_for_resolve(&["--retry", "c-2"], 1);
}

#[test]
fn plain_rollback_does_not_resend_an_unknown_compensator() {
    assert_waits_for_resolve(&[], 0);
}

/// The value of `key=` in the last stdout line.
fn field_of_last_line(out: &std::process::Output, key: &str) -> String {
    let text = stdout(out);
    let last = text.lines().last().unwrap_or_default();
    let prefix = format!("{key}=");
    let value = last
        .split(' ')
        .find_map(|token| token.strip_prefix(&prefix));
    value
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        .to_owned()
}

#[cfg(feature = "failpoints")]
#[test]
fn compensator_lost_in_a_crash_is_not_sent_again() {
    for failpoint in [
        "after_intent_commit",
        "after_send",
        "after_response_before_commit",
    ] {
        let (home, run) = two_things();
        let crashed = home.tw_failing_at(failpoint, &["rollback", &run]);
        assert!(!crashed.status.success(), "{failpoint}");
        let sent = home.call_log();

        let again = home.tw(&["rollback", &run, "--retry", "c-2", "--approve"]);

        assert_eq!(
            (again.status.code(), home.call_log(), home.calls(&run)),
            (
                Some(1),
                sent,
                vec![
                    "target=fake.make_thing class=write state=done".to_owned(),
                    "target=fake.make_thing class=write state=done compensation=stuck".to_owned(),
                ]
            ),
            "{failpoint}: {}",
            stderr(&again)
        );
    }
}

#[test]
fn a_file_write_is_undone_unless_the_file_changed_and_own_files_are_refused() {
    let home = Home::fake("");
    let files = tempfile::tempdir().unwrap();
    let file = files.path().join("a.txt");
    std::fs::write(&file, "old").unwrap();
    let policy = format!(
        "[fs.root.work]\npath = {:?}\nwrite = \"allow\"\n[fs.root.tw]\npath = {:?}\n",
        files.path().to_str().unwrap(),
        home.path().to_str().unwrap()
    );
    std::fs::write(home.path().join("policy.toml"), policy).unwrap();
    let mut mcp = home.mcp(&[], &[]).initialize();
    let answer = mcp.execute(
        r#"const old = await tw.fs.read("work", "a.txt");
           await tw.fs.write("work", "a.txt", old + " and new");
           return await tw.fs.read("tw", "policy.toml").catch((e) => e.message);"#,
    );
    mcp.finish();
    let written = std::fs::read_to_string(&file).unwrap();
    let run = home.only_run();
    std::fs::write(&file, "edited").unwrap();

    let stuck = home.tw(&["rollback", &run]);
    let left = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, &written).unwrap();
    let retried = home.tw(&["rollback", &run, "--retry", "c-2"]);

    assert_eq!(
        (&answer["result"], written.as_str()),
        (
            &serde_json::json!("nothing was sent: refused by fs:own_file"),
            "old and new"
        ),
        "{answer}"
    );
    assert_eq!(
        (stuck.status.code(), stdout(&stuck), left.as_str()),
        (
            Some(1),
            format!(
                "compensation_stuck run={run} call=c-2 rollback={} outcome=denied rule=fs:changed\n",
                field(&stuck, "rollback")
            ),
            "edited"
        )
    );
    assert_eq!(
        (
            stdout(&retried).lines().next().map(ToOwned::to_owned),
            std::fs::read_to_string(&file).unwrap()
        ),
        (
            Some(format!("compensated run={run} call=c-2")),
            "old".to_owned()
        )
    );
}
