#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use serde_json::{Value, json};

/// `execute`s `code` over MCP and returns the run id.
fn executed(home: &Home, code: &str) -> String {
    let report = home.mcp(&[], &[]).initialize().execute(code);
    report["run"]
        .as_str()
        .unwrap_or_else(|| panic!("{report}"))
        .to_owned()
}

#[test]
fn fork_refuses_unknown_and_missing_disposition() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow"), ("die_after_read", "allow")]);
    let undecided = executed(
        &home,
        r#"for (const n of [1, 2]) await tw.call("fake.write_once", { n });"#,
    );
    let unknown = executed(
        &home,
        r#"
            await tw.call("fake.write_once", { n: 3 });
            await tw.call("fake.die_after_read", {}, { step: "charge" });
        "#,
    );
    let sent = home.call_log();

    let missing = home.tw(&["fork", &undecided, "--at", "c-1"]);
    let unsettled = home.tw(&["fork", &unknown, "--at", "c-1", "--rerun", "charge"]);
    let runs = stdout(&home.tw(&["runs", "list"])).lines().count();

    assert_eq!(
        (
            missing.status.code(),
            stderr(&missing),
            unsettled.status.code(),
            stderr(&unsettled),
            runs,
            home.call_log(),
        ),
        (
            Some(1),
            format!(
                "toolweir: run {undecided} cannot be forked: say what to do with c-2 (fake.write_once), \
                 sent after the fork point: --keep or --rerun\n"
            ),
            Some(1),
            format!(
                "toolweir: run {unknown} cannot be forked: the outcome of c-2 (fake.die_after_read, step \
                 \"charge\") is unknown; settle it first with toolweir resolve {unknown} <call> done|not-done\n"
            ),
            2,
            sent,
        )
    );
}

#[test]
fn fork_prints_what_became_of_each_write() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let parent = executed(
        &home,
        r#"for (const n of [1, 2]) await tw.call("fake.write_once", { n });"#,
    );

    let args = ["fork", &parent, "--at", "c-1", "--rerun", "c-2"];
    let dry = home.tw(&[&args[..], &["--dry-run"]].concat());
    let after_dry = home.call_log().len();
    let forked = home.tw(&args);

    let printed = |out| stdout(out).replace(&field(out, "run"), "RUN");
    let report = |second: &str| {
        format!(
            "completed run=RUN\nnull\n\
             write state=reused tool=fake.write_once step=fake.write_once#0\n\
             write state={second} tool=fake.write_once step=fake.write_once#0\n"
        )
    };
    assert_eq!(
        (
            printed(&dry),
            after_dry,
            printed(&forked),
            home.call_log().len()
        ),
        (report("dry_run"), 2, report("done"), 3)
    );
}

#[test]
fn edited_script_shows_the_change_it_asks_about() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let parent = executed(
        &home,
        r#"await tw.call("fake.write_once", { n: 1 }, { step: "pay" });"#,
    );
    let script = home.path().join("edited.js");
    std::fs::write(
        &script,
        r#"await tw.call("fake.write_once", { n: 2 }, { step: "pay" });"#,
    )
    .unwrap();

    let forked = home.tw(&[
        "fork",
        &parent,
        "--at",
        "pay",
        "--script",
        script.to_str().unwrap(),
    ]);
    let run = field(&forked, "run");
    let asked = home.tw(&["approve", &run, "c-1"]);

    assert_eq!(
        (
            forked.status.code(),
            stdout(&forked).lines().next().unwrap().to_owned(),
            home.call_log().len(),
        ),
        (Some(0), format!("awaiting_approval run={run} call=c-1"), 1)
    );
    let shown = stderr(&asked);
    let change: Vec<&str> = shown
        .lines()
        .skip_while(|line| !line.starts_with("Looks like"))
        .take(3)
        .collect();
    let told = format!("Looks like an edit of run {parent} call c-1, sent at ");
    assert!(change[0].starts_with(&told), "{shown}");
    assert_eq!(change[1..], [r#"- "n": 1"#, r#"+ "n": 2"#]);
}

#[test]
fn fork_does_not_resend_the_unknown_write_it_decides_about() {
    for decision in ["--rerun", "--keep"] {
        let home = Home::fake_env(r#"UNDO = "{dir}/undo""#, "");
        home.decide(&[("write_once", "allow"), ("undo_thing", "allow")]);
        home.resend_by_key("undo_thing");
        home.undo_fails("thing-1 die");
        let run = executed(
            &home,
            r#"
                await tw.call("fake.write_once", {});
                await tw.call("fake.undo_thing", { id: "thing-1" });
            "#,
        );
        let sent = home.call_log();
        home.undo_fails("");

        let forked = home.tw(&["fork", &run, "--at", "c-1", decision, "c-2"]);

        assert_eq!(
            (forked.status.code(), stderr(&forked), home.call_log()),
            (
                Some(1),
                format!(
                    "toolweir: run {run} cannot be forked: the outcome of c-2 (fake.undo_thing) is \
                     unknown; settle it first with toolweir resolve {run} <call> done|not-done\n"
                ),
                sent,
            ),
            "{decision}"
        );
    }
}

/// `runs list` at the end would have resent the unknown `keyed_write` under its key.
#[test]
fn dry_runs_do_not_resend_unknown_writes() {
    let home = Home::fake_env(r#"APPLIED = "{dir}/applied""#, "");
    home.allow_keyed_write();
    home.ask_before_read("read_thing");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let parent = mcp.execute(r#"await tw.read("fake", "mem://a");"#);
    let mut dry_run = |code: &str| -> String {
        let args = json!({ "code": code, "dryRun": true });
        let answer: Value = serde_json::from_str(&mcp.call("execute", args).unwrap()).unwrap();
        answer["run"].as_str().unwrap().to_owned()
    };
    let waiting = dry_run(
        r#"await tw.call("fake.read_thing", { n: 1 }); await tw.call("fake.read_thing", { n: 2 });"#,
    );
    let lost = home.tw(&["call", "fake.keyed_write", "{}"]);
    let sends = || {
        let log = home.call_log();
        log.iter()
            .filter(|line| line.starts_with("keyed_write"))
            .count()
    };

    dry_run("return 1;");
    let after_execute = sends();
    let parent = parent["run"].as_str().unwrap();
    let after = [
        &["fork", parent, "--at", "c-1", "--dry-run"][..],
        &["resume", &waiting],
        &["approve", &waiting, "c-1", "--yes"],
        &["deny", &waiting, "c-2"],
        &["runs", "list"],
    ]
    .map(|args| {
        let first_line = stdout(&home.tw(args)).lines().next().unwrap().to_owned();
        let state = first_line.split(' ').next().unwrap().to_owned();
        (args[0], state, sends())
    });

    assert_eq!(lost.status.code(), Some(3), "{}", stderr(&lost));
    assert_eq!(after_execute, 1);
    assert_eq!(
        after[..4],
        [
            ("fork", "completed".to_owned(), 1),
            ("resume", "awaiting_approval".to_owned(), 1),
            ("approve", "awaiting_approval".to_owned(), 1),
            ("deny", "failed".to_owned(), 1),
        ]
    );
    assert_eq!(after[4].2, 2, "the write could be resent all along");
}
