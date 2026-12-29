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
    // A secret too short to scrub, written past `toolweir secret set`, which refuses it.
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let account = format!("github@{}", home.path().canonicalize().unwrap().display());
    std::fs::write(
        home.keystore()
            .join(format!("{}.{}", hex("toolweir.tw.secret"), hex(&account))),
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

/// Lets `tw.fs` write below `root`, and nothing else.
fn grant(home: &Home, root: &std::path::Path) {
    let policy = format!("[fs.root.work]\npath = {root:?}\nwrite = \"allow\"\n");
    std::fs::write(home.path().join("policy.toml"), policy).unwrap();
}

/// A directory with a file `a.txt` that holds `contents`.
fn directory_with(contents: &str) -> tempfile::TempDir {
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("a.txt"), contents).unwrap();
    files
}

fn names(dir: &tempfile::TempDir) -> Vec<String> {
    std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn a_txt(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("a.txt")).unwrap()
}

/// Runs `code` on a file `a.txt` that holds "old", crashing at `failpoint`. No `toolweir` command
/// has seen the run it returns since.
fn crash_on_a_file(code: &str, failpoint: &str) -> (Home, tempfile::TempDir, String) {
    let home = Home::fake("");
    let files = directory_with("old");
    grant(&home, files.path());
    let mut mcp = home.mcp(&[], &[("TW_FAILPOINT", failpoint)]).initialize();

    let answer = mcp.call("execute", serde_json::json!({ "code": code }));
    mcp.finish();
    assert_eq!(answer, None);
    let run = home.store().list_runs().unwrap()[0].run.to_string();
    (home, files, run)
}

/// What the file holds after [`crash_on_a_file`], the names beside it, and the call as the
/// next `toolweir` command left it.
fn crashed_file_call(code: &str, failpoint: &str) -> (String, Vec<String>, Vec<String>) {
    let (home, files, run) = crash_on_a_file(code, failpoint);
    let calls = home.calls(&run);
    (a_txt(&files), names(&files), calls)
}

const FILE_WRITE: &str = r#"await tw.fs.write("work", "a.txt", "new")"#;

#[test]
fn a_crashed_file_read_is_made_again() {
    let read = r#"await tw.fs.read("work", "a.txt")"#;

    let (_, _, calls) = crashed_file_call(read, "after_intent_commit");

    assert_eq!(calls, ["target=file work/a.txt class=read state=done"]);
}

#[test]
fn a_file_write_that_reached_the_file_is_settled_as_done() {
    let (held, names, calls) = crashed_file_call(FILE_WRITE, "after_send");

    assert_eq!(
        (held.as_str(), names, calls),
        (
            "new",
            vec!["a.txt".to_owned()],
            vec!["target=file work/a.txt class=write state=done resolved_by=probe".to_owned()]
        )
    );
}

#[test]
fn a_file_write_that_did_not_reach_the_file_stays_unknown() {
    let (held, names, calls) = crashed_file_call(FILE_WRITE, "after_intent_commit");

    assert_eq!(
        (held.as_str(), names, calls),
        (
            "old",
            vec!["a.txt".to_owned()],
            vec!["target=file work/a.txt class=write state=unknown cause=crash".to_owned()]
        )
    );
}

/// Redoing it would save what the write itself left as the contents to restore.
#[test]
fn a_file_write_that_reached_the_file_cannot_be_resolved_as_not_done() {
    let (home, files, run) = crash_on_a_file(FILE_WRITE, "after_send");

    let refused = home.tw(&["resolve", &run, "c-1", "not-done"]);
    let done = home.tw(&["resolve", &run, "c-1", "done"]);
    let rolled_back = home.tw(&["rollback", &run]);

    assert_eq!(
        (refused.status.code(), stdout(&refused), stderr(&refused)),
        (
            Some(1),
            String::new(),
            format!(
                "recovered run={run} call=c-1 unknown cause=crash\ntoolweir: run {run} call c-1 cannot be resolved as not done: file work/a.txt is as that write was to leave it; resolve it as done\n"
            )
        )
    );
    assert_eq!(
        (done.status.code(), rolled_back.status.code(), a_txt(&files)),
        (Some(0), Some(0), "old".to_owned())
    );
}

/// Nothing can tell then whether the write reached it, which only the user can find out.
#[test]
fn resolving_a_file_write_as_not_done_warns_when_the_file_cannot_be_looked_at() {
    let (home, files, run) = crash_on_a_file(FILE_WRITE, "after_send");
    let moved = files.path().with_extension("moved");
    std::fs::rename(files.path(), &moved).unwrap();
    home.calls(&run);

    let resolved = home.tw(&["resolve", &run, "c-1", "not-done"]);
    std::fs::rename(&moved, files.path()).unwrap();

    assert_eq!(
        (
            stdout(&resolved).lines().next().map(ToOwned::to_owned),
            stderr(&resolved).lines().next().map(ToOwned::to_owned)
        ),
        (
            Some(format!("resolved run={run} call=c-1")),
            Some(
                "Warning: file work/a.txt cannot be looked at now (fs:root_unavailable), so nothing checked that the write was not done. If it was, doing it again makes its undo restore the wrong contents."
                    .to_owned()
            )
        )
    );
}

/// Whatever the symlink leads to was not written by that call.
#[cfg(unix)]
#[test]
fn an_unknown_file_write_is_not_settled_through_a_symlink() {
    let (home, files, run) = crash_on_a_file(FILE_WRITE, "after_intent_commit");
    std::fs::write(files.path().join("other.txt"), "new").unwrap();
    std::fs::remove_file(files.path().join("a.txt")).unwrap();
    std::os::unix::fs::symlink("other.txt", files.path().join("a.txt")).unwrap();

    let calls = home.calls(&run);

    assert_eq!(
        calls,
        ["target=file work/a.txt class=write state=unknown cause=crash"]
    );
}

#[test]
fn resolving_a_file_write_removes_what_its_crash_left_behind() {
    let (home, files, run) = crash_on_a_file(FILE_WRITE, "after_intent_commit");
    let events = home
        .store()
        .read_run(&tw_model::RunId::parse(run.as_str()).unwrap())
        .unwrap();
    let effect = events.iter().find_map(|event| match &event.body {
        tw_model::Body::Effect(tw_model::EffectEvent::Intended { effect, .. }) => Some(*effect),
        _ => None,
    });
    let hex: String = effect.unwrap().as_bytes()[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(files.path().join(format!(".tw-{hex}.tmp")), "ne").unwrap();

    let resolved = home.tw(&["resolve", &run, "c-1", "not-done"]);

    assert_eq!(
        (resolved.status.code(), names(&files), a_txt(&files)),
        (Some(0), vec!["a.txt".to_owned()], "new".to_owned()),
        "{}",
        stderr(&resolved)
    );
}

/// The file of the same name in the new directory says nothing about the write.
#[test]
fn an_unknown_file_write_is_looked_for_where_it_was_made() {
    let (home, files, run) = crash_on_a_file(FILE_WRITE, "after_intent_commit");
    let elsewhere = directory_with("new");
    grant(&home, elsewhere.path());

    let calls = home.calls(&run);

    assert_eq!(
        (calls, a_txt(&files)),
        (
            vec!["target=file work/a.txt class=write state=unknown cause=crash".to_owned()],
            "old".to_owned()
        )
    );
}

#[test]
fn a_file_write_is_not_made_again_in_another_directory() {
    let (home, files, run) = crash_on_a_file(FILE_WRITE, "after_intent_commit");
    let elsewhere = directory_with("other");
    grant(&home, elsewhere.path());

    home.tw(&["resolve", &run, "c-1", "not-done"]);

    assert_eq!(
        (home.calls(&run), a_txt(&files), a_txt(&elsewhere)),
        (
            vec!["target=file work/a.txt class=write state=denied rule=fs:root_changed".to_owned()],
            "old".to_owned(),
            "other".to_owned()
        )
    );
}

/// The timer is on record as fired but the script has not gone on. The next server must
/// still find the run, and send only what was never sent.
#[test]
fn crash_after_a_timer_fired() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let mut crashing = home
        .mcp(&[], &[("TW_FAILPOINT", "after_timer_fired")])
        .initialize();
    let code = r#"
        await tw.call("fake.write_once", { n: 1 });
        await tw.sleep(500);
        await tw.call("fake.write_once", { n: 2 });
    "#;
    let run = crashing.execute(code)["run"].as_str().unwrap().to_owned();
    let mut crashed = None;
    wait_until("the server crashed", || {
        crashed = crashing.child.try_wait().unwrap();
        crashed.is_some()
    });
    let sent_before = home.call_log();

    let _next = home.mcp(&[], &[]).initialize();
    wait_until("the run completed", || {
        field(&home.tw(&["runs", "show", &run]), "state") == "completed"
    });

    assert_eq!(
        (crashed.unwrap().code(), sent_before, home.call_log()),
        (
            None,
            vec![r#"write_once {"n": 1}"#.to_owned()],
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                r#"write_once {"n": 2}"#.to_owned(),
            ]
        )
    );
}
