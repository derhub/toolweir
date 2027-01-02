#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{BufRead, BufReader};
use std::net::TcpStream;

use common::*;
use serde_json::{Value, json};

const WRITE_SCRIPT: &str = r#"
    const reply = await tw.call("fake.write_once", { n: 1 }, { step: "pay" });
    return JSON.parse(reply.content[0].text).args;
"#;

/// `execute` of [`WRITE_SCRIPT`] under the default policy, which asks for every write.
fn waiting_run(home: &Home) -> (Value, String) {
    let answer = home.mcp(&[], &[]).initialize().execute(WRITE_SCRIPT);
    let run = answer["run"].as_str().unwrap().to_owned();
    (answer, run)
}

#[test]
fn write_waits_for_tw_approve_and_then_runs_once() {
    let home = Home::fake("");
    let (answer, run) = waiting_run(&home);
    let before = home.call_log();

    let approved = home.tw(&["approve", &run, "c-1", "--yes"]);
    let again = home.tw(&["approve", &run, "c-1", "--yes"]);

    assert_eq!(
        (answer, before),
        (
            json!({
                "run": run,
                "status": "awaiting_approval",
                "waitingFor": { "call": "c-1" },
                "writes": [{
                    "step": "pay",
                    "tool": "fake.write_once",
                    "state": "awaiting_approval",
                }],
            }),
            vec![]
        )
    );
    assert_eq!(
        (stdout(&approved), again.status.code(), home.call_log()),
        (
            format!("completed run={run}\n{{\n  \"n\": 1\n}}\n"),
            Some(1),
            vec![r#"write_once {"n": 1}"#.to_owned()]
        ),
        "{}",
        stderr(&approved)
    );
}

#[test]
fn approve_without_an_answer_leaves_the_run_waiting() {
    let home = Home::fake("");
    let (_, run) = waiting_run(&home);

    let unanswered = home.tw(&["approve", &run, "c-1"]);

    assert_eq!(
        (
            unanswered.status.code(),
            stdout(&unanswered),
            home.calls(&run),
            home.call_log()
        ),
        (
            Some(1),
            format!("still_waiting run={run} call=c-1\n"),
            vec!["target=fake.write_once class=write state=awaiting_approval".to_owned()],
            vec![]
        )
    );
}

#[test]
fn denied_call_fails_the_script() {
    let home = Home::fake("");
    let (_, run) = waiting_run(&home);

    let denied = home.tw(&["deny", &run, "c-1"]);

    assert_eq!(
        (
            denied.status.code(),
            stdout(&denied),
            stderr(&denied)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned(),
            home.call_log()
        ),
        (
            Some(1),
            format!("failed run={run}\n"),
            "ToolDenied: nothing was sent: refused by approval:declined".to_owned(),
            vec![]
        )
    );
}

#[test]
fn resolve_resumes_the_script() {
    let home = Home::fake("");
    home.decide(&[("die_after_read", "allow")]);
    let code = r#"await tw.call("fake.die_after_read"); return "after";"#;
    let answer = home.mcp(&[], &[]).initialize().execute(code);
    let run = answer["run"].as_str().unwrap();

    let resolved = home.tw(&["resolve", run, "c-1", "done"]);

    assert_eq!(
        (&answer["status"], stdout(&resolved), home.call_log()),
        (
            &json!("needs_resolution"),
            format!("resolved run={run} call=c-1\ncompleted run={run}\n\"after\"\n"),
            vec!["die_after_read {}".to_owned()]
        ),
        "{}",
        stderr(&resolved)
    );
}

#[test]
fn search_hides_denied_tools_as_soon_as_policy_says_so() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let mut names = || {
        let answer = mcp.call("search", json!({ "query": "write_once read_thing" }));
        let answer: Value = serde_json::from_str(&answer.unwrap()).unwrap();
        let tools = answer["tools"].as_array().unwrap().clone();
        let mut names: Vec<_> = tools
            .iter()
            .map(|tool| format!("{} {}", tool["tool"], tool["decision"]).replace('"', ""))
            .collect();
        names.sort();
        names
    };

    home.decide(&[("read_thing", "allow")]);
    let before = names();
    home.decide(&[("read_thing", "allow"), ("write_once", "deny")]);

    assert_eq!(
        (before, names()),
        (
            vec![
                "fake.read_thing allow".to_owned(),
                "fake.write_once approve".to_owned()
            ],
            vec!["fake.read_thing allow".to_owned()]
        )
    );
}

#[test]
fn script_holding_a_secret_value_is_refused_before_it_is_logged() {
    let home = Home::fake("");
    home.tw_with_stdin(&["secret", "set", "github"], "s3cret-value-1");
    std::fs::write(
        home.path().join("policy.toml"),
        "[server.fake.tool.write_once]\nsecrets = [\"github\"]\n",
    )
    .unwrap();

    let refused = home
        .mcp(&[], &[])
        .initialize()
        .call("execute", json!({ "code": "return 's3cret-value-1';" }));

    assert_eq!(
        (refused.unwrap(), stdout(&home.tw(&["runs", "list"]))),
        (
            "the script lines hold the value of secret github; pass {\"$secret\": \"github\"} instead"
                .to_owned(),
            String::new()
        )
    );
}

#[cfg(unix)]
#[test]
fn upstream_and_varlock_children_do_not_get_the_bearer_token() {
    let print_tokens = "env | sed -n '/HTTP_TOKEN/p'";
    let upstream = format!(
        "{print_tokens} > \"$TW_HOME/upstream.env\"; exec python3 {:?}",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py")
    );
    let home = Home::command("/bin/sh", &format!("args = [\"-c\", {upstream:?}]\n"));
    let varlock = home.path().join("varlock");
    std::fs::write(
        &varlock,
        format!("#!/bin/sh\n{print_tokens} > \"$TW_HOME/varlock.env\"\necho '{{\"GH\":\"ghp-1234567\"}}'\n"),
    )
    .unwrap();
    std::fs::set_permissions(
        &varlock,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(
        home.path().join("secrets.toml"),
        format!(
            "[varlock]\nbin = {varlock:?}\ndir = {:?}\n[secret.github]\nvarlock = \"GH\"\n",
            home.path()
        ),
    )
    .unwrap();
    home.decide(&[("read_thing", "allow")]);
    let tokens = [
        ("TW_HTTP_TOKEN", "t0ken"),
        ("TOOLWEIR_HTTP_TOKEN", "legacy"),
    ];

    let answer = home
        .mcp(&[], &tokens)
        .initialize()
        .execute(r#"await tw.call("fake.read_thing"); return 1;"#);

    let seen = |file| std::fs::read_to_string(home.path().join(file)).unwrap();
    assert_eq!(
        (&answer["status"], seen("upstream.env"), seen("varlock.env")),
        (&json!("completed"), String::new(), String::new())
    );
}

/// Makes the store refuse to record that `call` ended, until the trigger is dropped.
fn fail_completion_of(home: &Home, call: &str) -> rusqlite::Connection {
    assert!(home.tw(&["runs", "list"]).status.success());
    let db = rusqlite::Connection::open(home.path().join("tw.db")).unwrap();
    db.execute_batch(&format!(
        "CREATE TRIGGER fail BEFORE INSERT ON events
         WHEN NEW.body LIKE '%\"completed\"%\"{call}\"%'
         BEGIN SELECT RAISE(ABORT, 'disk full'); END"
    ))
    .unwrap();
    db
}

#[test]
fn interrupted_run_answers_with_its_id_and_writes_and_is_not_sent_again_on_resume() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow"), ("read_thing", "allow")]);
    let db = fail_completion_of(&home, "c-2");
    let code = r#"
        await tw.call("fake.write_once", { n: 1 }, { step: "pay" });
        await tw.call("fake.read_thing", {}, { step: "look" });
        return "ok";
    "#;

    let answer = home.mcp(&[], &[]).initialize().execute(code);
    let run = home.only_run();
    db.execute_batch("DROP TRIGGER fail").unwrap();
    let resumed = home.tw(&["resume", &run]);
    let resolved = home.tw(&["resolve", &run, "c-2", "done"]);

    assert_eq!(
        answer,
        json!({
            "run": run,
            "status": "interrupted",
            "error": "sqlite error: disk full",
            "next": format!("Do not execute the script again: that would repeat the writes it sent. Ask the user to run: {} resume {run}", home.toolweir()),
            "writes": [
                { "step": "pay", "tool": "fake.write_once", "state": "done" },
                { "step": "look", "tool": "fake.read_thing", "state": "intended" },
            ],
        })
    );
    assert_eq!(
        (stdout(&resumed), stdout(&resolved), home.call_log()),
        (
            format!("needs_resolution run={run} call=c-2\n"),
            format!("resolved run={run} call=c-2\ncompleted run={run}\n\"ok\"\n"),
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                "read_thing {}".to_owned()
            ]
        )
    );
}

#[test]
fn console_output_nobody_reads_does_not_stop_the_script() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let code = r#"
        await tw.call("fake.write_once", { n: 1 });
        console.log("half way");
        await tw.call("fake.write_once", { n: 2 });
        return "ok";
    "#;

    let answer = home.mcp_unread(&[]).initialize().execute(code);

    assert_eq!(
        (&answer["status"], &answer["result"], home.call_log()),
        (
            &json!("completed"),
            &json!("ok"),
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                r#"write_once {"n": 2}"#.to_owned()
            ]
        ),
        "{answer}"
    );
}

#[test]
fn search_answers_when_nobody_reads_why_a_server_is_unavailable() {
    let home = Home::command("/nonexistent/server", "");

    let answer = home
        .mcp_unread(&[])
        .initialize()
        .call("search", json!({}))
        .unwrap();

    assert_eq!(
        serde_json::from_str::<Value>(&answer).unwrap(),
        json!({ "tools": [], "scripts": [], "skills": [], "unavailableServers": ["fake"] })
    );
}

#[test]
fn failure_nobody_reads_still_exits_with_its_code() {
    let home = Home::fake("");

    let status = home
        .mcp_unread(&["--http", "0.0.0.0:0"])
        .child
        .wait()
        .unwrap();

    assert_eq!(status.code(), Some(1));
}

#[test]
fn class_changed_after_the_request_is_asked_again() {
    let home = Home::fake("");
    let (_, run) = waiting_run(&home);
    home.decide(&[("write_once", "allow")]);
    let policy = home.path().join("policy.toml");
    let as_read = std::fs::read_to_string(&policy)
        .unwrap()
        .replace("class = \"write\"", "class = \"read\"");
    std::fs::write(&policy, as_read).unwrap();

    let approved_write = home.tw(&["approve", &run, "c-1", "--yes"]);
    let asked_again = (home.calls(&run), home.call_log());
    let approved_read = home.tw(&["approve", &run, "c-1", "--yes"]);

    assert_eq!(
        (stdout(&approved_write), asked_again),
        (
            format!("awaiting_approval run={run} call=c-1\n"),
            (
                vec!["target=fake.write_once class=read state=awaiting_approval".to_owned()],
                vec![]
            )
        ),
        "{}",
        stderr(&approved_write)
    );
    assert_eq!(
        (stdout(&approved_read), home.call_log()),
        (
            format!("completed run={run}\n{{\n  \"n\": 1\n}}\n"),
            vec![r#"write_once {"n": 1}"#.to_owned()]
        ),
        "{}",
        stderr(&approved_read)
    );
}

#[test]
fn http_checks_the_token_and_the_host() {
    let home = Home::fake("");
    let mut server = home.mcp(&["--http", "127.0.0.1:0"], &[("TW_HTTP_TOKEN", "t0ken")]);
    let mut line = String::new();
    BufReader::new(server.child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = http_address(&line);

    let statuses = [
        post(&addr, &addr, None),
        post(&addr, &addr, Some("t0keN")),
        post(&addr, "attacker.example", Some("t0ken")),
        post(&addr, &addr, Some("t0ken")),
    ];

    assert_eq!(statuses, ["401", "401", "403", "200"]);
}

#[cfg(unix)]
#[test]
fn http_keeps_serving_after_a_failed_accept() {
    let home = Home::fake("");
    // More connections than the server has descriptors for, so that `accept` fails.
    let mut server = home.tw_with_descriptors(32, &["mcp", "--http", "127.0.0.1:0"]);
    let mut stderr = BufReader::new(server.child.stderr.take().unwrap()).lines();
    let addr = http_address(&stderr.next().unwrap().unwrap());

    let held: Vec<TcpStream> = (0..40)
        .map(|_| TcpStream::connect(&addr).unwrap())
        .collect();
    // The scheduler thread opens its files meanwhile and may hit the same limit first.
    let failure = stderr
        .by_ref()
        .map(Result::unwrap)
        .find(|line| !line.starts_with("toolweir: cannot wake sleeping runs: "))
        .unwrap_or_default();
    drop(held);

    assert_eq!(
        (failure.as_str(), post(&addr, &addr, None).as_str()),
        (
            "toolweir: cannot accept a connection: Too many open files (os error 24)",
            "200"
        )
    );
}

#[test]
fn http_refuses_an_open_address_without_the_flag() {
    let home = Home::fake("");

    let refused = home.tw(&["mcp", "--http", "0.0.0.0:0"]);

    assert_eq!(
        (refused.status.code(), stderr(&refused)),
        (
            Some(1),
            "toolweir: refusing to listen on 0.0.0.0:0, which other hosts can reach, without --allow-non-loopback\n"
                .to_owned()
        )
    );
}

#[test]
fn dry_run_answers_with_the_writes_it_did_not_send() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();

    let text = mcp
        .call("execute", json!({ "code": r#"await tw.call("fake.write_once", { n: 1 }); return "end";"#, "dryRun": true }))
        .unwrap();

    let answer: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (&answer, home.call_log()),
        (
            &json!({
                "run": answer["run"],
                "status": "completed",
                "result": "end",
                "dryRun": true,
                "reads": [],
                "writes": [{
                    "state": "dry_run",
                    "step": "fake.write_once#0",
                    "tool": "fake.write_once",
                    "args": { "n": 1 },
                    "undo": "none_known",
                }],
            }),
            vec![]
        )
    );
}

fn dry_run(mcp: &mut Mcp, code: &str) -> Value {
    let args = json!({ "code": code, "dryRun": true });
    serde_json::from_str(&mcp.call("execute", args).unwrap()).unwrap()
}

fn read_back(mcp: &mut Mcp, run: &str) -> Value {
    serde_json::from_str(&mcp.call("execute", json!({ "run": run })).unwrap()).unwrap()
}

#[test]
fn a_test_asks_once_before_it_sends_what_only_the_server_calls_a_read() {
    let home = Home::fake_env("READ_ONLY = \"read_thing\"", "");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let code = r#"
        const look = (n) => tw.call("fake.read_thing", { n });
        await Promise.all([look(1), look(2)]);
        await tw.call("fake.write_once", { n: 1 }, { step: "pay" });
        return "end";
    "#;

    let asked = dry_run(&mut mcp, code);
    let before = home.call_log();
    let run = asked["run"].as_str().unwrap();
    // Of parallel calls the run names the first that settled, so either of them.
    let call = asked["waitingFor"]["call"].as_str().unwrap();
    let waiting = if call == "c-1" { 1 } else { 2 };
    let approved = home.tw(&["approve", run, call, "--yes"]);
    let answer = read_back(&mut mcp, run);

    let mut sent = home.call_log();
    sent.sort();
    assert_eq!(
        (&asked, before, stderr(&approved)),
        (
            &json!({
                "run": run,
                "status": "awaiting_approval",
                "waitingFor": { "call": call },
                "dryRun": true,
                "reads": [],
                "writes": [],
            }),
            vec![],
            format!(
                "Send fake.read_thing as a read in this test?\n\
             The server says it only reads. toolweir did not check that: if it is wrong, this test changes real data.\n\
             Yes covers every call of this tool in this run, and nothing else. Later calls may send different values than this one.\n\
             Args:\n{{\n  \"n\": {waiting}\n}}\n\
             Approved by --yes.\n"
            )
        )
    );
    assert_eq!(
        (&answer, sent),
        (
            &json!({
                "run": run,
                "status": "completed",
                "result": "end",
                "dryRun": true,
                "reads": [{
                    "tool": "fake.read_thing",
                    "calls": 2,
                    "basis": "server_says_not_checked",
                }],
                "writes": [{
                    "step": "pay",
                    "tool": "fake.write_once",
                    "state": "dry_run",
                    "args": { "n": 1 },
                    "undo": "none_known",
                }],
            }),
            vec![
                r#"read_thing {"n": 1}"#.to_owned(),
                r#"read_thing {"n": 2}"#.to_owned()
            ]
        )
    );
}

#[test]
fn the_question_about_a_claimed_read_shows_its_args_without_credentials() {
    let notes = "[servers.notes]\ntransport = \"http\"\nurl = \"http://127.0.0.1:1/mcp\"\n\
                 headers = { Authorization = \"Bearer literal-header-1\" }\n";
    let home = Home::fake_env("READ_ONLY = \"read_thing\"", notes);
    // The credential spelled backwards, as the text of a script may not hold it.
    let code = r#"
        const header = [..."1-redaeh-laretil"].reverse().join("");
        await tw.call("fake.read_thing", { q: "x\u202e" + header });
        return "end";
    "#;
    let asked = dry_run(&mut home.mcp(&[], &[]).initialize(), code);
    let run = asked["run"].as_str().unwrap();

    let unanswered = home.tw(&["approve", run, "c-1"]);

    assert_eq!(
        (stdout(&unanswered), stderr(&unanswered), home.call_log()),
        (
            format!("still_waiting run={run} call=c-1\n"),
            "\n--- toolweir approval request ---\n\
             Send fake.read_thing as a read in this test?\n\
             The server says it only reads. toolweir did not check that: if it is wrong, this test changes real data.\n\
             Yes covers every call of this tool in this run, and nothing else. Later calls may send different values than this one.\n\
             Args:\n{\n  \"q\": \"x\\u{202e}[REDACTED]\"\n}\n\
             Declined: stdin is not a terminal. Pass --yes, or make it a read in policy.toml.\n"
                .to_owned(),
            vec![]
        )
    );
}

#[test]
fn a_dry_run_of_an_older_toolweir_is_still_shown() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let code = r#"await tw.call("fake.write_once", { n: 1 }, { step: "pay" }); return "end";"#;
    let now = dry_run(&mut mcp, code);
    let run = now["run"].as_str().unwrap();
    let stripped = rusqlite::Connection::open(home.path().join("tw.db"))
        .unwrap()
        .execute(
            "UPDATE events SET body = json_remove(body, '$.effect.completed.held')
             WHERE json_extract(body, '$.effect.completed.held') IS NOT NULL",
            [],
        )
        .unwrap();

    let answer = read_back(&mut mcp, run);

    assert_eq!(
        (stripped, &answer, home.calls(run)),
        (
            1,
            &json!({
                "run": run,
                "status": "completed",
                "result": "end",
                "dryRun": true,
                "reads": [],
                "writes": [{ "step": "pay", "tool": "fake.write_once", "state": "dry_run" }],
            }),
            vec!["target=fake.write_once class=write state=dry_run".to_owned()]
        )
    );
}

#[test]
fn long_arguments_are_cut_in_the_answer_and_whole_in_runs_show() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let code =
        r#"await tw.call("fake.write_once", { text: "\u00e9".repeat(3000) }, { step: "pay" });"#;

    let answer = dry_run(&mut mcp, code);

    let run = answer["run"].as_str().unwrap();
    assert_eq!(
        (&answer["writes"], home.calls(run)),
        (
            // 9 bytes before the text and 2 for each letter, of which the last does not fit.
            &json!([{
                "step": "pay",
                "tool": "fake.write_once",
                "state": "dry_run",
                "argsCut": format!("{{\"text\":\"{}", "\u{e9}".repeat(2043)),
                "argsBytes": 6011,
                "undo": "none_known",
            }]),
            vec![format!(
                "target=fake.write_once class=write state=dry_run undo=none_known args={{\"text\":\"{}\"}}",
                "\u{e9}".repeat(3000)
            )]
        )
    );
}

#[test]
fn a_dry_run_says_who_calls_a_read_one_and_what_can_undo_a_write() {
    let home = Home::fake("");
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("a.txt"), "old").unwrap();
    home.decide(&[("make_thing", "approve")]);
    let policy = home.path().join("policy.toml");
    let compensated = std::fs::read_to_string(&policy).unwrap()
        + "compensate = { tool = \"undo_thing\", args = { id = \"$result/id\" } }\n";
    let root = format!("[fs.root.work]\npath = {:?}\n", files.path());
    std::fs::write(&policy, compensated + &root).unwrap();
    home.ask_before_read("read_thing");
    let allowed = std::fs::read_to_string(&policy).unwrap().replace(
        "class = \"read\"\ndecision = \"approve\"",
        "class = \"read\"\ndecision = \"allow\"",
    );
    std::fs::write(&policy, allowed).unwrap();
    let mut mcp = home.mcp(&[], &[]).initialize();

    let answer = dry_run(
        &mut mcp,
        r#"
            await tw.call("fake.read_thing");
            await tw.read("fake", "mem://a");
            await tw.fs.write("work", "a.txt", "new", { step: "save" });
            await tw.call("fake.make_thing", { n: 1 }, { step: "make" });
        "#,
    );

    assert_eq!(
        (&answer["reads"], &answer["writes"]),
        (
            &json!([
                { "tool": "fake.read_thing", "calls": 1, "basis": "policy" },
                { "tool": "fake resource mem://a", "calls": 1, "basis": "protocol" },
            ]),
            &json!([
                {
                    "step": "save",
                    "tool": "file work/a.txt",
                    "state": "dry_run",
                    "args": { "contents": "new" },
                    "undo": "restores_file",
                },
                {
                    "step": "make",
                    "tool": "fake.make_thing",
                    "state": "dry_run",
                    "args": { "n": 1 },
                    "undo": "declared",
                },
            ])
        ),
        "{answer}"
    );
}

/// A home where `fake.write_once` may get the secret `github`, whose value is `s3cret-value-1`.
fn home_with_a_secret(env: &str) -> Home {
    let home = Home::fake_env(env, "");
    home.tw_with_stdin(&["secret", "set", "github"], "s3cret-value-1");
    home.decide(&[("write_once", "allow")]);
    let policy = home.path().join("policy.toml");
    let allowed = std::fs::read_to_string(&policy).unwrap() + "secrets = [\"github\"]\n";
    std::fs::write(&policy, allowed).unwrap();
    home
}

#[test]
fn a_dry_run_hides_a_secret_the_script_decoded() {
    let home = home_with_a_secret("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    // The server answers with the secret spelled backwards, which nothing recognizes.
    let code = r#"
        const read = await tw.read("fake", "mem://1-eulav-terc3s");
        const plain = [...read.contents[0].text.split("//")[1]].reverse().join("");
        await tw.read("fake", "mem://" + plain);
        const token = { $secret: "github" };
        await tw.call("fake.write_once", { token, [plain]: ["is " + plain] }, { step: "pay" });
        return plain;
    "#;

    let answer = dry_run(&mut mcp, code);

    let run = answer["run"].as_str().unwrap();
    assert_eq!(
        (&answer, home.calls(run).pop().unwrap()),
        (
            &json!({
                "run": run,
                "status": "completed",
                "result": "[REDACTED]",
                "dryRun": true,
                "reads": [
                    { "tool": "fake resource mem://1-eulav-terc3s", "calls": 1, "basis": "protocol" },
                    { "tool": "fake resource mem://[REDACTED]", "calls": 1, "basis": "protocol" },
                ],
                "writes": [{
                    "step": "pay",
                    "tool": "fake.write_once",
                    "state": "dry_run",
                    "args": { "token": { "$secret": "github" }, "[REDACTED]": ["is [REDACTED]"] },
                    "undo": "none_known",
                }],
            }),
            "target=fake.write_once class=write state=dry_run undo=none_known \
             args={\"[REDACTED]\":[\"is [REDACTED]\"],\"token\":{\"$secret\":\"github\"}}"
                .to_owned()
        )
    );
}

#[test]
fn a_declined_read_hides_a_secret_the_script_decoded() {
    let home = home_with_a_secret("READ_ONLY = \"read_thing\"");
    let code = r#"
        const read = await tw.read("fake", "mem://1-eulav-terc3s");
        const plain = [...read.contents[0].text.split("//")[1]].reverse().join("");
        await tw.call("fake.read_thing", { plain }, { step: "look" });
        return plain;
    "#;
    let asked = dry_run(&mut home.mcp(&[], &[]).initialize(), code);
    let run = asked["run"].as_str().unwrap();
    home.tw(&["deny", run, "c-2"]);

    // Another process goes on, and nothing is sent in it that would load the secrets.
    let answer = read_back(&mut home.mcp(&[], &[]).initialize(), run);

    assert_eq!(
        (
            &asked["status"],
            &answer,
            home.calls(run).pop().unwrap(),
            home.call_log()
        ),
        (
            &json!("awaiting_approval"),
            &json!({
                "run": run,
                "status": "completed",
                "result": "[REDACTED]",
                "dryRun": true,
                "reads": [
                    { "tool": "fake resource mem://1-eulav-terc3s", "calls": 1, "basis": "protocol" },
                ],
                "writes": [{
                    "step": "look",
                    "tool": "fake.read_thing",
                    "state": "dry_run",
                    "args": { "plain": "[REDACTED]" },
                    "undo": "none_known",
                }],
            }),
            "target=fake.read_thing class=write state=dry_run undo=none_known \
             args={\"plain\":\"[REDACTED]\"}"
                .to_owned(),
            vec!["read mem://1-eulav-terc3s".to_owned()]
        )
    );
}

#[test]
fn a_process_that_connects_nowhere_hides_the_credentials_in_servers_toml() {
    let notes = "[servers.notes]\ntransport = \"http\"\n\
                 url = \"http://127.0.0.1:1/mcp?key=literal-query-1\"\n\
                 headers = { Authorization = \"Bearer literal-header-1\" }\n";
    let home = Home::fake_env("READ_ONLY = \"read_thing\"", notes);
    // As a server may answer: with the credentials spelled backwards, which nothing recognizes.
    let code = r#"
        const [header, query] = ["1-redaeh-laretil", "1-yreuq-laretil"]
            .map((text) => [...text].reverse().join(""));
        await tw.read("fake", "mem://" + header);
        await tw.call("fake.read_thing", { header, [query]: 1 }, { step: "look" });
        return [header, "is " + query];
    "#;
    let asked = dry_run(&mut home.mcp(&[], &[]).initialize(), code);
    let run = asked["run"].as_str().unwrap();

    let denied = home.tw(&["deny", run, "c-2"]);
    let answer = read_back(&mut home.mcp(&[], &[]).initialize(), run);

    let reads =
        json!([{ "tool": "fake resource mem://[REDACTED]", "calls": 1, "basis": "protocol" }]);
    assert_eq!(
        (&asked["status"], &asked["reads"], stdout(&denied)),
        (
            &json!("awaiting_approval"),
            &reads,
            format!("completed run={run}\n[\n  \"[REDACTED]\",\n  \"is [REDACTED]\"\n]\n")
        )
    );
    assert_eq!(
        (&answer, home.calls(run).pop().unwrap()),
        (
            &json!({
                "run": run,
                "status": "completed",
                "result": ["[REDACTED]", "is [REDACTED]"],
                "dryRun": true,
                "reads": reads,
                "writes": [{
                    "step": "look",
                    "tool": "fake.read_thing",
                    "state": "dry_run",
                    "args": { "header": "[REDACTED]", "[REDACTED]": 1 },
                    "undo": "none_known",
                }],
            }),
            "target=fake.read_thing class=write state=dry_run undo=none_known \
             args={\"[REDACTED]\":1,\"header\":\"[REDACTED]\"}"
                .to_owned()
        )
    );
}

/// A script that decodes the secret `github`, asks for a write, and ends with `end`.
fn decodes_then_asks(end: &str) -> String {
    format!(
        r#"
        const read = await tw.read("fake", "mem://1-eulav-terc3s");
        const plain = [...read.contents[0].text.split("//")[1]].reverse().join("");
        try {{ await tw.call("fake.make_thing", {{}}, {{ step: "make" }}); }} catch {{}}
        {end}
    "#
    )
}

#[test]
fn a_run_that_only_replays_hides_a_secret_the_script_decoded() {
    let home = home_with_a_secret("");
    let ends = ["return plain;", "throw new Error('no ' + plain);"];

    let ended = ends.map(|end| {
        let asked = home
            .mcp(&[], &[])
            .initialize()
            .execute(&decodes_then_asks(end));
        let run = asked["run"].as_str().unwrap().to_owned();
        let denied = home.tw(&["deny", &run, "c-2"]);
        let shown = stdout(&denied) + stderr(&denied).lines().next().unwrap_or_default();
        let mut answer = read_back(&mut home.mcp(&[], &[]).initialize(), &run);
        let answer = [answer["result"].take(), answer["error"].take()];
        (
            shown.replace(&run, "<run>"),
            answer.map(|it| it.as_str().map(|it| it.lines().next().unwrap().to_owned())),
        )
    });

    let some = |text: &str| Some(text.to_owned());
    assert_eq!(
        ended,
        [
            (
                "completed run=<run>\n\"[REDACTED]\"\n".to_owned(),
                [some("[REDACTED]"), None]
            ),
            (
                "failed run=<run>\nError: no [REDACTED]".to_owned(),
                [None, some("Error: no [REDACTED]")]
            ),
        ]
    );
}
