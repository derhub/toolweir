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
            "next": format!("Do not execute the script again: that would repeat the writes it sent. Ask the user to run: toolweir resume {run}"),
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
    let failure = stderr.next().map(Result::unwrap).unwrap_or_default();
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
                "writes": [{
                    "state": "dry_run",
                    "step": "fake.write_once#0",
                    "tool": "fake.write_once",
                }],
            }),
            vec![]
        )
    );
}
