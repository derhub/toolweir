#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use serde_json::{Value, json};

const AWAIT_GO: &str = r#"return await tw.signal("go");"#;

/// Polls `toolweir runs show` until the run is in `state`.
fn wait_for_state(home: &Home, run: &str, state: &str) {
    wait_until(state, || {
        field(&home.tw(&["runs", "show", run]), "state") == state
    });
}

fn execute_with(mcp: &mut Mcp, args: Value) -> Value {
    let text = mcp.call("execute", args).unwrap();
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

fn run_of(answer: &Value) -> String {
    answer["run"]
        .as_str()
        .unwrap_or_else(|| panic!("{answer}"))
        .to_owned()
}

/// The answer without its `waitingFor.wakeAt`, and that time.
fn split_wake_at(mut answer: Value) -> (Value, String) {
    let at = answer["waitingFor"]
        .as_object_mut()
        .and_then(|waiting| waiting.remove("wakeAt"))
        .unwrap_or_else(|| panic!("{answer}"));
    (answer, at.as_str().unwrap().to_owned())
}

#[test]
fn restarted_server_wakes_a_sleeping_run_once() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let mut killed = home.mcp(&[], &[]).initialize();
    let asleep = killed.execute(
        r#"
            await tw.call("fake.write_once", { n: 1 });
            await tw.sleep(5000);
            await tw.call("fake.write_once", { n: 2 });
            return "awake";
        "#,
    );
    drop(killed);
    let run = run_of(&asleep);
    let sent_before = home.call_log();
    let shown = home.tw(&["runs", "show", &run]);

    let mut restarted = home.mcp(&[], &[]).initialize();
    wait_for_state(&home, &run, "completed");
    let ended = execute_with(&mut restarted, json!({ "run": run }));
    let notes = restarted.finish();

    let write =
        || json!({ "step": "fake.write_once#0", "tool": "fake.write_once", "state": "done" });
    let (asleep, wake_at) = split_wake_at(asleep);
    assert_eq!(
        (
            asleep,
            field(&shown, "state"),
            field(&shown, "wake_at"),
            sent_before,
        ),
        (
            json!({
                "run": run,
                "status": "sleeping",
                "waitingFor": {},
                "writes": [write()],
            }),
            "sleeping".to_owned(),
            wake_at,
            vec![r#"write_once {"n": 1}"#.to_owned()],
        )
    );
    assert_eq!(
        (ended, home.call_log(), notes),
        (
            json!({
                "run": run,
                "status": "completed",
                "result": "awake",
                "writes": [write(), write()],
            }),
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                r#"write_once {"n": 2}"#.to_owned(),
            ],
            format!("toolweir: woke run {run}: completed\n"),
        )
    );
}

#[test]
fn woken_run_asks_before_its_next_write() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let run = run_of(&mcp.execute(
        r#"await tw.sleep(500); await tw.call("fake.write_once", { n: 1 }); return "paid";"#,
    ));

    wait_for_state(&home, &run, "awaiting_approval");
    let asked = execute_with(&mut mcp, json!({ "run": run }));
    let sent_before = home.call_log();
    let approved = home.tw(&["approve", &run, "c-2", "--yes"]);

    assert_eq!(
        (asked["waitingFor"].clone(), sent_before),
        (json!({ "call": "c-2" }), vec![])
    );
    assert_eq!(
        (stdout(&approved), home.call_log()),
        (
            format!("completed run={run}\n\"paid\"\n"),
            vec![r#"write_once {"n": 1}"#.to_owned()]
        )
    );
}

#[test]
fn signal_wakes_the_run_that_waits_for_it() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let waiting = mcp.execute(AWAIT_GO);
    let run = run_of(&waiting);
    let shown = home.tw(&["runs", "show", &run]);

    let sent = home.tw(&["signal", &run, "go", r#"{"n": 7}"#, "--id", "s-1"]);
    wait_for_state(&home, &run, "completed");
    let ended = execute_with(&mut mcp, json!({ "run": run }));

    assert_eq!(
        (waiting, field(&shown, "state"), field(&shown, "signal")),
        (
            json!({
                "run": run,
                "status": "awaiting_signal",
                "waitingFor": { "signal": "go" },
                "writes": [],
            }),
            "awaiting_signal".to_owned(),
            "go".to_owned(),
        )
    );
    assert_eq!(
        (stdout(&sent), stderr(&sent), ended),
        (
            format!("signaled run={run} signal=go id=s-1\n"),
            String::new(),
            json!({ "run": run, "status": "completed", "result": { "n": 7 }, "writes": [] }),
        )
    );
}

#[test]
fn signal_without_a_server_is_delivered_once_by_resume() {
    let home = Home::fake("");
    let two =
        r#"return [await tw.signal("go"), (await tw.signal("go", { timeoutMs: 0 })) ?? null];"#;
    let run = run_of(&home.mcp(&[], &[]).initialize().execute(two));
    let send = ["signal", &run, "go", "-1", "--id", "s-1"];

    let first = home.tw(&send);
    let again = home.tw(&send);
    let resumed = home.tw(&["resume", &run]);
    let late = home.tw(&["signal", &run, "go", "2"]);

    let hint = format!(
        "No toolweir mcp runs that would wake the run. It goes on when one starts, or now with: toolweir resume {run}\n"
    );
    assert_eq!(
        (stdout(&first), stderr(&first), stdout(&again)),
        (
            format!("signaled run={run} signal=go id=s-1\n"),
            hint,
            format!("duplicate_signal run={run} signal=go id=s-1\n"),
        )
    );
    assert_eq!(
        (stdout(&resumed), late.status.code(), stdout(&late)),
        (
            format!("completed run={run}\n[\n  -1,\n  null\n]\n"),
            Some(1),
            String::new(),
        ),
        "{}",
        stderr(&resumed)
    );
}

#[test]
fn signal_refuses_a_secret_and_bad_input() {
    let home = Home::fake("");
    home.tw_with_stdin(&["secret", "set", "github"], "s3cret-value-1");
    std::fs::write(
        home.path().join("policy.toml"),
        "[server.fake.tool.write_once]\nsecrets = [\"github\"]\n",
    )
    .unwrap();
    let run = run_of(&home.mcp(&[], &[]).initialize().execute(AWAIT_GO));

    let secret = home.tw(&["signal", &run, "go", r#"{"t": "s3cret-value-1"}"#]);
    let in_name = home.tw(&["signal", &run, "s3cret-value-1", "1"]);
    let in_id = home.tw(&["signal", &run, "go", "1", "--id", "x-s3cret-value-1"]);
    let not_json = home.tw(&["signal", &run, "go", "yes"]);
    let bad_name = home.tw(&["signal", &run, "go; rm", "1"]);
    let resumed = home.tw(&["resume", &run]);

    assert_eq!(
        [
            secret.status.code(),
            in_name.status.code(),
            in_id.status.code(),
            not_json.status.code(),
            bad_name.status.code()
        ],
        [Some(1); 5]
    );
    assert_eq!(
        [stderr(&in_name), stderr(&in_id)],
        [
            "toolweir: the signal name holds the value of secret github; use another\n",
            "toolweir: the signal id holds the value of secret github; use another\n",
        ]
    );
    assert_eq!(
        (stderr(&secret), stdout(&resumed)),
        (
            "toolweir: the contents of the payload hold the value of secret github; \
             pass {\"$secret\": \"github\"} instead\n"
                .to_owned(),
            format!("awaiting_signal run={run} signal=go\n"),
        )
    );
}

#[test]
fn fork_names_the_signals_it_does_not_get() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let run = run_of(&home.mcp(&[], &[]).initialize().execute(
        r#"await tw.call("fake.write_once", {}, { step: "cut" }); await tw.signal("start"); return 1;"#,
    ));
    home.tw(&["signal", &run, "go", "1", "--id", "s-1"]);
    home.tw(&["signal", &run, "start", "1"]);
    home.tw(&["resume", &run]);

    let forked = home.tw(&["fork", &run, "--at", "cut"]);

    let fork = field(&forked, "run");
    assert_eq!(
        stderr(&forked),
        format!(
            "Send it with: {tw} signal {fork} start <json>\n\
             Signal s-1 (go) was sent to {run}, which did not take it, and does not go to the fork. Send it again with: {tw} signal {fork} go <json>\n",
            tw = home.toolweir()
        ),
        "{}",
        stdout(&forked)
    );
}

#[test]
fn execute_takes_one_of_code_script_and_run() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let mut refusal = |args: Value| {
        let response = mcp
            .request(
                "tools/call",
                json!({ "name": "execute", "arguments": args }),
            )
            .unwrap();
        response["error"]["message"].as_str().map(ToOwned::to_owned)
    };

    let refused = [
        refusal(json!({})),
        refusal(json!({ "code": "return 1;", "run": "r-1" })),
        refusal(json!({ "code": "return 1;", "script": "pay" })),
        refusal(json!({ "run": "r-1", "dryRun": true })),
        refusal(json!({ "code": "return 1;", "input": {} })),
    ];

    let one = Some("invalid arguments: give one of code, script and run".to_owned());
    assert_eq!(
        refused,
        [
            one.clone(),
            one.clone(),
            one,
            Some("invalid arguments: dryRun goes with code or script, not with run".to_owned()),
            Some("invalid arguments: input goes with script".to_owned()),
        ]
    );
    assert_eq!(stdout(&home.tw(&["runs", "list"])), "");
}

#[test]
fn execute_of_a_superseded_run_names_the_new_one() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    let mut mcp = home.mcp(&[], &[]).initialize();
    let parent =
        run_of(&mcp.execute(r#"await tw.call("fake.write_once", {}); await tw.sleep(3600000);"#));
    let still = execute_with(&mut mcp, json!({ "run": parent }));

    let forked = home.tw(&["fork", &parent, "--at", "c-1"]);
    let refused = execute_with(&mut mcp, json!({ "run": parent }));

    assert!(forked.status.success(), "{}", stderr(&forked));
    let shown = home.tw(&["runs", "show", &parent]);
    let child = field(&shown, "superseded_by");
    assert_eq!(
        (still["status"].clone(), refused),
        (
            json!("sleeping"),
            json!(format!(
                "run {parent} was superseded by run {child}; go on with that one"
            ))
        ),
        "{}",
        stderr(&forked)
    );
}
