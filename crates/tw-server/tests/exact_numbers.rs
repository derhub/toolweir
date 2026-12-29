//! Numbers given on the command line or over MCP are sent and shown as they were given, or
//! refused with the reason.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use serde_json::{Value, json};

#[test]
fn execute_gives_a_script_the_digits_of_its_input() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    std::fs::write(
        home.path().join("pay.txt"),
        r#"await tw.call("fake.write_once", input);"#,
    )
    .unwrap();
    let manifest = home.path().join("pay.toml");
    let text = "name = \"pay\"\ndescription = \"Pays.\"\nfile = \"pay.txt\"\n";
    std::fs::write(&manifest, text).unwrap();
    let manifest = manifest.to_str().unwrap();
    let reviewed = home.tw_on_terminal(&["scripts", "review", manifest], "y\n");
    assert!(reviewed.status.success(), "{}", stderr(&reviewed));
    let mut mcp = home.mcp(&[], &[]).initialize();
    let input = json!({ "to": [
        9_007_199_254_740_991_u64,
        9_007_199_254_740_992_u64,
        -9_007_199_254_740_993_i64,
    ]});

    let ran = mcp.call("execute", json!({ "script": "pay", "input": input }));
    let huge: Value = serde_json::from_str(r#"{"id": 123456789012345678901234}"#).unwrap();
    let args = json!({ "name": "execute", "arguments": { "script": "pay", "input": huge } });
    let refused = mcp.request("tools/call", args).unwrap()["error"]["message"].clone();

    let ran: Value = serde_json::from_str(&ran.unwrap()).unwrap();
    assert_eq!(
        (&ran["status"], refused, home.call_log()),
        (
            &json!("completed"),
            json!(
                "invalid arguments: input holds a number too large to pass on exactly; pass it as a string"
            ),
            vec![
                r#"write_once {"to": [9007199254740991, "9007199254740992", "-9007199254740993"]}"#
                    .to_owned()
            ]
        )
    );
}

#[test]
fn a_call_sends_every_digit_or_nothing() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);

    let sent = home.tw(&["call", "fake.write_once", r#"{"id": 9007199254740993}"#]);
    // One double with the id above, and yet no repeat of it.
    let next = home.tw(&["call", "fake.write_once", r#"{"id": 9007199254740992}"#]);
    let huge = r#"{"to": [{"id": 123456789012345678901234}]}"#;
    let refused = home.tw(&["call", "fake.write_once", huge]);

    assert!(sent.status.success(), "{}", stderr(&sent));
    assert!(next.status.success(), "{}", stderr(&next));
    assert_eq!(
        (refused.status.code(), stderr(&refused), home.call_log()),
        (
            Some(1),
            "toolweir: arguments hold a number too large to pass on exactly (read as 1.2345678901234569e+23); pass it as a string\n".to_owned(),
            vec![
                r#"write_once {"id": 9007199254740993}"#.to_owned(),
                r#"write_once {"id": 9007199254740992}"#.to_owned()
            ]
        )
    );
}

#[test]
fn what_the_user_approves_is_what_is_sent_and_returned() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let asks = mcp.execute(
        r#"const { id } = await tw.signal("go");
        await tw.call("fake.write_once", { id });
        return id;"#,
    );
    drop(mcp);
    let run = asks["run"].as_str().unwrap();
    let huge = home.tw(&["signal", run, "go", "123456789012345678901234"]);
    home.tw(&["signal", run, "go", r#"{"id": 9007199254740993}"#]);
    home.tw(&["resume", run]);

    let approved = home.tw(&["approve", run, "c-2", "--yes"]);

    assert_eq!(
        stderr(&huge),
        "toolweir: the payload holds a number too large to pass on exactly (read as 1.2345678901234569e+23); pass it as a string\n"
    );
    assert!(
        stderr(&approved).contains("Args:\n{\n  \"id\": \"9007199254740993\"\n}"),
        "{}",
        stderr(&approved)
    );
    assert_eq!(
        (stdout(&approved), home.call_log()),
        (
            format!("completed run={run}\n\"9007199254740993\"\n"),
            vec![r#"write_once {"id": "9007199254740993"}"#.to_owned()]
        )
    );
}

#[test]
fn an_approval_shows_every_digit_of_a_call() {
    let home = Home::fake("");

    let sent = home.tw_on_terminal(
        &["call", "fake.write_once", r#"{"id": 9007199254740993}"#],
        "y\n",
    );

    assert!(
        stderr(&sent).contains("\"id\": 9007199254740993"),
        "{}",
        stderr(&sent)
    );
    assert_eq!(home.call_log(), [r#"write_once {"id": 9007199254740993}"#]);
}
