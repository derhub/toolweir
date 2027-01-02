//! Reviewed scripts from the command line and over MCP. Only an answer typed on a terminal
//! records a review.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Output;

use common::*;
use serde_json::{Value, json};
use tw_model::SchemaHash;

const PAY: &str = r#"await tw.call("fake.write_once", { n: input.n });
await tw.signal("go");
await tw.call("fake.write_once", { n: input.n + 1 });
return "paid";
"#;
const GRANT: &str = "[[grant]]\ntool = \"fake.write_once\"\nask = \"once\"\n";

/// Writes the files of a review; the path of its manifest.
fn files(home: &Home, name: &str, text: &str, more: &str) -> String {
    std::fs::write(home.path().join(format!("{name}.txt")), text).unwrap();
    let manifest = home.path().join(format!("{name}.toml"));
    let head = format!("name = \"{name}\"\ndescription = \"About {name}.\"\n");
    std::fs::write(&manifest, format!("{head}file = \"{name}.txt\"\n{more}")).unwrap();
    manifest.to_str().unwrap().to_owned()
}

fn review(home: &Home, name: &str, text: &str, more: &str) -> Output {
    let manifest = files(home, name, text, more);
    let reviewed = home.tw_on_terminal(&["scripts", "review", &manifest], "y\n");
    assert!(reviewed.status.success(), "{}", stderr(&reviewed));
    reviewed
}

fn ask(mcp: &mut Mcp, tool: &str, args: Value) -> Value {
    let text = mcp.call(tool, args).unwrap();
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("{text}"))
}

/// Starts `pay`, does `meanwhile` while it waits between its writes, then lets it go on: the
/// first line `toolweir resume` prints, without the run id, and what was sent.
fn pay_and(meanwhile: impl FnOnce(&Home)) -> (String, Vec<String>) {
    let home = Home::fake("");
    review(&home, "pay", PAY, GRANT);
    let mut mcp = home.mcp(&[], &[]).initialize();
    let input = json!({ "script": "pay", "input": { "n": 1 } });
    let waiting = ask(&mut mcp, "execute", input);
    assert_eq!(waiting["status"], "awaiting_signal", "{waiting}");
    // Without a server nothing but the resume below goes on with the run.
    drop(mcp);
    let run = waiting["run"].as_str().unwrap();
    meanwhile(&home);
    home.tw(&["signal", run, "go", "null"]);

    let resumed = home.tw(&["resume", run]);

    let said = stdout(&resumed).lines().next().unwrap().replace(run, "R");
    (said, home.call_log())
}

#[test]
fn reviewed_script_hash_bound() {
    let first = r#"write_once {"n": 1}"#.to_owned();
    let second = r#"write_once {"n": 2}"#.to_owned();

    let untouched = pay_and(|_| {});
    // The file is only what the next review reads.
    let file_edited = pay_and(|home| {
        files(home, "pay", &PAY.replace("paid", "Paid"), GRANT);
    });
    let edit_reviewed = pay_and(|home| {
        review(home, "pay", &PAY.replace("paid", "Paid"), GRANT);
    });

    let kept = (
        "completed run=R".to_owned(),
        vec![first.clone(), second.clone()],
    );
    assert_eq!(
        [untouched, file_edited, edit_reviewed],
        [
            kept.clone(),
            kept,
            ("awaiting_approval run=R call=c-4".to_owned(), vec![first])
        ]
    );
}

#[test]
fn only_an_answer_on_a_terminal_records_a_review() {
    let home = Home::fake("");
    let text = "return 1; //\u{202e}\u{1b}[2J\n";
    let more = format!("{GRANT}compensate = {{ tool = \"undo_thing\" }}\n");
    let manifest = files(&home, "pay", text, &more);
    let args = ["scripts", "review", manifest.as_str()];

    let piped = home.tw_with_stdin(&args, "y\n");
    let declined = home.tw_on_terminal(&args, "n\n");
    let flagged = home.tw(&[&args[..], &["--yes"]].concat());
    let mut mcp = home.mcp(&[], &[]).initialize();
    let tools = mcp.request("tools/list", json!({})).unwrap();
    let ran = ask(&mut mcp, "execute", json!({ "script": "pay" }));

    let schema = SchemaHash::of_tool(
        Some("write_once"),
        &json!({"type": "object", "properties": {}}),
    );
    let hash = tw_model::ScriptHash::of(text.as_bytes());
    assert_eq!(
        stderr(&piped),
        format!(
            "\n--- toolweir approval request ---\nApprove the script pay?\n\
             Any agent may then run exactly this text, with any input it chooses. It makes the granted calls with whatever arguments it makes of that input. One with ask=once is sent without asking you again, one with ask=every_time asks each time.\n\
             Description: About pay.\nText hash: {hash}\n\
             Grant: fake.write_once schema={schema} undo={{\"tool\":\"undo_thing\",\"args\":{{}}}} ask=once\n\
             Text:\nreturn 1; //\\u{{202e}}\\u{{1b}}[2J\n\n\
             Declined: stdin is not a terminal. A review needs an answer on a terminal.\n"
        )
    );
    let not_reviewed = (Some(1), "not_reviewed name=pay\n".to_owned());
    assert_eq!(
        [&piped, &declined].map(|out| (out.status.code(), stdout(out))),
        [not_reviewed.clone(), not_reviewed]
    );
    assert_eq!(flagged.status.code(), Some(2), "{}", stderr(&flagged));
    let tools = tools["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools.iter().map(|tool| &tool["name"]).collect();
    assert_eq!(names, ["search", "execute"]);
    let error = ran["error"].as_str().unwrap().lines().next().unwrap();
    assert_eq!(
        (&ran["status"], error),
        (
            &json!("failed"),
            "ToolDenied: the script was not run: refused by run:not_reviewed"
        )
    );
}

#[test]
fn search_lists_what_is_reviewed_right_now() {
    let home = Home::fake("");
    review(&home, "helper", "return 1;", "");
    let runs_helper = "runs = [\"helper\"]\n";
    review(&home, "refund", "return 1;", runs_helper);
    review(&home, "manual", "Pay with care.", "kind = \"skill\"\n");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let mut found = |query: &str| {
        let mut answer = ask(&mut mcp, "search", json!({ "query": query }));
        let answer = answer.as_object_mut().unwrap();
        (answer.remove("scripts"), answer.remove("skills"))
    };

    let refund = json!({ "name": "refund", "description": "About refund.", "use": "tw.run(\"refund\", input)" });
    let helper = json!({ "name": "helper", "description": "About helper.", "use": "tw.run(\"helper\", input)" });
    let manual = json!({ "name": "manual", "description": "About manual.", "use": "search with query skill:manual" });
    let none = Some(json!([]));
    assert_eq!(
        [
            found(""),
            found("refunds"),
            found("server:fake"),
            found("skill:manual")
        ],
        [
            (
                Some(json!([helper.clone(), refund.clone()])),
                Some(json!([manual.clone()]))
            ),
            (Some(json!([refund])), none.clone()),
            (none.clone(), none),
            (
                None,
                Some(
                    json!([{ "name": "manual", "description": "About manual.", "text": "Pay with care." }])
                )
            )
        ]
    );
    // The review of `refund` was of the helper as it was.
    review(&home, "helper", "return 2;", "");
    home.tw(&["scripts", "withdraw", "manual"]);
    assert_eq!(found(""), (Some(json!([helper])), Some(json!([]))));
}

#[test]
fn a_script_can_be_run_dry_and_the_run_says_what_ran() {
    let home = Home::fake("");
    let text = r#"await tw.call("fake.write_once", input); return input;"#;
    let reviewed = field(&review(&home, "pay", text, GRANT), "review");
    let mut mcp = home.mcp(&[], &[]).initialize();
    let input = json!({ "to": "\"); tw.x(\u{2028}" });
    let mut run = |dry| {
        let args = json!({ "script": "pay", "input": input, "dryRun": dry });
        ask(&mut mcp, "execute", args)
    };

    let dry = run(true);
    let sent_dry = home.call_log().len();
    let live = run(false);

    assert_eq!(
        (
            &dry["result"],
            sent_dry,
            &live["result"],
            home.call_log().len()
        ),
        (&input, 0, &input, 1)
    );
    assert_eq!(
        home.calls(live["run"].as_str().unwrap()),
        [
            "target=fake.write_once class=write state=done".to_owned(),
            format!("script=pay state=started review={reviewed}")
        ]
    );
}

#[test]
fn reviews_are_listed_shown_and_withdrawn() {
    let home = Home::fake("");
    let hash = field(&review(&home, "one", "return 1;\n", ""), "review");
    let text_hash = tw_model::ScriptHash::of(b"return 1;\n");

    let list = stdout(&home.tw(&["scripts", "list"]));
    let show = stdout(&home.tw(&["scripts", "show", "one"]));
    let withdrawn = stdout(&home.tw(&["scripts", "withdraw", "one"]));
    let again = home.tw(&["scripts", "withdraw", "one"]);

    let line = format!("name=one kind=script state=reviewed review={hash}\n");
    assert_eq!(
        (list, show, withdrawn, again.status.code(), stderr(&again)),
        (
            line.clone(),
            format!("{line}Description: About one.\nText hash: {text_hash}\nText:\nreturn 1;\n\n"),
            "withdrawn name=one\n".to_owned(),
            Some(1),
            "toolweir: one has no review\n".to_owned()
        )
    );
}

fn schema_of(tool: &str) -> SchemaHash {
    SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}))
}

/// The grant lines `scripts show` prints, without the schema hashes.
fn grants(home: &Home, name: &str) -> Vec<String> {
    let shown = home.tw(&["scripts", "show", name]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    let lines = stdout(&shown);
    let lines = lines.lines().filter(|line| line.starts_with("Grant: "));
    let without_schema = |line: &str| {
        let words = line.split(' ').filter(|word| !word.starts_with("schema="));
        words.collect::<Vec<_>>().join(" ")
    };
    lines.map(without_schema).collect()
}

#[test]
fn each_grant_says_whether_it_can_be_undone_and_when_it_asks() {
    let home = Home::fake("");
    let grant = |tool: &str, more: &str| format!("[[grant]]\ntool = \"fake.{tool}\"\n{more}");
    let more = [
        grant("write_once", ""),
        grant("make_thing", "compensate = { tool = \"undo_thing\" }\n"),
        grant("undo_thing", "ask = \"once\"\n"),
    ];
    review(&home, "pay", "return 1;", &more.concat());

    let without_policy = grants(&home, "pay");
    let entry = |tool: &str, more: &str| {
        let schema = schema_of(tool);
        format!("[server.fake.tool.{tool}]\nschema = \"{schema}\"\n{more}")
    };
    let with = |policy: &[String]| {
        std::fs::write(home.path().join("policy.toml"), policy.concat()).unwrap();
        grants(&home, "pay")
    };
    let by_policy = entry("write_once", "compensate = { tool = \"undo_thing\" }\n");
    let with_policy = with(&[
        by_policy.clone(),
        entry("make_thing", "ask = \"every_time\"\n"),
    ]);
    // A rollback would not call a compensator that policy denies.
    let with_undo_denied = with(&[by_policy, entry("undo_thing", "decision = \"deny\"\n")]);
    // A rollback takes the compensator of policy, which it may call, over that of the grant.
    let with_other_undo = with(&[
        entry("make_thing", "compensate = { tool = \"write_once\" }\n"),
        entry("undo_thing", "decision = \"deny\"\n"),
    ]);

    let undo = r#"undo={"tool":"undo_thing","args":{}}"#;
    assert_eq!(
        [
            without_policy,
            with_policy,
            with_undo_denied,
            with_other_undo
        ],
        [
            [
                "Grant: fake.write_once undo=none_known ask=every_time".to_owned(),
                format!("Grant: fake.make_thing {undo} ask=once"),
                "Grant: fake.undo_thing undo=none_known ask=once".to_owned(),
            ],
            [
                "Grant: fake.write_once undo=declared_in_policy ask=once".to_owned(),
                format!("Grant: fake.make_thing {undo} ask=every_time"),
                "Grant: fake.undo_thing undo=none_known ask=once".to_owned(),
            ],
            [
                "Grant: fake.write_once undo=none_known ask=every_time".to_owned(),
                "Grant: fake.make_thing undo=none_known ask=every_time".to_owned(),
                "Grant: fake.undo_thing undo=none_known ask=denied_by_policy".to_owned(),
            ],
            [
                "Grant: fake.write_once undo=none_known ask=every_time".to_owned(),
                "Grant: fake.make_thing undo=declared_in_policy ask=once".to_owned(),
                "Grant: fake.undo_thing undo=none_known ask=denied_by_policy".to_owned(),
            ]
        ]
    );
}

#[test]
fn a_grant_line_hides_a_secret_stored_after_the_review() {
    let home = Home::fake("");
    let undo = "compensate = { tool = \"undo_thing\", args = { pin = \"s3cret-value-1\" } }\n";
    review(&home, "pay", "return 1;", &format!("{GRANT}{undo}"));
    home.tw_with_stdin(&["secret", "set", "bank"], "s3cret-value-1");
    let policy = "[server.fake.tool.write_once]\nsecrets = [\"bank\"]\n";
    std::fs::write(home.path().join("policy.toml"), policy).unwrap();

    assert_eq!(
        grants(&home, "pay"),
        [
            r#"Grant: fake.write_once undo={"tool":"undo_thing","args":{"pin":"[REDACTED]"}} ask=once"#
        ]
    );
}

#[test]
fn a_text_holding_a_secret_value_is_not_reviewed() {
    let home = Home::fake("");
    home.tw_with_stdin(&["secret", "set", "bank"], "s3cret-value-1");
    let policy = "[server.fake.tool.write_once]\nsecrets = [\"bank\"]\n";
    std::fs::write(home.path().join("policy.toml"), policy).unwrap();
    let manifest = files(&home, "pay", "return 's3cret-value-1';", "");

    let refused = home.tw_on_terminal(&["scripts", "review", &manifest], "y\n");

    assert_eq!(
        (stderr(&refused), stdout(&home.tw(&["scripts", "list"]))),
        (
            "toolweir: the script lines hold the value of secret bank; pass {\"$secret\": \"bank\"} instead\n"
                .to_owned(),
            String::new()
        )
    );
}

#[test]
fn nothing_that_would_be_redacted_is_reviewed() {
    let remote =
        "[servers.remote]\ntransport = \"http\"\nurl = \"http://127.0.0.1:9/mcp?mode=full\"\n";
    let home = Home::fake(remote);
    let refusal = |text: &str, more: &str, describe: &str| {
        let manifest = files(&home, "pay", text, more);
        let written = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(&manifest, written.replace("About pay.", describe)).unwrap();
        let refused = home.tw_on_terminal(&["scripts", "review", &manifest], "y\n");
        (refused.status.code(), stderr(&refused))
    };
    let undo = "compensate = { tool = \"undo_thing\", args = { mode = \"full\" } }\n";
    // The scrubber gives up on escapes this deep and redacts the whole text.
    let deep = format!("return 1; // {}", "\\".repeat(64));

    let refused = [
        refusal("return 'full';", "", "Pays."),
        refusal(&deep, "", "Pays."),
        refusal("return 1;", "", "Pays in full."),
        refusal("return 1;", &format!("{GRANT}{undo}"), "Pays."),
    ];

    let because = |part: &str| {
        let text = format!(
            "toolweir: pay cannot be reviewed: its {part} would not be shown in full. toolweir redacts secrets, every header and query value in servers.toml, and text escaped too deeply to check\n"
        );
        (Some(1), text)
    };
    assert_eq!(
        (refused, stdout(&home.tw(&["scripts", "list"]))),
        (
            ["text", "text", "description", "grant line"].map(because),
            String::new()
        )
    );
}
