//! "Keep this": a script an agent ran becomes one that agents run by name, once the user says so
//! on a terminal.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use serde_json::{Value, json};
use tw_model::{SchemaHash, ScriptHash};

const MAKE: &str = r#"const { n = 1 } = typeof input === "undefined" ? {} : input;
const made = await tw.call("fake.make_thing", { n });
return made.structuredContent.id;
"#;
const UNDO_MAKE: &str = r#"fake.make_thing={ tool = "undo_thing", args = { id = "$result/id" } }"#;
const DESCRIBE: &str = "What the script does and the input it takes, for agents that search: ";
const KEEP: [&str; 4] = ["--name", "daily", "--description", "Makes the thing."];

/// Runs `code` as an agent does and approves each write it asks about; the run.
fn run_approved(home: &Home, code: &str) -> String {
    let mut mcp = home.mcp(&[], &[]).initialize();
    let mut answer = mcp.execute(code);
    let run = answer["run"].as_str().unwrap().to_owned();
    while answer["status"] == "awaiting_approval" {
        let call = answer["waitingFor"]["call"].as_str().unwrap().to_owned();
        let approved = home.tw_on_terminal(&["approve", &run, &call], "y\n");
        assert!(approved.status.success(), "{}", stderr(&approved));
        let text = mcp.call("execute", json!({ "run": run })).unwrap();
        answer = serde_json::from_str(&text).unwrap();
    }
    assert_eq!(answer["status"], "completed", "{answer}");
    run
}

/// `toolweir scripts keep <run>` with [`KEEP`] and `more`.
fn keep_args<'a>(run: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    [&["scripts", "keep", run], &KEEP[..], more].concat()
}

/// Gives the home a server with the credential `cred-value-9`. It is written in servers.toml and
/// not a secret of the vault, which would refuse the text.
fn add_credential(home: &Home) {
    let path = home.path().join("servers.toml");
    let remote = "[servers.remote]\ntransport = \"http\"\nurl = \"http://127.0.0.1:9/mcp?key=cred-value-9\"\n";
    let servers = std::fs::read_to_string(&path).unwrap();
    std::fs::write(path, servers + remote).unwrap();
}

fn schema_of(tool: &str) -> SchemaHash {
    SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}))
}

#[test]
fn a_kept_run_becomes_a_script_that_does_not_ask_again() {
    let home = Home::fake("");
    let run = run_approved(&home, MAKE);

    let kept = home.tw_on_terminal(&keep_args(&run, &["--undo", UNDO_MAKE]), "y\n");
    assert!(kept.status.success(), "{}", stderr(&kept));
    let mut next_day = home.mcp(&[], &[]).initialize();
    let mut by_name = |n: u32| {
        let args = json!({ "script": "daily", "input": { "n": n } });
        let answer: Value = serde_json::from_str(&next_day.call("execute", args).unwrap()).unwrap();
        (answer["status"].clone(), answer["result"].clone())
    };

    assert_eq!(
        ([by_name(2), by_name(3)], home.call_log()),
        (
            [
                (json!("completed"), json!("thing-2")),
                (json!("completed"), json!("thing-3"))
            ],
            vec![
                r#"make_thing {"n": 1}"#.to_owned(),
                r#"make_thing {"n": 2}"#.to_owned(),
                r#"make_thing {"n": 3}"#.to_owned(),
            ]
        )
    );
}

#[test]
fn the_review_says_what_the_run_did() {
    let home = Home::fake_env("READ_ONLY = \"read_thing\"", "");
    let code = r#"await tw.call("fake.read_thing", {});
await tw.call("fake.write_once", {});
await tw.call("fake.make_thing", { n: 1 });
"#;
    let run = run_approved(&home, code);
    let args = keep_args(&run, &["--undo", UNDO_MAKE]);

    let first = home.tw_on_terminal(&args, "y\n");
    let entry = format!(
        "[server.fake.tool.read_thing]\nclass = \"read\"\nschema = \"{}\"\n",
        schema_of("read_thing")
    );
    std::fs::write(home.path().join("policy.toml"), &entry).unwrap();
    let once = [&args[..], &["--once", "fake.write_once"]].concat();
    let second = home.tw_on_terminal(&once, "y\n");

    let shown = |origin: &str, read_asks: &str, write_asks: &str| {
        format!(
            "\n--- toolweir approval request ---\nApprove the script daily?\nFrom run {run}\n{origin}\
             Any agent may then run exactly this text, with any input it chooses. It makes the granted calls with whatever arguments it makes of that input. One with ask=once is sent without asking you again, one with ask=every_time asks each time.\n\
             Description: Makes the thing.\nText hash: {}\n\
             Grant: fake.make_thing schema={} undo={{\"tool\":\"undo_thing\",\"args\":{{\"id\":\"$result/id\"}}}} ask=once\n\
             Grant: fake.read_thing schema={} undo=none_known ask={read_asks}\n\
             Grant: fake.write_once schema={} undo=none_known ask={write_asks}\n\
             Text:\n{code}\nApprove? [y/N]: ",
            ScriptHash::of(code.as_bytes()),
            schema_of("make_thing"),
            schema_of("read_thing"),
            schema_of("write_once"),
        )
    };
    let to_add = format!(
        "fake.read_thing asks every time as a write: only its server says that it reads. If you know that it does, have this in policy.toml:\n{entry}"
    );
    assert_eq!(
        [stderr(&first), stderr(&second)],
        [
            shown(&to_add, "every_time", "every_time"),
            shown("Replaces the current review of daily\n", "once", "once"),
        ]
    );
}

#[test]
fn only_a_yes_on_the_terminal_keeps_a_script() {
    let home = Home::fake("");
    let run = run_approved(&home, MAKE);
    let args = keep_args(&run, &[]);

    let declined = home.tw_on_terminal(&args, "n\n");
    let piped = home.tw_with_stdin(&args, "y\n");

    let not_reviewed = (Some(1), "not_reviewed name=daily\n".to_owned());
    assert_eq!(
        (
            [&declined, &piped].map(|out| (out.status.code(), stdout(out))),
            stdout(&home.tw(&["scripts", "list"]))
        ),
        ([not_reviewed.clone(), not_reviewed], String::new())
    );
}

#[test]
fn what_undoes_a_write_is_checked_before_the_question() {
    let home = Home::fake("");
    let run = run_approved(&home, MAKE);
    let refusal = |undo: &[&str]| {
        let refused = home.tw_on_terminal(&keep_args(&run, undo), "y\n");
        stderr(&refused).lines().next().unwrap().to_owned()
    };

    assert_eq!(
        [
            refusal(&["--undo", "fake.make_thing"]),
            refusal(&["--undo", r#"fake.make_thing={ tool = "fake.undo_thing" }"#]),
            refusal(&["--undo", UNDO_MAKE, "--undo", UNDO_MAKE]),
            refusal(&["--undo", r#"fake.make_thing={ tool = "undo_thign" }"#]),
        ],
        [
            r#"toolweir: --undo "fake.make_thing" must be <server>.<tool>=<call>"#,
            r#"toolweir: daily cannot be reviewed: invalid review manifest: compensate.tool "fake.undo_thing" of fake.make_thing must be written without the server name, as "undo_thing""#,
            "toolweir: --undo names fake.make_thing more than once",
            "toolweir: daily cannot be reviewed: fake.undo_thign, which reverses fake.make_thing, is not listed by its server",
        ]
    );
}

#[test]
fn a_description_left_out_is_asked_for_on_the_terminal() {
    let home = Home::fake("");
    let run = run_approved(&home, "return 1;");
    let args = ["scripts", "keep", &run, "--name", "daily"];

    let piped = home.tw_with_stdin(&args, "It's $(mine).\ny\n");
    let kept = home.tw_typing(
        &args,
        "",
        &[(DESCRIBE, "It's $(mine).\n"), (APPROVE, "y\n")],
    );
    let shown = stdout(&home.tw(&["scripts", "show", "daily"]));

    assert_eq!(
        (
            (piped.status.code(), stderr(&piped)),
            stderr(&kept).lines().next().unwrap(),
            shown.lines().nth(1).unwrap(),
        ),
        (
            (
                Some(1),
                "toolweir: pass --description, or answer on a terminal\n".to_owned()
            ),
            "What the script does and the input it takes, for agents that search: ",
            "Description: It's $(mine).",
        )
    );
}

#[test]
fn a_description_pasted_with_more_lines_keeps_nothing() {
    let home = Home::fake("");
    let run = run_approved(&home, "return 1;");

    let pasted = home.tw_typing(
        &["scripts", "keep", &run, "--name", "daily"],
        "",
        &[(DESCRIBE, "Line one.\ny\n"), (APPROVE, "n\n")],
    );

    assert_eq!(
        (
            pasted.status.code(),
            stdout(&pasted),
            stderr(&pasted),
            stdout(&home.tw(&["scripts", "list"]))
        ),
        (
            Some(1),
            String::new(),
            "What the script does and the input it takes, for agents that search: toolweir: the description must be one line, but more lines followed it; enter one line or pass --description\n"
                .to_owned(),
            String::new()
        )
    );
}

#[test]
fn a_yes_typed_before_the_question_does_not_answer_it() {
    let home = Home::fake("");
    let run = run_approved(&home, MAKE);

    let declined = home.tw_typing(&keep_args(&run, &[]), "y\nyes\ny", &[(APPROVE, "\n")]);

    assert_eq!(
        (
            declined.status.code(),
            stdout(&declined),
            stdout(&home.tw(&["scripts", "list"]))
        ),
        (
            Some(1),
            "not_reviewed name=daily\n".to_owned(),
            String::new()
        )
    );
}

#[test]
fn the_agent_is_told_the_commands_of_this_home() {
    let home = Home::fake("");
    let mut mcp = home.mcp(&[], &[]).initialize();

    let tools = mcp.request("tools/list", json!({})).unwrap();

    let execute = &tools["result"]["tools"][1];
    let code = execute["inputSchema"]["properties"]["code"]["description"]
        .as_str()
        .unwrap();
    let told = format!("{} {code}", execute["description"]).replace(&home.toolweir(), "TW");
    let commands: Vec<&str> = told
        .split('`')
        .filter(|quoted| {
            quoted.contains("toolweir")
                || quoted.starts_with("TW ")
                || quoted.starts_with("--undo '")
                || quoted.starts_with("--once")
        })
        .collect();
    assert_eq!(
        commands,
        [
            "TW signal <run> <name> <json>",
            "TW approve <run> <call>",
            "TW resolve <run> <call> done|not-done",
            "TW oauth login <waitingFor.login>",
            "TW resume <run>",
            "TW scripts keep <run> --name <name>",
            r#"--undo '<server.tool>={ tool = "<undo tool>", args = { id = "$result/id" } }'"#,
            "--once '<server.tool>'",
        ]
    );
    let quoting = [
        r"Inside the quotes of `--undo` write each `'` as `'\''`.",
        "Do not give the command if <name> or a tool name in it has a character outside [A-Za-z0-9_.-].",
    ];
    assert_eq!(quoting.map(|rule| code.contains(rule)), [true, true]);
}

#[test]
fn a_shown_script_hides_a_credential_configured_after_the_review() {
    let home = Home::fake("");
    let run = run_approved(&home, "return 1; // cred-value-9");
    let kept = home.tw_on_terminal(&keep_args(&run, &[]), "y\n");
    assert!(kept.status.success(), "{}", stderr(&kept));
    add_credential(&home);

    let shown = stdout(&home.tw(&["scripts", "show", "daily"]));

    let (_, text) = shown.split_once("Text:\n").unwrap();
    assert_eq!(text, "return 1; // [REDACTED]\n");
}

#[test]
fn a_run_whose_text_would_not_be_shown_in_full_is_not_kept() {
    let home = Home::fake("");
    let run = run_approved(&home, "return 1; // cred-value-9");
    add_credential(&home);

    let refused = home.tw_on_terminal(&keep_args(&run, &[]), "y\n");

    assert_eq!(
        (
            stderr(&refused),
            stdout(&home.tw(&["scripts", "list"]))
        ),
        (
            "toolweir: daily cannot be reviewed: its text would not be shown in full. toolweir redacts secrets, every header and query value in servers.toml, and text escaped too deeply to check\n".to_owned(),
            String::new()
        )
    );
}
