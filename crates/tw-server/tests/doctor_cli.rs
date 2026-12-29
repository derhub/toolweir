//! `toolweir validate` and `toolweir doctor`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Output;

use common::*;
use serde_json::{Value, json};

fn shown(out: &Output) -> (String, String, Option<i32>) {
    (stdout(out), stderr(out), out.status.code())
}

fn write(home: &Home, name: &str, text: &str) -> String {
    let path = home.path().join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

fn manifest(home: &Home, name: &str, script: &str) -> String {
    write(home, &format!("{name}.js"), script);
    let text = format!("name = \"{name}\"\ndescription = \"d\"\nfile = \"{name}.js\"\n");
    write(home, &format!("{name}.toml"), &text)
}

#[test]
fn validate_checks_the_files_and_opens_nothing() {
    let home = Home::servers("");
    let good = manifest(&home, "good", "return await tw.input.a;");
    let bad = manifest(&home, "bad", "const = 1;");
    let missing = home.path().join("none.toml").to_str().unwrap().to_owned();

    let files = home.tw(&["validate"]);
    let all = home.tw(&["validate", "--json", &good, &bad, &missing]);

    assert_eq!(
        shown(&files),
        (
            "ok    servers.toml: 0 servers\nok    policy.toml: read\nok    secrets.toml: read\n"
                .to_owned(),
            String::new(),
            Some(0)
        )
    );
    assert_eq!(all.status.code(), Some(1));
    let mut report: Value = serde_json::from_str(&stdout(&all)).unwrap();
    let detail = report["checks"][4]["detail"].take();
    assert!(
        detail.as_str().unwrap().starts_with("SyntaxError"),
        "{detail}"
    );
    assert_eq!(
        report,
        json!({"ok": false, "checks": [
            {"name": "servers.toml", "status": "ok", "detail": "0 servers"},
            {"name": "policy.toml", "status": "ok", "detail": "read"},
            {"name": "secrets.toml", "status": "ok", "detail": "read"},
            {"name": good, "status": "ok", "detail": "script good"},
            {"name": bad, "status": "fail", "detail": null},
            {"name": missing, "status": "fail",
             "detail": format!("failed to read {missing}: No such file or directory (os error 2)")},
        ]})
    );
    assert!(!home.path().join("tw.db").exists());
    assert!(!home.keystore().exists());
}

#[test]
fn doctor_finds_what_a_broken_file_hides() {
    let home = Home::servers("[servers.a]\ntransport = \"stdio\"\n");
    write(&home, "policy.toml", "[nope]\n");

    let out = home.tw(&["doctor"]);

    let (text, errors, code) = shown(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!((errors.as_str(), code, lines.len()), ("", Some(1), 3));
    assert!(
        lines[0].starts_with("fail  servers.toml: invalid servers file: line 1: "),
        "{text}"
    );
    assert!(lines[1].starts_with("fail  policy.toml: "), "{text}");
    assert_eq!(lines[2], "ok    secrets.toml: read");
}

#[test]
fn doctor_asks_every_server_and_makes_no_store() {
    let home = Home::fake_env(
        "API = \"${secret:unset_one}\"",
        "[servers.gone]\ntransport = \"stdio\"\ncommand = \"/nonexistent/server\"\n",
    );

    let before = home.tw(&["doctor"]);
    let is_new = !home.path().join("tw.db").exists();
    let set = home.tw_with_stdin(&["secret", "set", "unset_one"], "a-secret-value");
    assert!(set.status.success());
    let listed = home.tw(&["runs", "list"]);
    assert!(listed.status.success());
    let after = home.tw(&["doctor", "--json"]);

    let (text, errors, code) = shown(&before);
    let lines: Vec<&str> = text.lines().collect();
    let dir = home.path().canonicalize().unwrap();
    assert_eq!((errors.as_str(), code, is_new), ("", Some(1), true));
    assert_eq!(
        lines[..5],
        [
            "ok    servers.toml: 2 servers",
            "ok    policy.toml: read",
            "ok    secrets.toml: read",
            "note  store: none yet; the first command that needs one makes it",
            &format!(
                "fail  secrets: not set: unset_one (secrets are kept per home; this is '{}')",
                dir.display()
            ),
        ]
    );
    assert!(lines[5].starts_with("fail  server fake: "), "{text}");
    assert!(lines[6].starts_with("fail  server gone: "), "{text}");

    let report: Value = serde_json::from_str(&stdout(&after)).unwrap();
    let checks = report["checks"].as_array().unwrap();
    assert_eq!(
        checks[3..6],
        [
            json!({"name": "store", "status": "ok", "detail": "opens with its keys"}),
            json!({"name": "secrets", "status": "ok", "detail": "1 named, each has a value"}),
            json!({"name": "server fake", "status": "ok", "detail": "9 tools"}),
        ]
    );
    assert_eq!(
        (checks[6]["status"].clone(), report["ok"].clone()),
        (json!("fail"), json!(false))
    );
    assert!(!stdout(&after).contains("a-secret-value"));
    assert_eq!(home.call_log(), Vec::<String>::new());
}

#[test]
fn a_compensator_on_a_server_of_servers_toml_is_found_before_a_rollback() {
    let home = Home::fake("[servers.mail]\ntransport = \"stdio\"\ncommand = \"x\"\n");
    let policy = |tool: &str| {
        let text = format!("[server.fake.tool.do_thing]\ncompensate = {{ tool = \"{tool}\" }}\n");
        write(&home, "policy.toml", &text);
        let policy = stdout(&home.tw(&["validate"]));
        let runs = home.tw(&["runs", "list"]);
        (
            policy.lines().nth(1).unwrap().to_owned(),
            stderr(&runs),
            runs.status.code(),
        )
    };
    let refused = |why: &str| {
        (
            format!("fail  policy.toml: invalid policy file: {why}"),
            format!("toolweir: invalid policy file: {why}\n"),
            Some(1),
        )
    };

    assert_eq!(
        [
            policy("fake.undo_thing"),
            policy("mail.undo_thing"),
            policy("undo_thing")
        ],
        [
            refused(
                "compensate.tool \"fake.undo_thing\" of fake.do_thing must be written without the server name, as \"undo_thing\""
            ),
            refused(
                "compensate.tool \"mail.undo_thing\" of fake.do_thing must be a tool of fake, not of mail"
            ),
            ("ok    policy.toml: read".to_owned(), String::new(), Some(0)),
        ]
    );
}
