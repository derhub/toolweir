#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

const SECRET: &str = "ghp-cli-value-42";

fn policy_with_secret(home: &Home) {
    std::fs::write(
        home.path().join("policy.toml"),
        "[server.fake.tool.write_once]\nsecrets = [\"github\"]\n",
    )
    .unwrap();
}

#[test]
fn call_with_plaintext_secret_is_refused() {
    let home = Home::fake("");
    policy_with_secret(&home);
    let set = home.tw_with_stdin(&["secret", "set", "github"], &format!("{SECRET}\n"));
    assert!(set.status.success(), "{}", stderr(&set));

    let args = format!(r#"{{"body": "token is {SECRET}"}}"#);
    let out = home.tw(&["call", "fake.write_once", &args, "--approve"]);
    let runs = stdout(&home.tw(&["runs", "list"]));

    assert_eq!(
        (
            out.status.code(),
            stderr(&out),
            home.call_log(),
            runs.is_empty()
        ),
        (
            Some(1),
            "toolweir: the arguments hold the value of secret github; pass {\"$secret\": \"github\"} instead\n"
                .to_owned(),
            Vec::<String>::new(),
            true
        )
    );
}

#[test]
fn secret_value_is_bound_and_not_shown() {
    let home = Home::fake("");
    policy_with_secret(&home);
    let set = home.tw_with_stdin(&["secret", "set", "github"], SECRET);
    assert!(set.status.success(), "{}", stderr(&set));

    // Unreviewed tool: approval is required, and a stale pin keeps the secret refused.
    let out = home.tw(&[
        "call",
        "fake.write_once",
        r#"{"token": {"$secret": "github"}}"#,
        "--approve",
    ]);

    assert_eq!(
        (out.status.code(), field(&out, "rule"), home.call_log()),
        (
            Some(1),
            "secret:not_allowed".to_owned(),
            Vec::<String>::new()
        )
    );
}

#[test]
fn test_build_without_file_keystore_never_reaches_the_keychain() {
    let home = Home::fake("");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .args(["runs", "list"])
        .env("TW_HOME", home.path())
        .env_remove("TW_INSECURE_FILE_KEYSTORE")
        .output()
        .unwrap();

    assert_eq!(
        (out.status.code(), stderr(&out)),
        (
            Some(1),
            "toolweir: this toolweir was built with insecure-file-keystore; set TW_INSECURE_FILE_KEYSTORE\n"
                .to_owned()
        )
    );
}

#[test]
fn short_secret_blocks_calls_by_name_but_not_runs() {
    let home = Home::fake("");
    policy_with_secret(&home);
    // Written past `toolweir secret set`, which refuses it, as another tool could.
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let account = format!("github@{}", home.path().canonicalize().unwrap().display());
    std::fs::create_dir_all(home.keystore()).unwrap();
    std::fs::write(
        home.keystore()
            .join(format!("{}.{}", hex("toolweir.tw.secret"), hex(&account))),
        "abc",
    )
    .unwrap();

    let runs = home.tw(&["runs", "list"]);
    let call = home.tw(&["call", "fake.write_once", WRITE_ARGS, "--approve"]);

    assert_eq!(
        (runs.status.code(), call.status.code(), stderr(&call)),
        (
            Some(0),
            Some(1),
            "toolweir: cannot check the arguments against secret github: secret github must be at least 4 bytes, or scrubbing could not find it\n"
                .to_owned()
        )
    );
}
