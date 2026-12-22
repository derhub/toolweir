#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn run_executes_active_and_staged_scripts_and_rejects_invalid_inputs() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(config_dir.join("scripts")).expect("scripts dir");
    fs::create_dir_all(config_dir.join("staging")).expect("staging dir");

    fs::write(
        config_dir.join("scripts/double_items.toml"),
        "name = \"double_items\"\ndescription = \"Double each number\"\nrequires_mcp = []\n",
    )
    .expect("write manifest");
    fs::write(
        config_dir.join("scripts/double_items.js"),
        "async function run(args) { console.log('doubling', args.nums.length); return args.nums.map((n) => n * 2); }\n",
    )
    .expect("write script");

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let active_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "double_items",
            "--args",
            r#"{"nums":[2,5,9]}"#,
        ])
        .output()
        .expect("run active script");
    assert!(
        active_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&active_out.stderr)
    );
    let active_json: Value = serde_json::from_slice(&active_out.stdout).expect("json stdout");
    assert_eq!(active_json["value"], json!([4, 10, 18]));
    assert_eq!(active_json["logs"], json!(["doubling 3"]));
    assert_eq!(active_json["calls"], json!(["scripts.double_items"]));

    fs::write(
        config_dir.join("staging/draft_sum.json"),
        serde_json::to_string_pretty(&json!({
            "proposal": {
                "name": "draft_sum",
                "description": "Sum numbers in staging",
                "inputs": {},
                "requires_mcp": [],
                "kind": "script",
                "code": "async function run(args) { return (args.a || 0) + (args.b || 0); }"
            },
            "decision": { "decision": "deferred" },
            "staged_at_unix": 1700000000
        }))
        .unwrap(),
    )
    .expect("write staged proposal");

    let missing_active = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "draft_sum",
        ])
        .output()
        .expect("run staged without flag");
    assert!(!missing_active.status.success());
    let missing_err = String::from_utf8_lossy(&missing_active.stderr);
    assert_eq!(
        missing_err,
        format!(
            "Error: active script 'draft_sum' not found in {} (pass --staged to run a draft from staging/)\n",
            config_dir.join("scripts").display()
        )
    );

    let staged_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "draft_sum",
            "--staged",
            "--args",
            r#"{"a":17,"b":25}"#,
        ])
        .output()
        .expect("run staged script");
    assert!(
        staged_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&staged_out.stderr)
    );
    let staged_json: Value = serde_json::from_slice(&staged_out.stdout).expect("staged json");
    assert_eq!(staged_json["value"], json!(42));
    assert!(!config_dir.join("scripts/draft_sum.js").exists());

    let bad_args = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "double_items",
            "--args",
            "{not-json",
        ])
        .output()
        .expect("run bad args");
    assert!(!bad_args.status.success());
    let bad_err = String::from_utf8_lossy(&bad_args.stderr);
    assert_eq!(
        bad_err,
        "Error: invalid --args JSON: {not-json\n\nCaused by:\n    key must be a string at line 1 column 2\n"
    );
}
