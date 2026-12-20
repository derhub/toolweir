use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::AppPaths;
use toolweir::doctor::{CheckStatus, run_doctor};
use toolweir::upstream::RmcpUpstreamConnector;

#[tokio::test]
async fn doctor_passes_with_warn_when_varlock_binary_missing_and_never_leaks_secrets() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    fs::write(
        paths.config_file(),
        r#"
[varlock]
bin = "/nonexistent/varlock"
enabled = true
"#,
    )
    .expect("write config");

    let env = BTreeMap::from([(
        "SECRET_VAL".to_owned(),
        "super_secret_should_never_print".to_owned(),
    )]);
    let report = run_doctor(&paths, &RmcpUpstreamConnector, Some(&env)).await;

    assert!(report.ok);
    let statuses: Vec<(&str, CheckStatus)> = report
        .checks
        .iter()
        .map(|c| (c.name.as_str(), c.status))
        .collect();
    assert_eq!(
        statuses,
        vec![
            ("config", CheckStatus::Ok),
            ("varlock", CheckStatus::Warn),
            ("store", CheckStatus::Ok),
            ("upstreams", CheckStatus::Ok),
        ]
    );
    let human = report.format_human();
    assert!(!human.contains("super_secret_should_never_print"));
}

#[test]
fn compiled_binary_doctor_json_exits_0_when_healthy_and_1_on_missing_secret() {
    let dir = tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&cfg_dir).expect("mkdir");
    let bin = env!("CARGO_BIN_EXE_toolweir");

    // 1. Healthy config -> exit 0 + valid JSON report.
    fs::write(cfg_dir.join("config.toml"), "[varlock]\nenabled = false\n")
        .expect("write healthy config");

    let ok_out = Command::new(bin)
        .args([
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--json",
        ])
        .output()
        .expect("run doctor ok");
    assert!(ok_out.status.success());
    let parsed_ok: Value = serde_json::from_slice(&ok_out.stdout).expect("json");
    assert_eq!(parsed_ok["ok"], json!(true));

    // 2. Config referencing missing secret -> exit 1 + config check fails.
    fs::write(
        cfg_dir.join("config.toml"),
        r#"
[varlock]
enabled = false

[servers.stripe]
transport = "http"
url = "https://mcp.stripe.com"
headers = { Authorization = "Bearer ${MISSING_STRIPE_KEY}" }
"#,
    )
    .expect("write failing config");

    let fail_out = Command::new(bin)
        .args([
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--json",
        ])
        .output()
        .expect("run doctor fail");
    assert!(!fail_out.status.success());
    let parsed_fail: Value = serde_json::from_slice(&fail_out.stdout).expect("json");
    assert_eq!(parsed_fail["ok"], json!(false));
    assert_eq!(parsed_fail["checks"][0]["name"], json!("config"));
    assert_eq!(parsed_fail["checks"][0]["status"], json!("fail"));
    assert!(
        parsed_fail["checks"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("MISSING_STRIPE_KEY")
    );
}
