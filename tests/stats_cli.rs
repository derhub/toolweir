#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::store::Store;
use toolweir::types::AppPaths;

#[test]
fn stats_cli_reports_call_counts_sequences_and_promotion_candidates() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let paths = AppPaths {
        config_dir: config_dir.clone(),
        data_dir: data_dir.clone(),
        project_dir: None,
        profile: None,
    };
    paths.ensure_dirs().expect("dirs");

    let store = Store::open(&paths.db_file()).expect("store");
    let seq = vec![
        "mcp.stripe.list_invoices".to_owned(),
        "mcp.slack.post_message".to_owned(),
    ];
    store.record_call_sequence(&seq, true).expect("run 1");
    store.record_call_sequence(&seq, true).expect("run 2");
    store
        .record_call_sequence(&["mcp.github.get_issue".to_owned()], false)
        .expect("failed run");

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let json_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "stats",
            "--json",
            "--limit",
            "5",
        ])
        .output()
        .expect("stats json");
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );

    let report: Value = serde_json::from_slice(&json_out.stdout).expect("valid json");
    assert_eq!(report["active_scripts"], json!(0));
    assert_eq!(report["active_skills"], json!(0));
    assert_eq!(report["staged_proposals"], json!(0));
    assert_eq!(report["telemetry"]["total_runs"], json!(3));
    assert_eq!(report["telemetry"]["succeeded_runs"], json!(2));
    assert_eq!(report["telemetry"]["failed_runs"], json!(1));
    assert_eq!(
        report["telemetry"]["top_calls"],
        json!([
            { "call": "mcp.slack.post_message", "count": 2 },
            { "call": "mcp.stripe.list_invoices", "count": 2 },
            { "call": "mcp.github.get_issue", "count": 1 }
        ])
    );
    assert_eq!(
        report["telemetry"]["top_sequences"],
        json!([
            {
                "steps": ["mcp.stripe.list_invoices", "mcp.slack.post_message"],
                "run_count": 2,
                "promotion_candidate": true
            }
        ])
    );

    let human_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "stats",
        ])
        .output()
        .expect("stats human");
    assert!(human_out.status.success());
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert_eq!(
        human,
        "Assets: 0 script(s), 0 skill(s), 0 staged\nRuns: 3 total (2 succeeded, 1 failed)\n\nTop calls:\n     2  mcp.slack.post_message\n     2  mcp.stripe.list_invoices\n     1  mcp.github.get_issue\n\nTop sequences:\n     2x  mcp.stripe.list_invoices -> mcp.slack.post_message [candidate]\n"
    );
}
