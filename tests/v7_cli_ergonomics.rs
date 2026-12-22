use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::store::{Store, ToolIndexEntry};
use toolweir::types::AppPaths;

#[test]
fn import_mcp_migrates_claude_and_opencode_configs_without_plaintext_secrets() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&config_dir).expect("cfg dir");

    let claude_path = dir.path().join("claude.mcp.json");
    fs::write(
        &claude_path,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "my-github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {
                        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_super_secret_plaintext_123",
                        "LOG_LEVEL": "info"
                    }
                },
                "remote-api": {
                    "url": "https://mcp.example.com/mcp",
                    "headers": {
                        "Authorization": "Bearer sk_live_plaintext_999",
                        "X-API-Key": "raw_api_key_555"
                    }
                },
                "toolweir": {
                    "command": "toolweir",
                    "args": ["serve"]
                }
            }
        }))
        .unwrap(),
    )
    .expect("write claude json");

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let dry_run = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "import-mcp",
            claude_path.to_str().unwrap(),
        ])
        .output()
        .expect("dry run");
    assert!(dry_run.status.success());
    let dry_stdout = String::from_utf8_lossy(&dry_run.stdout);
    assert!(dry_stdout.contains("my_github"));
    assert!(dry_stdout.contains("${MY_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN}"));
    assert!(dry_stdout.contains("Bearer ${REMOTE_API_AUTHORIZATION}"));
    assert!(dry_stdout.contains("${REMOTE_API_X_API_KEY}"));
    assert!(!dry_stdout.contains("ghp_super_secret_plaintext_123"));
    assert!(!dry_stdout.contains("sk_live_plaintext_999"));
    assert!(!dry_stdout.contains("raw_api_key_555"));
    assert!(!config_dir.join("config.toml").exists());

    let apply_claude = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "import-mcp",
            claude_path.to_str().unwrap(),
            "--apply",
        ])
        .output()
        .expect("apply claude");
    assert!(
        apply_claude.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply_claude.stderr)
    );

    let cfg_text = fs::read_to_string(config_dir.join("config.toml")).expect("read config");
    assert!(cfg_text.contains("[servers.my_github]"));
    assert!(cfg_text.contains("[servers.remote_api]"));
    assert!(!cfg_text.contains("[servers.toolweir]"));
    assert!(cfg_text.contains("LOG_LEVEL = \"info\""));
    assert!(!cfg_text.contains("ghp_super_secret_plaintext_123"));
    assert!(!cfg_text.contains("sk_live_plaintext_999"));
    assert!(!cfg_text.contains("raw_api_key_555"));

    let schema_text = fs::read_to_string(config_dir.join(".env.schema")).expect("read schema");
    assert!(schema_text.contains("MY_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN="));
    assert!(schema_text.contains("REMOTE_API_AUTHORIZATION="));
    assert!(schema_text.contains("REMOTE_API_X_API_KEY="));
    assert!(!schema_text.contains("ghp_super_secret_plaintext_123"));

    let opencode_path = dir.path().join("opencode.json");
    fs::write(
        &opencode_path,
        serde_json::to_string_pretty(&json!({
            "mcp": {
                "my-github": {
                    "type": "local",
                    "command": ["should-not-overwrite"]
                },
                "linear": {
                    "type": "remote",
                    "url": "https://mcp.linear.app/mcp",
                    "headers": {
                        "Authorization": "Bearer lin_api_secret_777"
                    }
                }
            }
        }))
        .unwrap(),
    )
    .expect("write opencode");

    let apply_oc = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "import-mcp",
            opencode_path.to_str().unwrap(),
            "--apply",
        ])
        .output()
        .expect("apply opencode");
    assert!(apply_oc.status.success());
    let oc_stdout = String::from_utf8_lossy(&apply_oc.stdout);
    assert!(oc_stdout.contains("Added 1 server(s)"));
    assert!(oc_stdout.contains("skipped 1 existing"));

    let cfg_after = fs::read_to_string(config_dir.join("config.toml")).expect("read config after");
    assert!(cfg_after.contains("[servers.linear]"));
    assert!(!cfg_after.contains("should-not-overwrite"));
    assert!(!cfg_after.contains("lin_api_secret_777"));
}

#[test]
fn search_and_history_cli_report_indexed_assets_and_execution_records() {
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

    fs::write(
        config_dir.join("scripts/invoice_sync.toml"),
        "name = \"invoice_sync\"\ndescription = \"Sync unpaid stripe invoices\"\nrequires_mcp = []\n",
    )
    .expect("manifest");
    fs::write(
        config_dir.join("scripts/invoice_sync.js"),
        "async function run(args) { return { synced: args.count || 1 }; }\n",
    )
    .expect("script");

    let store = Store::open(&paths.db_file()).expect("store");
    store
        .replace_tools(&[ToolIndexEntry {
            server: "stripe".to_owned(),
            name: "list_invoices".to_owned(),
            description: "List stripe invoices".to_owned(),
            signature: "mcp.stripe.list_invoices(args: { status?: string })".to_owned(),
        }])
        .expect("index tool");

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let search_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "search",
            "invoices",
            "--json",
        ])
        .output()
        .expect("search cli");
    assert!(search_out.status.success());
    let hits: Value = serde_json::from_slice(&search_out.stdout).expect("search json");
    assert_eq!(hits[0]["kind"], json!("script"));
    assert_eq!(hits[0]["name"], json!("invoice_sync"));
    assert_eq!(hits[1]["kind"], json!("tool"));
    assert_eq!(hits[1]["name"], json!("list_invoices"));

    let run_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "invoice_sync",
            "--args",
            r#"{"count":4}"#,
        ])
        .output()
        .expect("run cli");
    assert!(run_out.status.success());

    let history_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "history",
            "--json",
            "--limit",
            "5",
        ])
        .output()
        .expect("history cli");
    assert!(history_out.status.success());
    let records: Value = serde_json::from_slice(&history_out.stdout).expect("history json");
    let arr = records.as_array().expect("records array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["succeeded"], json!(true));
    assert_eq!(arr[0]["calls"], json!(["scripts.invoice_sync"]));

    let history_human = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "history",
        ])
        .output()
        .expect("history human");
    assert!(history_human.status.success());
    let human_text = String::from_utf8_lossy(&history_human.stdout);
    assert!(human_text.contains("[OK ]"));
    assert!(human_text.contains("scripts.invoice_sync"));
}
