#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::store::{Store, ToolIndexEntry};
use toolweir::types::AppPaths;

const DRY_RUN_PREVIEW: &str = r##"# Preview (pass --apply to write to config.toml and .env.schema)
[sandbox]
max_loop_iterations = 100000
max_recursion_limit = 128
max_stack_size = 1024
timeout_ms = 30000
upstream_timeout_ms = 15000
max_concurrent_calls = 8
max_log_bytes = 65536
max_result_bytes = 65536
verify_script_integrity = false

[varlock]
bin = "varlock"
enabled = true
mode = "direct"
placeholder_prefix = "__VARLOCK_SECRET_"

[servers.my_github]
transport = "stdio"
command = "npx"
args = [
    "-y",
    "@modelcontextprotocol/server-github",
]
max_retries = 0
retry_backoff_ms = 200
circuit_breaker_threshold = 0
circuit_breaker_cooldown_ms = 30000
allow_tools = []
deny_tools = []
confirm_tools = []
required = false
lazy = false
max_calls_per_minute = 0

[servers.my_github.env]
GITHUB_PERSONAL_ACCESS_TOKEN = "${MY_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN}"
LOG_LEVEL = "info"

[servers.remote_api]
transport = "http"
url = "https://mcp.example.com/mcp"
max_retries = 0
retry_backoff_ms = 200
circuit_breaker_threshold = 0
circuit_breaker_cooldown_ms = 30000
allow_tools = []
deny_tools = []
confirm_tools = []
required = false
lazy = false
max_calls_per_minute = 0

[servers.remote_api.headers]
Authorization = "Bearer ${REMOTE_API_AUTHORIZATION}"
X-API-Key = "${REMOTE_API_X_API_KEY}"

[profiles]

# Secret keys to add to .env.schema:
MY_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN=
REMOTE_API_AUTHORIZATION=
REMOTE_API_X_API_KEY=
"##;

const MIGRATED_CONFIG: &str = r##"[sandbox]
max_loop_iterations = 100000
max_recursion_limit = 128
max_stack_size = 1024
timeout_ms = 30000
upstream_timeout_ms = 15000
max_concurrent_calls = 8
max_log_bytes = 65536
max_result_bytes = 65536
verify_script_integrity = false

[varlock]
bin = "varlock"
enabled = true
mode = "direct"
placeholder_prefix = "__VARLOCK_SECRET_"

[servers.my_github]
transport = "stdio"
command = "npx"
args = [
    "-y",
    "@modelcontextprotocol/server-github",
]
max_retries = 0
retry_backoff_ms = 200
circuit_breaker_threshold = 0
circuit_breaker_cooldown_ms = 30000
allow_tools = []
deny_tools = []
confirm_tools = []
required = false
lazy = false
max_calls_per_minute = 0

[servers.my_github.env]
GITHUB_PERSONAL_ACCESS_TOKEN = "${MY_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN}"
LOG_LEVEL = "info"

[servers.remote_api]
transport = "http"
url = "https://mcp.example.com/mcp"
max_retries = 0
retry_backoff_ms = 200
circuit_breaker_threshold = 0
circuit_breaker_cooldown_ms = 30000
allow_tools = []
deny_tools = []
confirm_tools = []
required = false
lazy = false
max_calls_per_minute = 0

[servers.remote_api.headers]
Authorization = "Bearer ${REMOTE_API_AUTHORIZATION}"
X-API-Key = "${REMOTE_API_X_API_KEY}"

[profiles]
"##;

const APPENDED_LINEAR: &str = r#"
[servers.linear]
transport = "http"
url = "https://mcp.linear.app/mcp"
max_retries = 0
retry_backoff_ms = 200
circuit_breaker_threshold = 0
circuit_breaker_cooldown_ms = 30000
allow_tools = []
deny_tools = []
confirm_tools = []
required = false
lazy = false
max_calls_per_minute = 0

[servers.linear.headers]
Authorization = "Bearer ${LINEAR_AUTHORIZATION}"
"#;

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
    assert_eq!(dry_stdout, DRY_RUN_PREVIEW);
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
    assert_eq!(cfg_text, MIGRATED_CONFIG);

    let schema_text = fs::read_to_string(config_dir.join(".env.schema")).expect("read schema");
    assert_eq!(
        schema_text,
        "# toolweir Varlock secret schema\n# @sensitive\nMY_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN=\n# @sensitive\nREMOTE_API_AUTHORIZATION=\n# @sensitive\nREMOTE_API_X_API_KEY=\n"
    );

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
    assert_eq!(
        oc_stdout,
        format!(
            "Added 1 server(s) to {} (skipped 1 existing).\nAdded 1 secret key(s) to {}: LINEAR_AUTHORIZATION\n",
            config_dir.join("config.toml").display(),
            config_dir.join(".env.schema").display()
        )
    );

    let cfg_after = fs::read_to_string(config_dir.join("config.toml")).expect("read config after");
    assert_eq!(cfg_after, format!("{MIGRATED_CONFIG}{APPENDED_LINEAR}"));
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
    let runs: Vec<(&Value, &Value)> = arr.iter().map(|r| (&r["succeeded"], &r["calls"])).collect();
    assert_eq!(runs, vec![(&json!(true), &json!(["scripts.invoice_sync"]))]);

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
    let ms = human_text
        .split_once("p50=")
        .and_then(|(_, rest)| rest.split_once("ms"))
        .map(|(ms, _)| ms)
        .expect("latency");
    assert_eq!(
        (
            ms.parse::<u64>().is_ok(),
            human_text.replace(&format!("{ms}ms"), "<ms>")
        ),
        (
            true,
            "Latency (last 1 runs): p50=<ms>, p95=<ms>\n#1 [OK ] <ms>  scripts.invoice_sync\n"
                .to_owned()
        )
    );
}
