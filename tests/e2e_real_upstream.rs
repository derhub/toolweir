use std::fs;
use std::process::Command as StdCommand;

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ContentBlock};
use rmcp::transport::TokioChildProcess;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;

const REAL_STDIO_UPSTREAM_PY: &str = r#"
import json, os, sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "real-py-upstream", "version": "0.1.0"},
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "echo_env",
                        "description": "Echo message and upstream secret to verify injection and scrubbing",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"msg": {"type": "string"}},
                            "required": ["msg"],
                        },
                    }
                ]
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "tools/call":
        args = msg.get("params", {}).get("arguments", {})
        payload = {
            "input": args.get("msg"),
            "received_secret": os.environ.get("UPSTREAM_API_KEY", ""),
        }
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "isError": False,
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#;

fn text_from_result(content: &[ContentBlock]) -> String {
    content
        .iter()
        .filter_map(|c| match c {
            ContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn real_binary_connects_to_real_child_upstream_injects_and_scrubs_secrets() {
    let dir = tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&cfg_dir).expect("mkdir");

    let upstream_script = dir.path().join("upstream_mcp.py");
    fs::write(&upstream_script, REAL_STDIO_UPSTREAM_PY).expect("write upstream script");

    let config_toml = format!(
        r#"
[varlock]
enabled = false

[servers.upstream_demo]
transport = "stdio"
command = "python3"
args = ["{}"]
env = {{ UPSTREAM_API_KEY = "${{UPSTREAM_API_KEY}}" }}
"#,
        upstream_script.display()
    );
    fs::write(cfg_dir.join("config.toml"), config_toml).expect("write config");

    let bin = env!("CARGO_BIN_EXE_toolweir");
    let secret = "real_e2e_secret_98765";

    // 1. Real `toolweir doctor --json` verifies upstream connectivity and does not leak secret.
    let doctor_out = StdCommand::new(bin)
        .env("UPSTREAM_API_KEY", secret)
        .args([
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "doctor",
            "--json",
        ])
        .output()
        .expect("run doctor");
    assert!(
        doctor_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(!doctor_stdout.contains(secret));
    let doctor_json: Value = serde_json::from_str(&doctor_stdout).expect("doctor json");
    assert_eq!(doctor_json["ok"], json!(true));
    assert_eq!(
        doctor_json["checks"][3]["detail"],
        json!("connected to 1 server(s), indexed 1 tool(s)")
    );

    // 2. Real `toolweir serve` binary spawns real Python MCP upstream, indexes tool, executes JS,
    //    and scrubs echoed secret before returning to MCP client.
    let mut cmd = Command::new(bin);
    cmd.env("UPSTREAM_API_KEY", secret).args([
        "--config-dir",
        cfg_dir.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "serve",
        "--no-watch",
    ]);
    let transport = TokioChildProcess::new(cmd).expect("spawn toolweir serve");
    let client = ().serve(transport).await.expect("connect stdio client");

    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, vec!["search", "execute"]);

    let search_res = client
        .call_tool(
            CallToolRequestParams::new("search")
                .with_arguments(json!({ "query": "echo_env" }).as_object().unwrap().clone()),
        )
        .await
        .expect("search");
    let hits: Value = serde_json::from_str(&text_from_result(&search_res.content)).unwrap();
    assert_eq!(hits[0]["name"], json!("echo_env"));
    assert_eq!(
        hits[0]["body"],
        json!("mcp.upstream_demo.echo_env({ msg: string })")
    );

    let exec_res = client
        .call_tool(
            CallToolRequestParams::new("execute").with_arguments(
                json!({
                    "code": "return await mcp.upstream_demo.echo_env({ msg: 'hello-e2e' });"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .expect("execute");
    let out: Value = serde_json::from_str(&text_from_result(&exec_res.content)).unwrap();
    assert_eq!(
        out["value"],
        json!({
            "input": "hello-e2e",
            "received_secret": "[REDACTED]"
        })
    );

    let _ = client.cancel().await;
}
