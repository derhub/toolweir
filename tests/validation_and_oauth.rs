#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::net::SocketAddr;
use std::process::Command;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::net::TcpListener;
use toolweir::auth::{
    StoredOAuthToken, build_authorization_url, exchange_authorization_code, generate_pkce_pair,
    load_token, load_valid_access_token, save_token,
};
use toolweir::config::OAuthConfig;
use toolweir::types::{AppPaths, ServerName};

#[test]
fn script_runtime_validates_required_inputs_and_types() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(config_dir.join("scripts")).expect("scripts dir");

    fs::write(
        config_dir.join("scripts/fetch_orders.toml"),
        r#"
name = "fetch_orders"
description = "Fetch orders since date"
requires_mcp = []

[inputs.since]
type = "string"
required = true

[inputs.limit]
type = "integer"
required = false
"#,
    )
    .expect("manifest");
    fs::write(
        config_dir.join("scripts/fetch_orders.js"),
        "async function run(args) { return { since: args.since, limit: args.limit ?? 10 }; }\n",
    )
    .expect("script");

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let missing_req = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "fetch_orders",
            "--args",
            r#"{"limit":5}"#,
        ])
        .output()
        .expect("run missing required");
    assert!(!missing_req.status.success());
    let missing_err = String::from_utf8_lossy(&missing_req.stderr);
    assert_eq!(
        missing_err,
        "Error: JavaScript execution error: TypeError: scripts.fetch_orders: missing required input 'since' (expected string)\n"
    );

    let wrong_type = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "fetch_orders",
            "--args",
            r#"{"since":"2026-01-01","limit":"five"}"#,
        ])
        .output()
        .expect("run wrong type");
    assert!(!wrong_type.status.success());
    let wrong_err = String::from_utf8_lossy(&wrong_type.stderr);
    assert_eq!(
        wrong_err,
        "Error: JavaScript execution error: TypeError: scripts.fetch_orders: input 'limit' expected integer, got string\n"
    );

    let ok_run = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "run",
            "fetch_orders",
            "--args",
            r#"{"since":"2026-01-01","limit":5}"#,
        ])
        .output()
        .expect("run valid");
    assert!(ok_run.status.success());
    let out: Value = serde_json::from_slice(&ok_run.stdout).expect("json");
    assert_eq!(out["value"], json!({ "since": "2026-01-01", "limit": 5 }));
}

#[test]
fn validate_cli_passes_healthy_workspace_and_catches_js_and_skill_errors() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(config_dir.join("scripts")).expect("scripts");
    fs::create_dir_all(config_dir.join("skills")).expect("skills");

    fs::write(
        config_dir.join("config.toml"),
        "[sandbox]\ntimeout_ms = 5000\n",
    )
    .expect("cfg");
    fs::write(
        config_dir.join("scripts/good_job.toml"),
        "name = \"good_job\"\ndescription = \"Valid script\"\n",
    )
    .expect("manifest");
    fs::write(
        config_dir.join("scripts/good_job.js"),
        "async function run(args) { return args; }\n",
    )
    .expect("js");
    fs::write(
        config_dir.join("skills/good_skill.md"),
        "---\nname: good_skill\ndescription: Valid skill\n---\n\nRun `scripts.good_job()`.\n",
    )
    .expect("skill");

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let ok_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "validate",
            "--json",
        ])
        .output()
        .expect("validate ok");
    assert!(ok_out.status.success());
    let ok_report: Value = serde_json::from_slice(&ok_out.stdout).expect("json");
    assert_eq!(ok_report["ok"], json!(true));
    assert_eq!(ok_report["checked_scripts"], json!(1));
    assert_eq!(ok_report["checked_skills"], json!(1));

    fs::write(
        config_dir.join("scripts/good_job.js"),
        "async function run(args) { return ((((; }\n",
    )
    .expect("broken js");
    fs::write(
        config_dir.join("skills/broken_skill.md"),
        "missing frontmatter entirely\n",
    )
    .expect("broken skill");

    let fail_out = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "validate",
            "--json",
        ])
        .output()
        .expect("validate fail");
    assert!(!fail_out.status.success());
    let fail_report: Value = serde_json::from_slice(&fail_out.stdout).expect("fail json");
    assert_eq!(fail_report["ok"], json!(false));
    let issues = fail_report["issues"].as_array().expect("issues");
    let skill = config_dir.join("skills/broken_skill.md");
    assert_eq!(
        issues,
        &vec![
            json!({
                "message": "JavaScript syntax error: SyntaxError: unexpected token ';', primary expression at line 2, col 39 (native)",
                "path": config_dir.join("scripts/good_job.js"),
            }),
            json!({
                "message": format!(
                    "invalid frontmatter in skill {}: missing opening --- frontmatter delimiter",
                    skill.display()
                ),
                "path": skill,
            }),
        ]
    );
}

#[tokio::test]
async fn oauth_pkce_exchange_auto_refresh_and_auth_status_cli() {
    let listener = TcpListener::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();

    let token_server = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let _ = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(|req: Request<Incoming>| async move {
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let body_str = String::from_utf8_lossy(&body_bytes);
                        let payload = if body_str.contains("grant_type=authorization_code") {
                            json!({
                                "access_token": "tok_initial_access_secret",
                                "refresh_token": "tok_refresh_secret_1",
                                "expires_in": 3600,
                                "token_type": "Bearer"
                            })
                        } else if body_str.contains("grant_type=refresh_token") {
                            json!({
                                "access_token": "tok_refreshed_access_secret",
                                "expires_in": 3600,
                                "token_type": "Bearer"
                            })
                        } else {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Full::new(Bytes::from("bad grant")))
                                    .unwrap(),
                            );
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(payload.to_string())))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        }
    });

    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let oauth_cfg = OAuthConfig {
        authorization_url: "https://auth.example.com/authorize".to_owned(),
        token_url: format!("http://{addr}/token"),
        client_id: "toolweir_test_client".to_owned(),
        scopes: vec!["read".to_owned(), "write".to_owned()],
        redirect_port: None,
    };

    let pkce = generate_pkce_pair().expect("pkce");
    let url = build_authorization_url(
        &oauth_cfg,
        "http://127.0.0.1:9999/callback",
        &pkce.challenge,
        "state_xyz",
    );
    assert_eq!(
        url,
        format!(
            "https://auth.example.com/authorize?response_type=code&client_id=toolweir_test_client&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcallback&code_challenge={}&code_challenge_method=S256&state=state_xyz&scope=read%20write",
            pkce.challenge
        )
    );

    let srv = ServerName::parse("linear").unwrap();
    let initial = exchange_authorization_code(
        &oauth_cfg,
        "auth_code_123",
        "http://127.0.0.1:9999/callback",
        &pkce.verifier,
    )
    .await
    .expect("exchange");
    assert_eq!(initial.access_token, "tok_initial_access_secret");
    assert_eq!(
        initial.refresh_token.as_deref(),
        Some("tok_refresh_secret_1")
    );

    let expired = StoredOAuthToken {
        access_token: "tok_expired_old".to_owned(),
        refresh_token: initial.refresh_token.clone(),
        expires_at_unix: Some(1),
        token_type: "Bearer".to_owned(),
        discovered_oauth: None,
    };
    save_token(&paths, &srv, &expired).expect("save expired");

    let refreshed_token = load_valid_access_token(&paths, &srv, Some(&oauth_cfg))
        .await
        .expect("refresh")
        .expect("token present");
    assert_eq!(refreshed_token, "tok_refreshed_access_secret");

    let persisted = load_token(&paths, &srv).expect("load").expect("present");
    assert_eq!(persisted.access_token, "tok_refreshed_access_secret");
    assert_eq!(
        persisted.refresh_token.as_deref(),
        Some("tok_refresh_secret_1")
    );

    fs::write(
        paths.config_file(),
        format!(
            r#"
[servers.linear]
transport = "http"
url = "https://mcp.linear.app/mcp"

[servers.linear.oauth]
authorization_url = "https://auth.example.com/authorize"
token_url = "http://{addr}/token"
client_id = "toolweir_test_client"
"#
        ),
    )
    .expect("write cfg");

    let bin = env!("CARGO_BIN_EXE_toolweir");
    let status_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "auth",
            "status",
            "--json",
        ])
        .output()
        .expect("auth status");
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(!status_stdout.contains("tok_refreshed_access_secret"));
    assert!(!status_stdout.contains("tok_refresh_secret_1"));
    let statuses: Value = serde_json::from_str(&status_stdout).expect("status json");
    assert_eq!(statuses[0]["server"], json!("linear"));
    assert_eq!(statuses[0]["status"], json!("authenticated"));
    assert_eq!(statuses[0]["has_refresh_token"], json!(true));

    let logout_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "auth",
            "logout",
            "linear",
        ])
        .output()
        .expect("auth logout");
    assert!(logout_out.status.success());
    assert_eq!(load_token(&paths, &srv).expect("load after logout"), None);

    let _ = token_server.await;
}

#[test]
fn validate_reports_unknown_profile() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    fs::create_dir_all(&config_dir).expect("cfg dir");
    fs::write(config_dir.join("config.toml"), "[profiles.ci]\n").expect("cfg");

    let out = Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            dir.path().join("data").to_str().unwrap(),
            "--profile",
            "nope",
            "validate",
        ])
        .output()
        .expect("validate");

    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = format!(
        "[FAIL] {}: unknown profile 'nope'\nResult: 1 issue(s) found\n",
        config_dir.join("config.toml").display()
    );
    assert!(stdout.ends_with(&expected), "{stdout}");
}

#[test]
fn auth_unknown_server_message() {
    let dir = tempdir().expect("tempdir");

    let out = Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .args([
            "--config-dir",
            dir.path().join("cfg").to_str().unwrap(),
            "--data-dir",
            dir.path().join("data").to_str().unwrap(),
            "auth",
            "login",
            "missing",
        ])
        .env_remove("RUST_LOG")
        .env_remove("TOOLWEIR_PROFILE")
        .output()
        .expect("auth login");

    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: server 'missing' is not configured\n"
    );
}
