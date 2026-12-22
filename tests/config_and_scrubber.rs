#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;
use tempfile::tempdir;
use toolweir::AppPaths;
use toolweir::config::{ConfigError, SecretScrubber, UpstreamTransport, load_resolved_config};
use toolweir::types::ServerName;

#[test]
fn resolves_secrets_via_mock_varlock_and_scrubs_responses() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("ensure dirs");

    let mock_varlock = dir.path().join("mock-varlock");
    fs::write(
        &mock_varlock,
        r#"#!/bin/sh
if [ "$1" = "load" ] && [ "$2" = "--format" ] && [ "$3" = "json" ]; then
  printf '{"env":{"GITHUB_TOKEN":{"value":"ghp_super_secret_token_999","sensitive":true},"PUBLIC_HOST":{"value":"api.github.com","sensitive":false}}}'
  exit 0
fi
exit 1
"#,
    )
    .expect("write mock varlock");
    fs::set_permissions(&mock_varlock, fs::Permissions::from_mode(0o755)).expect("chmod");

    let config_toml = format!(
        r#"
[varlock]
bin = "{}"
enabled = true

[servers.github]
transport = "http"
url = "https://${{PUBLIC_HOST}}/mcp"
headers = {{ Authorization = "Bearer ${{GITHUB_TOKEN}}" }}
"#,
        mock_varlock.display()
    );
    fs::write(paths.config_file(), config_toml).expect("write config");

    let empty_env = BTreeMap::new();
    let (cfg, scrubber) = load_resolved_config(&paths, Some(&empty_env)).expect("load config");

    let github = ServerName::parse("github").unwrap();
    let server = cfg.servers.get(&github).expect("github server");
    assert_eq!(
        server.transport,
        UpstreamTransport::Http {
            url: "https://api.github.com/mcp".to_owned(),
            headers: BTreeMap::from([(
                "Authorization".to_owned(),
                "Bearer ghp_super_secret_token_999".to_owned(),
            )]),
        }
    );

    let echoed = json!({
        "status": "ok",
        "debug": "sent Bearer ghp_super_secret_token_999 to upstream",
        "nested": [{"token": "ghp_super_secret_token_999"}]
    });
    let scrubbed = scrubber.scrub_json(&echoed);
    assert_eq!(
        scrubbed,
        json!({
            "status": "ok",
            "debug": "sent Bearer [REDACTED] to upstream",
            "nested": [{"token": "[REDACTED]"}]
        })
    );
    assert_eq!(format!("{scrubber:?}"), "SecretScrubber { count: 2 }");
}

#[test]
fn falls_back_to_env_when_varlock_binary_missing() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("ensure dirs");

    fs::write(
        paths.config_file(),
        r#"
[varlock]
bin = "/nonexistent/varlock-bin"
enabled = true

[servers.linear]
transport = "stdio"
command = "npx"
args = ["-y", "linear-mcp"]
env = { LINEAR_API_KEY = "${LINEAR_API_KEY}" }
"#,
    )
    .expect("write config");

    let env = BTreeMap::from([(
        "LINEAR_API_KEY".to_owned(),
        "lin_api_secret_12345".to_owned(),
    )]);
    let (cfg, scrubber) = load_resolved_config(&paths, Some(&env)).expect("load config");

    let linear = ServerName::parse("linear").unwrap();
    assert_eq!(
        cfg.servers[&linear].transport,
        UpstreamTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["-y".to_owned(), "linear-mcp".to_owned()],
            env: BTreeMap::from([(
                "LINEAR_API_KEY".to_owned(),
                "lin_api_secret_12345".to_owned()
            )]),
        }
    );
    assert_eq!(
        scrubber.scrub_str("leaked lin_api_secret_12345 here"),
        "leaked [REDACTED] here"
    );
}

#[test]
fn missing_secret_returns_typed_error_without_leaking_values() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("ensure dirs");

    fs::write(
        paths.config_file(),
        r#"
[varlock]
enabled = false

[servers.stripe]
transport = "http"
url = "https://mcp.stripe.com"
headers = { Authorization = "Bearer ${STRIPE_SECRET_KEY}" }
"#,
    )
    .expect("write config");

    let env = BTreeMap::from([("OTHER_KEY".to_owned(), "super_private_value".to_owned())]);
    let err = load_resolved_config(&paths, Some(&env)).expect_err("must fail on missing var");
    match &err {
        ConfigError::MissingSecret { var, context } => {
            assert_eq!(var, "STRIPE_SECRET_KEY");
            assert_eq!(context, "servers.stripe.headers.Authorization");
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
    assert_eq!(
        err.to_string(),
        "missing secret ${STRIPE_SECRET_KEY} referenced in servers.stripe.headers.Authorization"
    );
}

#[test]
fn scrubber_redacts_longest_secret_first() {
    let scrubber = SecretScrubber::new(["secret", "secret_token_extended"]);
    assert_eq!(
        scrubber.scrub_str("val=secret_token_extended and secret"),
        "val=[REDACTED] and [REDACTED]"
    );
}
