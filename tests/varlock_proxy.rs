use std::collections::BTreeMap;
use std::fs;

use tempfile::tempdir;
use toolweir::AppPaths;
use toolweir::config::{ConfigError, UpstreamTransport, VarlockMode, load_resolved_config};
use toolweir::types::ServerName;

#[test]
fn proxy_mode_requires_proxy_url() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    fs::write(
        paths.config_file(),
        r#"
[varlock]
mode = "proxy"
"#,
    )
    .expect("write config");

    let err = load_resolved_config(&paths, Some(&BTreeMap::new()))
        .expect_err("proxy mode without proxy_url must fail");
    assert!(matches!(err, ConfigError::MissingProxyUrl));
}

#[test]
fn proxy_mode_substitutes_placeholders_without_reading_plaintext_secrets() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    fs::write(
        paths.config_file(),
        r#"
[varlock]
mode = "proxy"
proxy_url = "http://127.0.0.1:9999"

[servers.github]
transport = "stdio"
command = "npx"
args = ["-y", "github-mcp"]
env = { GITHUB_TOKEN = "${GITHUB_TOKEN}" }

[servers.stripe]
transport = "http"
url = "https://mcp.stripe.com"
headers = { Authorization = "Bearer ${STRIPE_KEY}" }
"#,
    )
    .expect("write config");

    // Even if plaintext secrets exist in env, proxy mode must NOT load them.
    let env = BTreeMap::from([
        (
            "GITHUB_TOKEN".to_owned(),
            "ghp_real_plaintext_secret".to_owned(),
        ),
        ("STRIPE_KEY".to_owned(), "sk_live_real_secret".to_owned()),
    ]);
    let (cfg, scrubber) = load_resolved_config(&paths, Some(&env)).expect("load proxy config");
    assert_eq!(cfg.varlock.mode, VarlockMode::Proxy);

    let github = ServerName::parse("github").unwrap();
    assert_eq!(
        cfg.servers[&github].transport,
        UpstreamTransport::Stdio {
            command: "npx".to_owned(),
            args: vec!["-y".to_owned(), "github-mcp".to_owned()],
            env: BTreeMap::from([
                (
                    "GITHUB_TOKEN".to_owned(),
                    "__VARLOCK_SECRET_GITHUB_TOKEN__".to_owned()
                ),
                ("HTTP_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned()),
                ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned()),
            ]),
        }
    );

    let stripe = ServerName::parse("stripe").unwrap();
    assert_eq!(
        cfg.servers[&stripe].transport,
        UpstreamTransport::Http {
            url: "https://mcp.stripe.com".to_owned(),
            headers: BTreeMap::from([(
                "Authorization".to_owned(),
                "Bearer __VARLOCK_SECRET_STRIPE_KEY__".to_owned(),
            )]),
        }
    );

    // Echoed placeholder tokens are still scrubbed before returning to the LLM.
    assert_eq!(
        scrubber
            .scrub_str("echo __VARLOCK_SECRET_STRIPE_KEY__ and __VARLOCK_SECRET_GITHUB_TOKEN__"),
        "echo [REDACTED] and [REDACTED]"
    );
}
