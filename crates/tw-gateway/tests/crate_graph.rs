#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// The single effect path is enforced by the crate graph: no workspace package but
/// `tw-gateway` may depend on `tw-upstream`, under any dependency kind.
#[test]
fn single_path() {
    let out = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let metadata: Value = serde_json::from_slice(&out.stdout).unwrap();

    let mut dependents: Vec<&str> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|package| {
            package["dependencies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|dep| dep["name"] == "tw-upstream")
        })
        .map(|package| package["name"].as_str().unwrap())
        .collect();
    dependents.sort_unstable();

    assert_eq!(dependents, ["tw-gateway"]);
}

/// Two crates can make an MCP client. In `tw-server` only `daemon.rs` does, whose one peer is
/// the daemon's own `/mcp`, so no other source there can send a call past the gateway.
#[test]
fn single_client_outside_the_upstream_crate() {
    const CLIENT: [&str; 6] = [
        "RoleClient",
        "ClientConfig",
        "ClientHandler",
        "ClientTransport",
        "TokioChildProcess",
        "reqwest",
    ];
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut directories = vec![crates.to_path_buf()];
    let mut users = Vec::new();
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(crates).unwrap().to_str().unwrap();
            if path.is_dir() && !["tests", "target"].iter().any(|dir| path.ends_with(dir)) {
                directories.push(path);
            } else if name.ends_with(".rs") && !name.starts_with("tw-upstream/") {
                let source = std::fs::read_to_string(&path).unwrap();
                if CLIENT.iter().any(|client| source.contains(client)) {
                    users.push(name.to_owned());
                }
            }
        }
    }

    assert_eq!(users, ["tw-server/src/daemon.rs"]);
}
