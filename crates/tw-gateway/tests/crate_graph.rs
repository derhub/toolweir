#![allow(clippy::unwrap_used, clippy::expect_used)]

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
