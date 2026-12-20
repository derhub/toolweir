use std::fs;
use std::process::Command;

use tempfile::tempdir;

#[test]
fn init_scaffolds_files_idempotently_and_respects_force() {
    let dir = tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let bin = env!("CARGO_BIN_EXE_toolweir");

    // 1. Initial run writes both starter files and prints MCP client snippets.
    let first = Command::new(bin)
        .args([
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
        ])
        .output()
        .expect("run init 1");
    assert!(
        first.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&first.stdout);
    assert!(stdout1.contains("\"mcpServers\""));
    assert!(stdout1.contains("opencode.json"));

    let config_path = cfg_dir.join("config.toml");
    let schema_path = cfg_dir.join(".env.schema");
    assert!(config_path.exists());
    assert!(schema_path.exists());

    // 2. Customize config.toml; re-running init without --force must preserve it.
    fs::write(&config_path, "# custom user config\n").expect("write custom");
    let second = Command::new(bin)
        .args([
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
        ])
        .output()
        .expect("run init 2");
    assert!(second.status.success());
    let stdout2 = String::from_utf8_lossy(&second.stdout);
    assert!(stdout2.contains("Skipped (exists)"));
    assert_eq!(
        fs::read_to_string(&config_path).expect("read custom"),
        "# custom user config\n"
    );

    // 3. Re-running with --force overwrites with starter template.
    let third = Command::new(bin)
        .args([
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "init",
            "--force",
        ])
        .output()
        .expect("run init 3");
    assert!(third.status.success());
    let restored = fs::read_to_string(&config_path).expect("read restored");
    assert!(restored.contains("[servers.github]"));
}
