#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::tempdir;

fn next_steps(config: &Path) -> String {
    format!(
        "\nNext: edit {} and run `toolweir doctor`.\n{CLIENT_SNIPPETS}",
        config.display()
    )
}

const CLIENT_SNIPPETS: &str = r#"
--- Claude Code / Cursor (.mcp.json or mcp.json) ---
{
  "mcpServers": {
    "toolweir": {
      "args": [
        "serve"
      ],
      "command": "toolweir"
    }
  }
}

--- OpenCode (opencode.json) ---
{
  "mcp": {
    "toolweir": {
      "command": [
        "toolweir",
        "serve"
      ],
      "type": "local"
    }
  }
}
"#;

#[test]
fn init_scaffolds_files_idempotently_and_respects_force() {
    let dir = tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let bin = env!("CARGO_BIN_EXE_toolweir");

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
    assert_eq!(
        stdout1,
        format!(
            "Wrote: {config}\nWrote: {schema}\n{next}",
            config = cfg_dir.join("config.toml").display(),
            schema = cfg_dir.join(".env.schema").display(),
            next = next_steps(&cfg_dir.join("config.toml"))
        )
    );

    let config_path = cfg_dir.join("config.toml");
    let schema_path = cfg_dir.join(".env.schema");
    let template = fs::read_to_string(&config_path).expect("read template");
    let schema = fs::read_to_string(&schema_path).expect("read schema");
    assert_eq!(
        (template.as_str(), schema.as_str()),
        (
            include_str!("../examples/config.toml"),
            include_str!("../examples/env.schema.example")
        )
    );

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
    assert_eq!(
        stdout2,
        format!(
            "Skipped (exists): {config}\nSkipped (exists): {schema}\n{next}",
            config = config_path.display(),
            schema = schema_path.display(),
            next = next_steps(&config_path)
        )
    );
    assert_eq!(
        fs::read_to_string(&config_path).expect("read custom"),
        "# custom user config\n"
    );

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
    assert_eq!(restored, template);
}
