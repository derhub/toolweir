#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::fs;

use tempfile::tempdir;
use toolweir::config::trust::{approve_project, read_project};
use toolweir::config::{SandboxLimits, VarlockConfig, VarlockMode, load_resolved_config};
use toolweir::types::AppPaths;

const GLOBAL_CONFIG: &str = r#"
[sandbox]
verify_script_integrity = true
timeout_ms = 5000

[varlock]
enabled = false
placeholder_prefix = "__GLOBAL_"

[profiles.slow]
[profiles.slow.sandbox]
max_log_bytes = 1024
"#;

#[test]
fn profile_sandbox_overrides_only_the_fields_it_sets() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path()).with_profile(Some("slow".to_owned()));
    paths.ensure_dirs().expect("dirs");
    fs::write(paths.config_file(), GLOBAL_CONFIG).expect("global cfg");

    let (cfg, _) = load_resolved_config(&paths, Some(&BTreeMap::new())).expect("load");

    assert_eq!(
        cfg.sandbox,
        SandboxLimits {
            max_loop_iterations: 100_000,
            max_recursion_limit: 128,
            max_stack_size: 1024,
            timeout_ms: 5000,
            upstream_timeout_ms: 15_000,
            max_concurrent_calls: 8,
            max_log_bytes: 1024,
            max_result_bytes: 65_536,
            verify_script_integrity: true,
        }
    );
}

#[test]
fn overlay_sandbox_and_varlock_override_only_the_fields_they_set() {
    let dir = tempdir().expect("tempdir");
    let project_root = dir.path().join("repo");
    fs::create_dir_all(&project_root).expect("project dir");
    let paths = AppPaths::from_root(&dir.path().join("global"))
        .with_project_dir(Some(project_root.clone()));
    paths.ensure_dirs().expect("dirs");
    fs::write(paths.config_file(), GLOBAL_CONFIG).expect("global cfg");
    let overlay_path = project_root.join(".toolweir.toml");
    fs::write(
        &overlay_path,
        "[sandbox]\nmax_result_bytes = 2048\n\n[varlock]\nbin = \"/opt/varlock/bin/varlock\"\n",
    )
    .expect("overlay");
    let project = read_project(&project_root)
        .expect("read project")
        .expect("project files");
    approve_project(&paths, &project).expect("approve project");

    let (cfg, _) = load_resolved_config(&paths, Some(&BTreeMap::new())).expect("load");

    assert_eq!(
        (cfg.sandbox, cfg.varlock),
        (
            SandboxLimits {
                max_loop_iterations: 100_000,
                max_recursion_limit: 128,
                max_stack_size: 1024,
                timeout_ms: 5000,
                upstream_timeout_ms: 15_000,
                max_concurrent_calls: 8,
                max_log_bytes: 65_536,
                max_result_bytes: 2048,
                verify_script_integrity: true,
            },
            VarlockConfig {
                bin: "/opt/varlock/bin/varlock".to_owned(),
                enabled: false,
                mode: VarlockMode::Direct,
                proxy_url: None,
                placeholder_prefix: "__GLOBAL_".to_owned(),
            }
        )
    );
}
