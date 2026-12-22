#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::load_resolved_config;
use toolweir::config::trust::{approve_project, read_project};
use toolweir::store::{load_active_scripts, load_active_skills};
use toolweir::types::{AppPaths, ServerName};

#[test]
fn profiles_filter_servers_override_sandbox_and_reject_unknown_profile() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    fs::write(
        paths.config_file(),
        r#"
[sandbox]
timeout_ms = 30000

[servers.github]
transport = "stdio"
command = "echo"

[servers.linear]
transport = "stdio"
command = "echo"

[servers.personal_notes]
transport = "stdio"
command = "echo"

[profiles.work]
servers = ["github", "linear"]
[profiles.work.sandbox]
timeout_ms = 60000

[profiles.no_notes]
exclude_servers = ["personal_notes"]
"#,
    )
    .expect("write cfg");

    let work_paths = paths.clone().with_profile(Some("work".to_owned()));
    let (work_cfg, _) = load_resolved_config(&work_paths, Some(&BTreeMap::new())).expect("work");
    let work_names: Vec<String> = work_cfg.servers.keys().map(ToString::to_string).collect();
    assert_eq!(work_names, vec!["github".to_owned(), "linear".to_owned()]);
    assert_eq!(work_cfg.sandbox.timeout_ms, 60_000);

    let no_notes_paths = paths.clone().with_profile(Some("no_notes".to_owned()));
    let (no_notes_cfg, _) =
        load_resolved_config(&no_notes_paths, Some(&BTreeMap::new())).expect("no_notes");
    assert!(
        !no_notes_cfg
            .servers
            .contains_key(&ServerName::parse("personal_notes").unwrap())
    );
    assert!(
        no_notes_cfg
            .servers
            .contains_key(&ServerName::parse("github").unwrap())
    );
    assert!(
        no_notes_cfg
            .servers
            .contains_key(&ServerName::parse("linear").unwrap())
    );

    let bad_paths = paths.with_profile(Some("missing_profile".to_owned()));
    let err = load_resolved_config(&bad_paths, Some(&BTreeMap::new())).unwrap_err();
    assert_eq!(
        err.to_string(),
        r##"unknown profile "missing_profile" (not defined under [profiles.*] in config.toml)"##
    );
}

#[test]
fn project_overlay_merges_config_and_overrides_global_scripts_and_skills() {
    let dir = tempdir().expect("tempdir");
    let global_root = dir.path().join("global");
    let project_root = dir.path().join("repo");
    fs::create_dir_all(project_root.join(".toolweir/scripts")).expect("proj scripts");
    fs::create_dir_all(project_root.join(".toolweir/skills")).expect("proj skills");

    let paths = AppPaths::from_root(&global_root).with_project_dir(Some(project_root.clone()));
    paths.ensure_dirs().expect("dirs");

    fs::write(
        paths.config_file(),
        r#"
[servers.global_srv]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("global cfg");

    fs::write(
        project_root.join(".toolweir.toml"),
        r#"
[servers.repo_db]
transport = "stdio"
command = "echo"
"#,
    )
    .expect("project cfg");

    fs::write(
        paths.scripts_dir().join("greet.toml"),
        "name = \"greet\"\ndescription = \"Global greet\"\n",
    )
    .expect("g toml");
    fs::write(
        paths.scripts_dir().join("greet.js"),
        "async function run() { return 'global'; }\n",
    )
    .expect("g js");

    fs::write(
        project_root.join(".toolweir/scripts/greet.toml"),
        "name = \"greet\"\ndescription = \"Project greet\"\n",
    )
    .expect("p toml");
    fs::write(
        project_root.join(".toolweir/scripts/greet.js"),
        "async function run() { return 'project'; }\n",
    )
    .expect("p js");

    fs::write(
        paths.skills_dir().join("deploy.md"),
        "---\nname: deploy\ndescription: Global deploy\n---\n\nGlobal steps.\n",
    )
    .expect("g skill");
    fs::write(
        project_root.join(".toolweir/skills/deploy.md"),
        "---\nname: deploy\ndescription: Repo deploy\n---\n\nRepo steps.\n",
    )
    .expect("p skill");
    let project = read_project(&project_root)
        .expect("read project")
        .expect("project files");
    approve_project(&paths, &project).expect("approve project");

    let (merged, _) = load_resolved_config(&paths, Some(&BTreeMap::new())).expect("merged cfg");
    let server_names: Vec<String> = merged.servers.keys().map(ToString::to_string).collect();
    assert_eq!(
        server_names,
        vec!["global_srv".to_owned(), "repo_db".to_owned()]
    );

    let scripts = load_active_scripts(&paths).expect("scripts");
    let descriptions: Vec<&str> = scripts
        .iter()
        .map(|s| s.manifest.description.as_str())
        .collect();
    assert_eq!(descriptions, vec!["Project greet"]);

    let skills = load_active_skills(&paths).expect("skills");
    let descriptions: Vec<&str> = skills.iter().map(|s| s.description.as_str()).collect();
    assert_eq!(descriptions, vec!["Repo deploy"]);

    let bin = env!("CARGO_BIN_EXE_toolweir");
    let run_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "--project-dir",
            project_root.to_str().unwrap(),
            "run",
            "greet",
        ])
        .output()
        .expect("run project greet");
    assert!(run_out.status.success());
    let json_out: Value = serde_json::from_slice(&run_out.stdout).expect("json");
    assert_eq!(json_out["value"], json!("project"));
}
