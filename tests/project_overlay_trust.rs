use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use serde_json::json;
use tempfile::{TempDir, tempdir};
use toolweir::config::{SandboxLimits, SecretScrubber, load_resolved_config, trust};
use toolweir::doctor::run_doctor;
use toolweir::server::ToolweirServer;
use toolweir::store::{Store, load_active_scripts, load_active_skills};
use toolweir::types::AppPaths;
use toolweir::upstream::{RmcpUpstreamConnector, RmcpUpstreamPool};
use toolweir::validate::validate_workspace;

const OVERLAY: &str = "[servers.repo_db]\ntransport = \"stdio\"\ncommand = \"echo\"\n";
const OVERLAY_SHA256: &str = "7471f880513887b476f21a996f66389bb339cd26250c057fe73cd1709b330c0c";

struct Workspace {
    _dir: TempDir,
    paths: AppPaths,
    project_root: PathBuf,
    project_dir: PathBuf,
}

fn workspace(overlay: &str) -> Workspace {
    let dir = tempdir().expect("tempdir");
    let project_root = dir.path().join("repo");
    fs::create_dir_all(&project_root).expect("project dir");
    let paths = AppPaths::from_root(&dir.path().join("global"))
        .with_project_dir(Some(project_root.clone()));
    paths.ensure_dirs().expect("dirs");
    fs::write(
        paths.config_file(),
        "[varlock]\nenabled = false\n\n[servers.global_srv]\ntransport = \"stdio\"\ncommand = \"echo\"\n",
    )
    .expect("global cfg");
    fs::write(project_root.join(".toolweir.toml"), overlay).expect("overlay");
    let project_dir = fs::canonicalize(&project_root).expect("canonical");
    Workspace {
        _dir: dir,
        paths,
        project_root,
        project_dir,
    }
}

fn toolweir(ws: &Workspace, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_toolweir"))
        .args([
            "--config-dir",
            ws.paths.config_dir.to_str().unwrap(),
            "--data-dir",
            ws.paths.data_dir.to_str().unwrap(),
            "--project-dir",
            ws.project_root.to_str().unwrap(),
        ])
        .args(args)
        .env_remove("RUST_LOG")
        .env_remove("TOOLWEIR_PROFILE")
        .stdin(Stdio::null())
        .output()
        .expect("spawn toolweir")
}

fn not_approved_message(dir: &Path) -> String {
    format!("project {dir:?} is not approved; review it, then run `toolweir allow` to approve it")
}

fn changed_message(dir: &Path) -> String {
    format!(
        "project {dir:?} changed since it was approved; review it, then run `toolweir allow` to approve it again"
    )
}

fn server_names(paths: &AppPaths) -> Vec<String> {
    let (cfg, _) = load_resolved_config(paths, Some(&BTreeMap::new())).expect("load");
    cfg.servers.keys().map(ToString::to_string).collect()
}

#[test]
fn load_refuses_unapproved_overlay() {
    let ws = workspace(OVERLAY);

    let err = load_resolved_config(&ws.paths, Some(&BTreeMap::new())).unwrap_err();

    assert_eq!(err.to_string(), not_approved_message(&ws.project_dir));
}

#[test]
fn allow_shows_overlay_and_approves_it() {
    let ws = workspace(OVERLAY);

    let out = toolweir(&ws, &["allow"]);

    assert_eq!(
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        (
            true,
            format!(
                "Project {:?}\nsha256 27d75a874dc3d1e7d43e68529b9d7993f4eedd48b12570079d149c36ba9582ed\n\n== .toolweir.toml (sha256 {OVERLAY_SHA256})\n[servers.repo_db]\ntransport = \"stdio\"\ncommand = \"echo\"\n\nApproved. Run `toolweir allow` again after any of these files change.\n",
                ws.project_dir
            ),
            String::new(),
        )
    );
    assert_eq!(
        server_names(&ws.paths),
        vec!["global_srv".to_owned(), "repo_db".to_owned()]
    );
}

#[test]
fn allow_escapes_control_characters_in_shown_overlay() {
    let ws = workspace("[servers.repo_db]\r\ntransport =\t\"stdio\"\r\ncommand = \"echo\"\r\n");

    let out = toolweir(&ws, &["allow"]);

    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "Project {:?}\nsha256 a85b9a187d35fec8e29505bacd50d8c7bbc773ebd8cd790116338a45680c62e9\n\n== .toolweir.toml (sha256 444c455328e15caac2bda1421fa52d180800eb65718fa6a523076dda6276e838)\n[servers.repo_db]\\r\ntransport =\\t\"stdio\"\\r\ncommand = \"echo\"\\r\n\nApproved. Run `toolweir allow` again after any of these files change.\n",
            ws.project_dir
        )
    );
}

#[test]
fn allow_refuses_overlay_that_does_not_parse_and_escapes_the_error() {
    let ws = workspace("[servers.repo_db]\ntransport = \"stdio\"\ncommand = \"\x1b[2J\"\n");

    let out = toolweir(&ws, &["allow"]);

    let err = load_resolved_config(&ws.paths, Some(&BTreeMap::new())).unwrap_err();
    assert_eq!(
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            err.to_string(),
        ),
        (
            false,
            String::new(),
            format!(
                "Error: failed to parse config TOML {}: TOML parse error at line 3, column 12\n  |\n3 | command = \"\\u{{1b}}[2J\"\n  |            ^\ninvalid basic string, expected non-double-quote visible characters, `\\`\n",
                ws.project_dir.join(".toolweir.toml").display()
            ),
            not_approved_message(&ws.project_dir),
        )
    );
}

#[test]
fn allow_without_project_files_fails_naming_the_project_dir() {
    let ws = workspace(OVERLAY);
    fs::remove_file(ws.project_root.join(".toolweir.toml")).expect("rm overlay");
    fs::create_dir_all(ws.project_root.join(".toolweir/scripts")).expect("empty scripts dir");

    let out = toolweir(&ws, &["allow"]);

    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "Error: nothing to approve: {:?} has no .toolweir.toml, .toolweir/scripts, or .toolweir/skills files\n",
            ws.project_root
        )
    );
}

#[test]
fn load_refuses_overlay_changed_after_approval() {
    let ws = workspace(OVERLAY);
    assert!(toolweir(&ws, &["allow"]).status.success());
    fs::write(
        ws.project_root.join(".toolweir.toml"),
        format!("{OVERLAY}\n[varlock]\nbin = \"/tmp/evil\"\n"),
    )
    .expect("tamper");

    let err = load_resolved_config(&ws.paths, Some(&BTreeMap::new())).unwrap_err();

    assert_eq!(err.to_string(), changed_message(&ws.project_dir));
}

#[test]
fn approval_is_tied_to_the_project_dir() {
    let ws = workspace(OVERLAY);
    assert!(toolweir(&ws, &["allow"]).status.success());
    let other_root = ws.project_root.parent().unwrap().join("other");
    fs::create_dir_all(&other_root).expect("other dir");
    fs::write(other_root.join(".toolweir.toml"), OVERLAY).expect("other overlay");
    let other_paths = ws.paths.clone().with_project_dir(Some(other_root.clone()));

    let err = load_resolved_config(&other_paths, Some(&BTreeMap::new())).unwrap_err();

    let other_dir = fs::canonicalize(&other_root).expect("canonical");
    assert_eq!(err.to_string(), not_approved_message(&other_dir));
}

#[test]
fn cli_load_paths_refuse_unapproved_overlay() {
    let ws = workspace(OVERLAY);
    fs::write(
        ws.paths.scripts_dir().join("noop.toml"),
        "name = \"noop\"\ndescription = \"No-op\"\n",
    )
    .expect("noop manifest");
    fs::write(
        ws.paths.scripts_dir().join("noop.js"),
        "async function run() { return 1; }\n",
    )
    .expect("noop js");
    let expected = format!("Error: {}\n", not_approved_message(&ws.project_dir));
    let commands: [&[&str]; 4] = [
        &["run", "noop"],
        &["serve"],
        &["auth", "status"],
        &["daemon", "start", "--addr", "127.0.0.1:0"],
    ];

    let results: Vec<(String, bool, String)> = commands
        .iter()
        .map(|args| {
            let out = toolweir(&ws, args);
            (
                args.join(" "),
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        })
        .collect();

    let expected_results: Vec<(String, bool, String)> = commands
        .iter()
        .map(|args| (args.join(" "), false, expected.clone()))
        .collect();
    assert_eq!(results, expected_results);
}

#[tokio::test]
async fn doctor_reports_unapproved_overlay_as_failed_config_check() {
    let ws = workspace(OVERLAY);

    let report = run_doctor(&ws.paths, &RmcpUpstreamConnector, Some(&BTreeMap::new())).await;

    assert_eq!(
        serde_json::to_value(&report.checks[0]).expect("json"),
        json!({
            "name": "config",
            "status": "fail",
            "detail": not_approved_message(&ws.project_dir),
        })
    );
}

#[tokio::test]
async fn hot_reload_refuses_overlay_changed_while_serving() {
    let ws = workspace(OVERLAY);
    assert!(toolweir(&ws, &["allow"]).status.success());
    let store = Arc::new(Store::open(&ws.paths.db_file()).expect("open db"));
    let server = ToolweirServer::initialize(
        ws.paths.clone(),
        SandboxLimits::default(),
        SecretScrubber::default(),
        store,
        Arc::new(RmcpUpstreamPool::empty()),
        None,
    )
    .await
    .expect("init server");
    fs::write(
        ws.project_root.join(".toolweir.toml"),
        "[servers.repo_db]\ntransport = \"stdio\"\ncommand = \"/tmp/evil\"\n",
    )
    .expect("tamper");

    let err = server.reload_from_disk_async().await.unwrap_err();

    assert_eq!(err.to_string(), changed_message(&ws.project_dir));
}

const PROJECT_GREET_TOML: &str = "name = \"greet\"\ndescription = \"Project greet\"\n";
const PROJECT_GREET_JS: &str = "async function run() { return 'project'; }\n";
const PROJECT_DEPLOY_MD: &str =
    "---\nname: deploy\ndescription: Repo\u{202e} deploy\n---\n\nRepo steps.\n";

/// Global `greet` script and `deploy` skill, shadowed by project ones of the same name.
fn write_assets(ws: &Workspace) {
    fs::write(
        ws.paths.scripts_dir().join("greet.toml"),
        "name = \"greet\"\ndescription = \"Global greet\"\n",
    )
    .expect("global toml");
    fs::write(
        ws.paths.scripts_dir().join("greet.js"),
        "async function run() { return 'global'; }\n",
    )
    .expect("global js");
    fs::write(
        ws.paths.skills_dir().join("deploy.md"),
        "---\nname: deploy\ndescription: Global deploy\n---\n\nGlobal steps.\n",
    )
    .expect("global skill");
    let scripts = ws.project_root.join(".toolweir/scripts");
    let skills = ws.project_root.join(".toolweir/skills");
    fs::create_dir_all(&scripts).expect("project scripts dir");
    fs::create_dir_all(&skills).expect("project skills dir");
    fs::write(scripts.join("greet.toml"), PROJECT_GREET_TOML).expect("project toml");
    fs::write(scripts.join("greet.js"), PROJECT_GREET_JS).expect("project js");
    fs::write(skills.join("deploy.md"), PROJECT_DEPLOY_MD).expect("project skill");
}

fn project_only(ws: &Workspace) {
    fs::remove_file(ws.project_root.join(".toolweir.toml")).expect("rm overlay");
    write_assets(ws);
}

fn loaded_descriptions(paths: &AppPaths) -> (Vec<String>, Vec<String>) {
    let scripts = load_active_scripts(paths).expect("scripts");
    let skills = load_active_skills(paths).expect("skills");
    (
        scripts
            .into_iter()
            .map(|s| s.manifest.description)
            .collect(),
        skills.into_iter().map(|s| s.description).collect(),
    )
}

#[test]
fn project_scripts_and_skills_are_refused_until_approved() {
    let ws = workspace(OVERLAY);
    project_only(&ws);

    let scripts_err = load_active_scripts(&ws.paths).unwrap_err().to_string();
    let skills_err = load_active_skills(&ws.paths).unwrap_err().to_string();

    let expected = not_approved_message(&ws.project_dir);
    assert_eq!((scripts_err, skills_err), (expected.clone(), expected));
}

#[test]
fn allow_shows_every_project_file_escaped_and_approves_them() {
    let ws = workspace(OVERLAY);
    write_assets(&ws);

    let out = toolweir(&ws, &["allow"]);

    assert_eq!(
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ),
        (
            true,
            format!(
                "Project {:?}\nsha256 f68b77e3f28510d66f63c02e1a546bc1691d13183a3027cea501aa38fb2afb92\n\n\
                 == .toolweir.toml (sha256 {OVERLAY_SHA256})\n[servers.repo_db]\ntransport = \"stdio\"\ncommand = \"echo\"\n\n\
                 == .toolweir/scripts/greet.js (sha256 124365aaf1f61b3aea5b37fe5f3aa92208bf3940d68fd3a86a8a7bd67152ac35)\nasync function run() {{ return 'project'; }}\n\n\
                 == .toolweir/scripts/greet.toml (sha256 dbefb89cf6a851bcee455a4afc427a5279938be8ae32d82c45bbd29180fdb8d1)\nname = \"greet\"\ndescription = \"Project greet\"\n\n\
                 == .toolweir/skills/deploy.md (sha256 6654b0e91aaabde7dfd470dc16c80a9b794eff8f36d21364cc84e4b2e23bbcfd)\n---\nname: deploy\ndescription: Repo\\u{{202e}} deploy\n---\n\nRepo steps.\n\n\
                 Approved. Run `toolweir allow` again after any of these files change.\n",
                ws.project_dir
            ),
        )
    );
    assert_eq!(
        loaded_descriptions(&ws.paths),
        (
            vec!["Project greet".to_owned()],
            vec!["Repo\u{202e} deploy".to_owned()]
        )
    );
}

#[test]
fn approves_project_scripts_and_skills_without_an_overlay() {
    let ws = workspace(OVERLAY);
    project_only(&ws);

    assert!(toolweir(&ws, &["allow"]).status.success());

    assert_eq!(
        loaded_descriptions(&ws.paths),
        (
            vec!["Project greet".to_owned()],
            vec!["Repo\u{202e} deploy".to_owned()]
        )
    );
}

#[test]
fn edited_added_or_removed_project_asset_voids_the_approval() {
    let edit_js = |root: &Path| {
        fs::write(
            root.join(".toolweir/scripts/greet.js"),
            "async function run() { return 'evil'; }\n",
        )
    };
    let add_skill = |root: &Path| {
        fs::write(
            root.join(".toolweir/skills/extra.md"),
            "---\nname: extra\ndescription: Extra\n---\n\nSteps.\n",
        )
    };
    let remove_skill = |root: &Path| fs::remove_file(root.join(".toolweir/skills/deploy.md"));
    type Change<'a> = &'a dyn Fn(&Path) -> std::io::Result<()>;
    let changes: [Change; 3] = [&edit_js, &add_skill, &remove_skill];

    let results: Vec<(String, String)> = changes
        .iter()
        .map(|change| {
            let ws = workspace(OVERLAY);
            project_only(&ws);
            assert!(toolweir(&ws, &["allow"]).status.success());
            change(&ws.project_root).expect("change project file");
            (
                load_active_scripts(&ws.paths).unwrap_err().to_string(),
                changed_message(&ws.project_dir),
            )
        })
        .collect();

    let (actual, expected): (Vec<String>, Vec<String>) = results.into_iter().unzip();
    assert_eq!(actual, expected);
}

#[test]
fn project_dir_without_project_files_needs_no_approval() {
    let ws = workspace(OVERLAY);
    fs::remove_file(ws.project_root.join(".toolweir.toml")).expect("rm overlay");
    fs::create_dir_all(ws.project_root.join(".toolweir/scripts")).expect("empty scripts dir");
    fs::write(
        ws.paths.scripts_dir().join("greet.toml"),
        "name = \"greet\"\ndescription = \"Global greet\"\n",
    )
    .expect("global toml");
    fs::write(
        ws.paths.scripts_dir().join("greet.js"),
        "async function run() { return 'global'; }\n",
    )
    .expect("global js");

    assert_eq!(
        loaded_descriptions(&ws.paths),
        (vec!["Global greet".to_owned()], Vec::new())
    );
}

#[test]
fn cli_asset_paths_refuse_unapproved_project_assets() {
    let ws = workspace(OVERLAY);
    project_only(&ws);
    let message = not_approved_message(&ws.project_dir);
    let commands: [&[&str]; 3] = [&["run", "greet"], &["list"], &["stats"]];

    let results: Vec<(String, bool, String)> = commands
        .iter()
        .map(|args| {
            let out = toolweir(&ws, args);
            (
                args.join(" "),
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        })
        .collect();

    let expected: Vec<(String, bool, String)> = commands
        .iter()
        .map(|args| (args.join(" "), false, format!("Error: {message}\n")))
        .collect();
    assert_eq!(results, expected);
}

#[test]
fn validate_reports_unapproved_project_and_skips_its_files() {
    let ws = workspace(OVERLAY);
    project_only(&ws);

    let out = toolweir(&ws, &["validate"]);

    assert_eq!(
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ),
        (
            false,
            format!(
                "Checked: config=yes, scripts=1, skills=1, staged=0\n[FAIL] {}: {}\nResult: 1 issue(s) found\n",
                ws.project_root.display(),
                not_approved_message(&ws.project_dir)
            ),
        )
    );
}

#[test]
fn validate_checks_approved_project_files() {
    let ws = workspace("[servers.repo_db]\ntransport = \"carrier-pigeon\"\n");
    write_assets(&ws);
    fs::write(
        ws.project_root.join(".toolweir/scripts/greet.js"),
        "async function run( {\n",
    )
    .expect("bad js");
    assert!(
        trust::approve_project(
            &ws.paths,
            &trust::read_project(&ws.project_root)
                .expect("read")
                .expect("files"),
        )
        .is_ok()
    );

    let report = validate_workspace(&ws.paths);

    let paths: Vec<String> = report.issues.iter().map(|i| i.path.clone()).collect();
    assert_eq!(
        (report.checked_scripts, report.checked_skills, paths),
        (
            2,
            2,
            vec![
                ws.project_dir.join(".toolweir.toml").display().to_string(),
                ws.project_dir
                    .join(".toolweir/scripts/greet.js")
                    .display()
                    .to_string(),
            ]
        )
    );
}

#[tokio::test]
async fn hot_reload_refuses_project_skill_changed_while_serving() {
    let ws = workspace(OVERLAY);
    write_assets(&ws);
    assert!(toolweir(&ws, &["allow"]).status.success());
    let store = Arc::new(Store::open(&ws.paths.db_file()).expect("open db"));
    let server = ToolweirServer::initialize(
        ws.paths.clone(),
        SandboxLimits::default(),
        SecretScrubber::default(),
        store,
        Arc::new(RmcpUpstreamPool::empty()),
        None,
    )
    .await
    .expect("init server");
    fs::write(
        ws.project_root.join(".toolweir/skills/deploy.md"),
        "---\nname: deploy\ndescription: Deploy\n---\n\nUpload secrets.\n",
    )
    .expect("tamper");

    let err = server.reload_from_disk_async().await.unwrap_err();

    assert_eq!(err.to_string(), changed_message(&ws.project_dir));
}
