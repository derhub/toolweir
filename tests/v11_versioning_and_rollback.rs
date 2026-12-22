use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::Arc;

use tempfile::tempdir;
use toolweir::promotion::{Promoter, Proposal, ProposalKind};
use toolweir::store::{AssetKind, Store, list_versions};
use toolweir::types::{AppPaths, AssetName};

#[test]
fn overwriting_script_snapshots_previous_version_and_supports_diff_and_reversible_rollback() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Promoter::new(paths.clone(), Arc::clone(&store));
    let name = AssetName::parse("invoice_total").unwrap();

    promoter
        .commit_active(&Proposal {
            name: name.clone(),
            description: "Version 1 description".to_owned(),
            inputs: BTreeMap::new(),
            requires_mcp: Vec::new(),
            kind: ProposalKind::Script {
                code: "async function run() { return 1; }\n".to_owned(),
            },
        })
        .expect("commit v1");
    assert!(
        list_versions(&paths, AssetKind::Script, &name)
            .unwrap()
            .is_empty()
    );

    promoter
        .commit_active(&Proposal {
            name: name.clone(),
            description: "Version 2 description".to_owned(),
            inputs: BTreeMap::new(),
            requires_mcp: Vec::new(),
            kind: ProposalKind::Script {
                code: "async function run() { return 2; }\n".to_owned(),
            },
        })
        .expect("commit v2");
    assert_eq!(
        list_versions(&paths, AssetKind::Script, &name).unwrap(),
        vec!["v0001".to_owned()]
    );

    let bin = env!("CARGO_BIN_EXE_toolweir");

    let list_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "rollback",
            "invoice_total",
            "--list",
        ])
        .output()
        .expect("rollback --list");
    assert!(list_out.status.success());
    assert_eq!(String::from_utf8_lossy(&list_out.stdout).trim(), "v0001");

    let diff_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "diff",
            "invoice_total",
        ])
        .output()
        .expect("diff");
    assert!(diff_out.status.success());
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    assert_eq!(
        diff_text,
        "--- v0001/invoice_total.toml\n+++ active/invoice_total.toml\n name = \"invoice_total\"\n-description = \"Version 1 description\"\n+description = \"Version 2 description\"\n requires_mcp = []\n \n [inputs]\n--- v0001/invoice_total.js\n+++ active/invoice_total.js\n-async function run() { return 1; }\n+async function run() { return 2; }\n"
    );

    let rb_out = Command::new(bin)
        .args([
            "--config-dir",
            paths.config_dir.to_str().unwrap(),
            "--data-dir",
            paths.data_dir.to_str().unwrap(),
            "rollback",
            "invoice_total",
        ])
        .output()
        .expect("rollback");
    assert!(
        rb_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let rb_stdout = String::from_utf8_lossy(&rb_out.stdout);
    assert_eq!(
        rb_stdout,
        "Rolled back scripts 'invoice_total' to v0001 (previous active saved as v0002).\n"
    );

    let restored_js =
        fs::read_to_string(paths.scripts_dir().join("invoice_total.js")).expect("read js");
    assert_eq!(restored_js, "async function run() { return 1; }\n");

    let hits = store.search("Version 1", 5).expect("search after rollback");
    let hit_names: Vec<&str> = hits.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(hit_names, vec!["invoice_total"]);

    let versions_after = list_versions(&paths, AssetKind::Script, &name).unwrap();
    assert_eq!(versions_after, vec!["v0002".to_owned(), "v0001".to_owned()]);
}

#[test]
fn import_overwriting_skill_creates_snapshot_and_allows_rollback() {
    let dir = tempdir().expect("tempdir");
    let config_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).expect("src");

    let skill_src = src_dir.join("triage.md");
    fs::write(
        &skill_src,
        "---\nname: triage\ndescription: Original triage\n---\n\nStep 1.\n",
    )
    .expect("write v1");

    let bin = env!("CARGO_BIN_EXE_toolweir");
    let imp1 = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "import",
            skill_src.to_str().unwrap(),
        ])
        .output()
        .expect("import 1");
    assert!(imp1.status.success());

    fs::write(
        &skill_src,
        "---\nname: triage\ndescription: Updated triage\n---\n\nStep 2.\n",
    )
    .expect("write v2");

    let imp2 = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "import",
            skill_src.to_str().unwrap(),
        ])
        .output()
        .expect("import 2");
    assert!(imp2.status.success());

    let rb = Command::new(bin)
        .args([
            "--config-dir",
            config_dir.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "rollback",
            "triage",
            "--version",
            "v0001",
        ])
        .output()
        .expect("rollback skill");
    assert!(rb.status.success());

    let active_md = fs::read_to_string(config_dir.join("skills/triage.md")).expect("read skill");
    assert_eq!(
        active_md,
        "---\nname: triage\ndescription: Original triage\n---\n\nStep 1.\n"
    );
}
