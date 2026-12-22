#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;

use serde_json::json;
use tempfile::tempdir;
use toolweir::config::{ToolweirConfig, UpstreamTransport};
use toolweir::migrate::{apply_migration, parse_mcp_client_config};
use toolweir::promotion::{Promoter, Proposal, ProposalKind};
use toolweir::store::{
    AssetKind, SkillAsset, StepKind, StepOutcome, Store, diff_asset, list_versions,
    record_script_hash, sha256_hex, snapshot_skill,
};
use toolweir::types::{AppPaths, AssetName};

fn asset(name: &str) -> AssetName {
    AssetName::parse(name).expect("name")
}

fn proposal(name: &str, code: &str) -> Proposal {
    Proposal {
        name: asset(name),
        description: "d".to_owned(),
        inputs: BTreeMap::new(),
        requires_mcp: Vec::new(),
        kind: ProposalKind::Script {
            code: code.to_owned(),
        },
    }
}

#[test]
fn kv_list_prefix_is_literal_and_case_sensitive() {
    let store = Store::open_in_memory().expect("db");
    for key in ["a_1", "ab1", "A_2", "a%3", "\u{e9}_4"] {
        store.kv_set(key, &json!(1), None).expect("set");
    }

    let list = |prefix| store.kv_list(prefix, 10).expect("list");

    assert_eq!(
        (
            list(Some("a_")),
            list(Some("a%")),
            list(Some("\u{e9}_")),
            list(None),
        ),
        (
            vec!["a_1".to_owned()],
            vec!["a%3".to_owned()],
            vec!["\u{e9}_4".to_owned()],
            ["A_2", "a%3", "a_1", "ab1", "\u{e9}_4"]
                .map(str::to_owned)
                .to_vec(),
        )
    );
}

#[test]
fn import_mcp_apply_keeps_comments_and_unknown_keys() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");
    let original = "# keep me\nfuture_key = \"kept\"\n\n[servers.old] # inline note\n\
                    transport = \"stdio\"\ncommand = \"old\"\nfuture_server_key = 1";
    fs::write(paths.config_file(), original).expect("config");
    let plan = parse_mcp_client_config(
        r#"{"mcpServers":{"old":{"command":"x"},"new":{"command":"run","env":{"MODE":"a"}}}}"#,
    )
    .expect("parse");

    apply_migration(&paths, &plan).expect("apply");

    let written = fs::read_to_string(paths.config_file()).expect("read");
    let cfg: ToolweirConfig = toml::from_str(&written).expect("valid");
    let commands: Vec<(String, String)> = cfg
        .servers
        .into_iter()
        .map(|(name, server)| match server.transport {
            UpstreamTransport::Stdio { command, .. } => (name.to_string(), command),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        (&written[..original.len()], commands),
        (
            original,
            vec![
                ("new".to_owned(), "run".to_owned()),
                ("old".to_owned(), "old".to_owned()),
            ]
        )
    );
}

#[test]
fn import_mcp_apply_leaves_a_config_it_cannot_append_to() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");
    let original = "servers = {}\n";
    fs::write(paths.config_file(), original).expect("config");
    let plan =
        parse_mcp_client_config(r#"{"mcpServers":{"new":{"command":"run"}}}"#).expect("parse");

    let result = apply_migration(&paths, &plan);

    assert_eq!(
        result.map_err(|err| err.to_string()).map(|_| ()),
        Err(format!(
            "cannot add servers to {} without rewriting it: TOML parse error at line 3, column 2\n  |\n3 | [servers.new]\n  |  ^^^^^^^\ncannot extend value of type inline table with a dotted key\n",
            paths.config_file().display()
        ))
    );
    assert_eq!(
        fs::read_to_string(paths.config_file()).expect("read"),
        original
    );
}

#[test]
fn import_mcp_scopes_env_placeholders_per_server() {
    let plan = parse_mcp_client_config(
        r#"{"mcpServers":{
            "one":{"command":"x","env":{"API_KEY":"aaa","ONE_TOKEN":"bbb"}},
            "two":{"command":"x","env":{"API_KEY":"ccc"}}
        }}"#,
    )
    .expect("parse");

    let envs: Vec<BTreeMap<String, String>> = plan
        .servers
        .into_values()
        .map(|cfg| match cfg.transport {
            UpstreamTransport::Stdio { env, .. } => env,
            other => panic!("unexpected {other:?}"),
        })
        .collect();

    let map = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    assert_eq!(
        (envs, plan.env_schema_keys),
        (
            vec![
                map(&[("API_KEY", "${ONE_API_KEY}"), ("ONE_TOKEN", "${ONE_TOKEN}")]),
                map(&[("API_KEY", "${TWO_API_KEY}")]),
            ],
            BTreeSet::from(["ONE_API_KEY", "ONE_TOKEN", "TWO_API_KEY"].map(str::to_owned))
        )
    );
}

#[test]
fn import_mcp_reports_server_names_that_collide() {
    for raw in [
        r#"{"mcpServers":{"my-db":{"command":"first"},"my.db":{"command":"second"}}}"#,
        r#"{"mcp":{"my-db":{"command":["first"]},"my.db":{"command":["second"]}}}"#,
    ] {
        let plan = parse_mcp_client_config(raw).expect("parse");

        let commands: Vec<String> = plan
            .servers
            .into_values()
            .map(|cfg| match cfg.transport {
                UpstreamTransport::Stdio { command, .. } => command,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(
            (commands, plan.skipped),
            (
                vec!["first".to_owned()],
                vec!["my.db: another server already uses the name 'my_db'".to_owned()]
            )
        );
    }
}

#[test]
fn diff_refuses_a_version_that_is_not_a_snapshot() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let error = diff_asset(&paths, AssetKind::Script, &asset("a"), Some("../../.."))
        .expect_err("traversal")
        .to_string();

    assert_eq!(
        error,
        format!(
            "I/O error on {}: version '../../..' not found for scripts 'a'",
            paths
                .versions_dir()
                .join("scripts/a")
                .join("../../..")
                .display()
        )
    );
}

#[test]
fn versions_are_ordered_by_number() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    let versions = paths.versions_dir().join("scripts/a");
    for name in ["v9999", "v10000", "v0002", "vnext"] {
        fs::create_dir_all(versions.join(name)).expect("dir");
    }

    assert_eq!(
        list_versions(&paths, AssetKind::Script, &asset("a")).expect("list"),
        ["v10000", "v9999", "v0002"].map(str::to_owned).to_vec()
    );
}

#[test]
fn concurrent_snapshots_get_distinct_versions() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");
    fs::write(paths.skills_dir().join("a.md"), "body").expect("skill");

    let mut taken: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..32)
            .map(|_| scope.spawn(|| snapshot_skill(&paths, &asset("a")).expect("snapshot")))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join").expect("version"))
            .collect()
    });
    taken.sort();

    assert_eq!(
        taken,
        (1..=32).map(|n| format!("v{n:04}")).collect::<Vec<_>>()
    );
}

#[test]
fn concurrent_script_hash_records_are_all_kept() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());

    std::thread::scope(|scope| {
        for n in 0..32 {
            let paths = &paths;
            scope.spawn(move || {
                record_script_hash(paths, &asset(&format!("s{n}")), "code").expect("record");
            });
        }
    });

    let raw = fs::read_to_string(paths.data_dir.join("script_hashes.json")).expect("read");
    let recorded: BTreeMap<String, String> = serde_json::from_str(&raw).expect("json");
    let expected: BTreeMap<String, String> = (0..32)
        .map(|n| (format!("s{n}"), sha256_hex(b"code")))
        .collect();
    assert_eq!(recorded, expected);
}

#[test]
fn non_ascii_query_filters_results() {
    let store = Store::open_in_memory().expect("db");
    let skill = |name: &str, description: &str| SkillAsset {
        name: asset(name),
        description: description.to_owned(),
        requires_mcp: Vec::new(),
        body: "body".to_owned(),
    };
    store
        .replace_skills(&[
            skill("german", "\u{fc}berweisung"),
            skill("other", "unrelated"),
        ])
        .expect("index");

    let names = |query: &str| -> Vec<String> {
        store
            .search(query, 10)
            .expect("search")
            .into_iter()
            .map(|hit| hit.name)
            .collect()
    };

    assert_eq!(
        (
            names("\u{fc}berweisung"),
            names("\u{65e5}\u{672c}"),
            names("\u{1f680}"),
            names("kind:skill"),
        ),
        (
            vec!["german".to_owned()],
            Vec::new(),
            Vec::new(),
            vec!["german".to_owned(), "other".to_owned()],
        )
    );
}

#[test]
fn resolve_refuses_a_run_that_is_no_longer_active() {
    let dir = tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("t.db")).expect("db");
    store
        .claim_workflow("r1", "script", "a", 60_000)
        .expect("claim");
    store
        .append_step("r1", "a", 0, "approve", StepKind::Signal, None)
        .expect("step");
    store.cancel_workflow("r1").expect("cancel");
    let before = store.inspect_workflow("r1").expect("inspect");

    let error = store
        .resolve_step("r1", "approve", &StepOutcome::Done(json!(1)))
        .expect_err("cancelled")
        .to_string();

    assert_eq!(
        (error, store.inspect_workflow("r1").expect("inspect")),
        (
            "workflow run \"r1\" is cancelled; its steps cannot be resolved".to_owned(),
            before
        )
    );
}

#[test]
fn unapproved_project_fails_promotion_before_anything_is_written() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(&dir.path().join("home"));
    paths.ensure_dirs().expect("dirs");
    let store = Arc::new(Store::open(&paths.db_file()).expect("db"));
    Promoter::new(paths.clone(), Arc::clone(&store))
        .commit_active(&proposal("a", "return 1;"))
        .expect("v1");
    let project = dir.path().join("repo");
    fs::create_dir_all(project.join(".toolweir")).expect("project");
    fs::write(project.join(".toolweir.toml"), "").expect("overlay");
    let in_project = paths.clone().with_project_dir(Some(project));

    Promoter::new(in_project, store)
        .commit_active(&proposal("a", "return 2;"))
        .expect_err("unapproved project");

    assert_eq!(
        (
            list_versions(&paths, AssetKind::Script, &asset("a")).expect("list"),
            fs::read_to_string(paths.scripts_dir().join("a.js")).expect("js"),
        ),
        (Vec::<String>::new(), "return 1;".to_owned())
    );
}

#[test]
fn kv_ttl_beyond_i64_range_does_not_expire_the_entry() {
    let store = Store::open_in_memory().expect("db");
    store.kv_set("k", &json!(1), Some(u64::MAX)).expect("set");

    assert_eq!(store.kv_get("k").expect("get"), Some(json!(1)));
}
