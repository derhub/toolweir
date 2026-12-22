#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use common::FixedGate;
use std::collections::BTreeMap;
use std::sync::Arc;

use tempfile::tempdir;
use toolweir::promotion::{ApprovalDecision, Promoter, PromotionOutcome, Proposal, ProposalKind};
use toolweir::store::{
    IndexKind, InputParamSpec, Store, ToolIndexEntry, load_active_scripts, load_active_skills,
};
use toolweir::types::{AppPaths, AssetName, ServerName};

fn sample_proposal(name: &str, kind: ProposalKind) -> Proposal {
    Proposal {
        name: AssetName::parse(name).unwrap(),
        description: "Sync unpaid invoices from stripe to notion".to_owned(),
        inputs: BTreeMap::from([(
            "since".to_owned(),
            InputParamSpec {
                param_type: "string".to_owned(),
                required: true,
                description: "ISO date".to_owned(),
            },
        )]),
        requires_mcp: vec![
            ServerName::parse("stripe").unwrap(),
            ServerName::parse("notion").unwrap(),
        ],
        kind,
    }
}

#[tokio::test]
async fn approved_proposal_commits_atomically_and_ranks_above_upstream_tools() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    store
        .replace_tools(&[ToolIndexEntry {
            server: "stripe".to_owned(),
            name: "list_invoices".to_owned(),
            description: "Sync unpaid invoices from stripe to notion".to_owned(),
            signature: "mcp.stripe.list_invoices({ since?: string })".to_owned(),
        }])
        .expect("index tool");

    let svc = Promoter::new(paths.clone(), Arc::clone(&store));
    let proposal = sample_proposal(
        "sync_invoices",
        ProposalKind::Both {
            code: "async function run(args) { return await mcp.stripe.list_invoices(args); }"
                .to_owned(),
            instructions: "Use scripts.sync_invoices when triaging unpaid invoices.".to_owned(),
        },
    );

    let outcome = svc
        .submit(proposal, &FixedGate(ApprovalDecision::Approved))
        .await
        .expect("submit");
    match outcome {
        PromotionOutcome::Promoted { name, files } => {
            assert_eq!(name.as_str(), "sync_invoices");
            assert_eq!(
                files,
                vec![
                    paths.scripts_dir().join("sync_invoices.toml"),
                    paths.scripts_dir().join("sync_invoices.js"),
                    paths.skills_dir().join("sync_invoices.md"),
                ]
            );
            assert!(files.iter().all(|p| p.exists()));
        }
        other => panic!("expected promoted, got {other:?}"),
    }

    let scripts = load_active_scripts(&paths).expect("load scripts");
    let skills = load_active_skills(&paths).expect("load skills");
    let script_names: Vec<&str> = scripts.iter().map(|s| s.manifest.name.as_str()).collect();
    let skill_names: Vec<&str> = skills.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        (script_names, skill_names),
        (vec!["sync_invoices"], vec!["sync_invoices"])
    );

    let hits = store.search("unpaid invoices", 10).expect("search");
    let hit_keys: Vec<(IndexKind, &str)> = hits.iter().map(|h| (h.kind, h.name.as_str())).collect();
    assert_eq!(
        hit_keys,
        vec![
            (IndexKind::Script, "sync_invoices"),
            (IndexKind::Skill, "sync_invoices"),
            (IndexKind::Tool, "list_invoices"),
        ]
    );
}

#[tokio::test]
async fn declined_proposal_is_quarantined_and_never_auto_loaded() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let svc = Promoter::new(paths.clone(), Arc::clone(&store));
    let proposal = sample_proposal(
        "draft_invoice_macro",
        ProposalKind::Script {
            code: "async function run() { return 42; }".to_owned(),
        },
    );

    let outcome = svc
        .submit(
            proposal,
            &FixedGate(ApprovalDecision::Declined {
                reason: Some("needs review".to_owned()),
            }),
        )
        .await
        .expect("submit");

    match outcome {
        PromotionOutcome::Staged {
            name,
            staging_path,
            reason,
        } => {
            assert_eq!(name.as_str(), "draft_invoice_macro");
            assert!(staging_path.exists());
            assert_eq!(reason.as_deref(), Some("needs review"));
        }
        other => panic!("expected staged, got {other:?}"),
    }

    assert!(load_active_scripts(&paths).expect("scripts").is_empty());
    assert!(
        store
            .search("draft_invoice_macro", 10)
            .expect("search")
            .is_empty()
    );

    let staged = svc.list_staged().expect("list staged");
    let staged_names: Vec<&str> = staged.iter().map(|s| s.proposal.name.as_str()).collect();
    assert_eq!(staged_names, vec!["draft_invoice_macro"]);
    let promoted_files = svc
        .promote_staged(&AssetName::parse("draft_invoice_macro").unwrap())
        .expect("promote staged");
    assert_eq!(
        promoted_files,
        vec![
            paths.scripts_dir().join("draft_invoice_macro.toml"),
            paths.scripts_dir().join("draft_invoice_macro.js"),
        ]
    );
    assert!(svc.list_staged().expect("list staged").is_empty());
    let active: Vec<String> = load_active_scripts(&paths)
        .expect("scripts")
        .into_iter()
        .map(|s| s.manifest.name.to_string())
        .collect();
    assert_eq!(active, vec!["draft_invoice_macro"]);
    let indexed: Vec<String> = store
        .search("draft_invoice_macro", 10)
        .expect("search")
        .into_iter()
        .map(|h| h.name)
        .collect();
    assert_eq!(indexed, vec!["draft_invoice_macro"]);
}

#[test]
fn call_sequence_telemetry_emits_hint_on_repeat_or_multi_step_chain() {
    let store = Store::open_in_memory().expect("in memory store");

    let first = store
        .record_call_sequence(&["mcp.github.list_prs".to_owned()], true)
        .expect("record 1");
    assert!(first.is_none());

    let second = store
        .record_call_sequence(&["mcp.github.list_prs".to_owned()], true)
        .expect("record 2")
        .expect("expected repeat hint");
    assert_eq!(second.run_count, 2);

    let chain = store
        .record_call_sequence(
            &[
                "mcp.stripe.list_invoices".to_owned(),
                "mcp.notion.query_db".to_owned(),
                "mcp.slack.post_message".to_owned(),
            ],
            true,
        )
        .expect("record chain")
        .expect("expected multi-step hint");
    assert_eq!(
        chain.steps,
        vec![
            "mcp.stripe.list_invoices",
            "mcp.notion.query_db",
            "mcp.slack.post_message",
        ]
    );
}
