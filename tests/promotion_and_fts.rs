use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use tempfile::tempdir;
use toolweir::promotion::{
    ApprovalDecision, ApprovalGate, PromotionError, PromotionOutcome, PromotionService, Proposal,
    ProposalKind,
};
use toolweir::store::{
    IndexKind, InputParamSpec, Store, ToolIndexEntry, load_active_scripts, load_active_skills,
};
use toolweir::types::{AppPaths, AssetName, ServerName};

struct FixedGate(ApprovalDecision);

#[async_trait]
impl ApprovalGate for FixedGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(self.0.clone())
    }
}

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

    let svc = PromotionService::new(paths.clone(), Arc::clone(&store));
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
            assert_eq!(files.len(), 3);
            assert!(files.iter().all(|p| p.exists()));
        }
        other => panic!("expected promoted, got {other:?}"),
    }

    let scripts = load_active_scripts(&paths).expect("load scripts");
    let skills = load_active_skills(&paths).expect("load skills");
    assert_eq!(scripts.len(), 1);
    assert_eq!(skills.len(), 1);

    let hits = store.search("unpaid invoices", 10).expect("search");
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].kind, IndexKind::Script);
    assert_eq!(hits[1].kind, IndexKind::Skill);
    assert_eq!(hits[2].kind, IndexKind::Tool);
}

#[tokio::test]
async fn declined_proposal_is_quarantined_and_never_auto_loaded() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("open db"));
    let svc = PromotionService::new(paths.clone(), Arc::clone(&store));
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

    // Operator promotes manually via review CLI.
    let staged = svc.list_staged().expect("list staged");
    assert_eq!(staged.len(), 1);
    let promoted_files = svc
        .promote_staged(&AssetName::parse("draft_invoice_macro").unwrap())
        .expect("promote staged");
    assert_eq!(promoted_files.len(), 2);
    assert!(svc.list_staged().expect("list staged").is_empty());
    assert_eq!(load_active_scripts(&paths).expect("scripts").len(), 1);
    assert_eq!(
        store
            .search("draft_invoice_macro", 10)
            .expect("search")
            .len(),
        1
    );
}

#[test]
fn call_sequence_telemetry_emits_hint_on_repeat_or_multi_step_chain() {
    let store = Store::open_in_memory().expect("in memory store");

    // First single-step run: no hint yet.
    let first = store
        .record_call_sequence(&["mcp.github.list_prs".to_owned()], true)
        .expect("record 1");
    assert!(first.is_none());

    // Second identical successful run: emits hint with run_count = 2.
    let second = store
        .record_call_sequence(&["mcp.github.list_prs".to_owned()], true)
        .expect("record 2")
        .expect("expected repeat hint");
    assert_eq!(second.run_count, 2);

    // Single run with 3 chained calls: emits hint immediately.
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
    assert_eq!(chain.steps.len(), 3);
}
