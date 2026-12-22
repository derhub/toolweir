use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use toolweir::store::{
    Claim, JournalEntry, RunOutcome, RunStatus, StepKind, StepOutcome, StepStatus, Store,
    WaitingStep, WorkflowDetail, WorkflowError, WorkflowRun, WorkflowSummary,
};

const SCRIPT: &str = "toolweir.workflow('r1', async () => 1)";
/// `printf '%s' "$SCRIPT" | shasum -a 256`
const SCRIPT_SHA: &str = "528cf238e9640d96712247cedd1726e89cd5938a8198dde8291c83a13ef1eb86";
const LEASE_MS: u64 = 60_000;

fn open_store() -> (TempDir, Store) {
    let dir = tempdir().unwrap();
    let store = Store::open(&dir.path().join("toolweir.db")).unwrap();
    (dir, store)
}

fn claim(store: &Store, owner: &str, lease_ms: u64) -> Result<Claim, WorkflowError> {
    store.claim_workflow("r1", SCRIPT, owner, lease_ms)
}

fn error_text<T: std::fmt::Debug>(result: Result<T, WorkflowError>) -> String {
    result.unwrap_err().to_string()
}

fn status(store: &Store) -> RunStatus {
    store.inspect_workflow("r1").unwrap().run.status
}

/// Returns the journal with timestamps zeroed so it compares as one value.
fn untimed(mut journal: Vec<JournalEntry>) -> Vec<JournalEntry> {
    for entry in &mut journal {
        entry.updated_at_ms = 0;
    }
    journal
}

fn entry(seq: u32, name: &str, kind: StepKind, status: StepStatus) -> JournalEntry {
    JournalEntry {
        seq,
        name: name.to_owned(),
        kind,
        status,
        value: None,
        error: None,
        wake_at_ms: None,
        updated_at_ms: 0,
    }
}

#[test]
fn claim_of_a_live_lease_fails_for_a_second_owner() {
    let (dir, store) = open_store();
    let other_process = Store::open(&dir.path().join("toolweir.db")).unwrap();

    assert_eq!(
        claim(&store, "a", LEASE_MS).unwrap(),
        Claim::Run(Vec::new())
    );
    assert_eq!(
        error_text(claim(&other_process, "b", LEASE_MS)),
        "workflow run \"r1\" is executing in another call; retry after it returns"
    );
}

#[test]
fn claim_of_an_expired_lease_succeeds_and_returns_the_journal() {
    let (_dir, store) = open_store();
    claim(&store, "a", 0).unwrap();
    store
        .append_step("r1", "a", 0, "charge", StepKind::Run, None)
        .unwrap();

    let Claim::Run(journal) = claim(&store, "b", LEASE_MS).unwrap() else {
        panic!("expected a run claim");
    };

    assert_eq!(
        untimed(journal),
        vec![entry(0, "charge", StepKind::Run, StepStatus::Pending)]
    );
    assert!(
        !store
            .release_workflow("r1", "a", &RunOutcome::Suspended)
            .unwrap()
    );
    assert_eq!(status(&store), RunStatus::Running);
}

#[test]
fn claim_after_release_resumes_suspends_and_finishes() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    assert!(
        store
            .release_workflow("r1", "a", &RunOutcome::Suspended)
            .unwrap()
    );

    assert_eq!(
        claim(&store, "b", LEASE_MS).unwrap(),
        Claim::Run(Vec::new())
    );
    assert!(
        store
            .release_workflow("r1", "b", &RunOutcome::Completed(json!({ "n": 1 })))
            .unwrap()
    );

    assert_eq!(
        claim(&store, "c", LEASE_MS).unwrap(),
        Claim::Finished(json!({ "n": 1 }))
    );
}

#[test]
fn claim_of_a_failed_run_reports_its_error() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .release_workflow("r1", "a", &RunOutcome::Failed("boom".to_owned()))
        .unwrap();

    assert_eq!(
        error_text(claim(&store, "b", LEASE_MS)),
        "workflow run \"r1\" is failed: boom"
    );
}

#[test]
fn claim_with_a_different_script_hash_names_the_stored_hash() {
    let (_dir, store) = open_store();
    claim(&store, "a", 0).unwrap();

    assert_eq!(
        error_text(store.claim_workflow("r1", "other()", "b", LEASE_MS)),
        format!(
            "workflow run \"r1\" was started by a different script (sha256 {SCRIPT_SHA}); use a new runId"
        )
    );
}

#[test]
fn cancel_during_a_claim_survives_the_owner_release() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store.cancel_workflow("r1").unwrap();

    let released = store
        .release_workflow("r1", "a", &RunOutcome::Completed(Value::Null))
        .unwrap();

    assert!(!released);
    assert_eq!(status(&store), RunStatus::Cancelled);
    assert_eq!(
        error_text(claim(&store, "b", LEASE_MS)),
        "workflow run \"r1\" is cancelled"
    );
    store.cancel_workflow("r1").unwrap();
}

#[test]
fn cancel_refuses_finished_and_unknown_runs() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .release_workflow("r1", "a", &RunOutcome::Completed(Value::Null))
        .unwrap();

    assert_eq!(
        error_text(store.cancel_workflow("r1")),
        "workflow run \"r1\" is completed; nothing to cancel"
    );
    assert_eq!(status(&store), RunStatus::Completed);
    assert_eq!(
        error_text(store.cancel_workflow("nope")),
        "workflow run \"nope\" not found"
    );
}

#[test]
fn resolve_stores_the_value_once_on_a_pending_step() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .append_step("r1", "a", 0, "approve", StepKind::Signal, None)
        .unwrap();

    store
        .resolve_step("r1", "approve", &StepOutcome::Done(json!({ "ok": true })))
        .unwrap();

    let mut expected = entry(0, "approve", StepKind::Signal, StepStatus::Done);
    expected.value = Some(json!({ "ok": true }));
    assert_eq!(
        untimed(store.inspect_workflow("r1").unwrap().journal),
        vec![expected]
    );
    let done = StepOutcome::Done(Value::Null);
    assert_eq!(
        error_text(store.resolve_step("r1", "approve", &done)),
        "workflow run \"r1\" has no pending step \"approve\""
    );
    assert_eq!(
        error_text(store.resolve_step("r1", "ship", &done)),
        "workflow run \"r1\" has no pending step \"ship\""
    );
    assert_eq!(
        error_text(store.resolve_step("nope", "ship", &done)),
        "workflow run \"nope\" not found"
    );
}

#[test]
fn resolve_and_settle_do_not_overwrite_each_other() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .append_step("r1", "a", 0, "charge", StepKind::Run, None)
        .unwrap();
    store
        .resolve_step("r1", "charge", &StepOutcome::Failed("declined".to_owned()))
        .unwrap();

    let settled = store
        .settle_step("r1", 0, &StepOutcome::Done(json!(1)))
        .unwrap();

    let mut expected = entry(0, "charge", StepKind::Run, StepStatus::Failed);
    expected.error = Some("declined".to_owned());
    assert!(!settled);
    assert_eq!(
        untimed(store.inspect_workflow("r1").unwrap().journal),
        vec![expected]
    );
}

#[test]
fn duplicate_step_name_is_refused() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .append_step("r1", "a", 0, "a", StepKind::Run, None)
        .unwrap();

    assert_eq!(
        error_text(store.append_step("r1", "a", 1, "a", StepKind::Run, None)),
        "workflow step name \"a\" is already used in run \"r1\""
    );
}

#[test]
fn inspect_returns_the_whole_run_and_journal() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .append_step("r1", "a", 1, "wait", StepKind::Sleep, Some(5_000))
        .unwrap();
    store
        .append_step("r1", "a", 0, "charge", StepKind::Run, None)
        .unwrap();
    assert!(
        store
            .settle_step("r1", 0, &StepOutcome::Done(Value::Null))
            .unwrap()
    );
    store
        .release_workflow("r1", "a", &RunOutcome::Suspended)
        .unwrap();

    let mut detail = store.inspect_workflow("r1").unwrap();
    assert!(detail.run.created_at_ms > 1_700_000_000_000);
    assert!(detail.run.updated_at_ms >= detail.run.created_at_ms);
    detail.run.created_at_ms = 0;
    detail.run.updated_at_ms = 0;
    detail.journal = untimed(detail.journal);

    let mut charge = entry(0, "charge", StepKind::Run, StepStatus::Done);
    charge.value = Some(Value::Null);
    let mut wait = entry(1, "wait", StepKind::Sleep, StepStatus::Pending);
    wait.wake_at_ms = Some(5_000);
    assert_eq!(
        detail,
        WorkflowDetail {
            run: WorkflowRun {
                run_id: "r1".to_owned(),
                script_sha256: SCRIPT_SHA.to_owned(),
                script: SCRIPT.to_owned(),
                status: RunStatus::Suspended,
                claim_owner: None,
                claim_expires_at_ms: None,
                result: None,
                error: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            },
            journal: vec![charge, wait],
        }
    );
    assert_eq!(
        error_text(store.inspect_workflow("nope")),
        "workflow run \"nope\" not found"
    );
}

#[test]
fn inspect_list_orders_newest_first_with_the_waiting_step() {
    let (_dir, store) = open_store();
    claim(&store, "a", LEASE_MS).unwrap();
    store
        .append_step("r1", "a", 0, "approve", StepKind::Signal, None)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    store.claim_workflow("r2", SCRIPT, "b", LEASE_MS).unwrap();

    let mut runs = store.list_workflows().unwrap();
    for run in &mut runs {
        run.updated_at_ms = 0;
    }

    assert_eq!(
        runs,
        vec![
            WorkflowSummary {
                run_id: "r2".to_owned(),
                status: RunStatus::Running,
                waiting: None,
                updated_at_ms: 0,
            },
            WorkflowSummary {
                run_id: "r1".to_owned(),
                status: RunStatus::Running,
                waiting: Some(WaitingStep {
                    seq: 0,
                    kind: StepKind::Signal,
                    name: "approve".to_owned(),
                    wake_at_ms: None,
                }),
                updated_at_ms: 0,
            },
        ]
    );
}
