#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};
use serde_json::json;
use tempfile::{TempDir, tempdir};
use toolweir::store::{Claim, RunOutcome, StepKind, Store};

const SCRIPT: &str = "toolweir.workflow('r', async () => 1)";
const DAY_SECS: i64 = 24 * 3600;

fn new_database() -> (TempDir, PathBuf) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("toolweir.db");
    Store::open(&path).unwrap();
    (dir, path)
}

fn secs_ago(days: i64) -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(now.as_secs()).unwrap() - days * DAY_SECS
}

fn column(path: &PathBuf, sql: &str) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn.prepare(sql).unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn insert_telemetry(path: &PathBuf, label: &str, at: i64) {
    let conn = Connection::open(path).unwrap();
    conn.execute(
        "INSERT INTO call_sequences (sequence_hash, steps_json, succeeded, created_at)
         VALUES (?1, '[]', 1, ?2)",
        params![label, at],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO execution_log (started_at, duration_ms, succeeded, calls_json, error_summary)
         VALUES (?2, 1, 1, '[]', ?1)",
        params![label, at],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO context_savings (event_type, raw_bytes, returned_bytes, created_at)
         VALUES (?1, 1, 1, ?2)",
        params![label, at],
    )
    .unwrap();
}

/// A run with one journal step, left as `outcome` (`None` stays running) and aged.
fn insert_run(path: &PathBuf, run_id: &str, outcome: Option<RunOutcome>, days: i64) {
    let store = Store::open(path).unwrap();
    store
        .claim_workflow(run_id, SCRIPT, "owner", 60_000)
        .unwrap();
    store
        .append_step(run_id, "owner", 0, "step", StepKind::Run, None)
        .unwrap();
    if let Some(outcome) = outcome {
        store.release_workflow(run_id, "owner", &outcome).unwrap();
    }
    age_run(path, run_id, days);
}

fn age_run(path: &PathBuf, run_id: &str, days: i64) {
    let conn = Connection::open(path).unwrap();
    conn.execute(
        "UPDATE workflow_runs SET updated_at_ms = ?1 WHERE run_id = ?2",
        params![secs_ago(days) * 1000, run_id],
    )
    .unwrap();
}

#[test]
fn open_prunes_telemetry_older_than_window() {
    let (_dir, path) = new_database();
    insert_telemetry(&path, "old", secs_ago(31));
    insert_telemetry(&path, "recent", secs_ago(29));

    Store::open(&path).unwrap();

    let remaining = [
        column(&path, "SELECT sequence_hash FROM call_sequences"),
        column(&path, "SELECT error_summary FROM execution_log"),
        column(&path, "SELECT event_type FROM context_savings"),
    ];
    assert_eq!(remaining, [["recent"], ["recent"], ["recent"]]);
}

#[test]
fn open_prunes_only_finished_workflows() {
    let (_dir, path) = new_database();
    let completed = || Some(RunOutcome::Completed(json!(1)));
    insert_run(&path, "completed", completed(), 31);
    insert_run(&path, "failed", Some(RunOutcome::Failed("boom".into())), 31);
    insert_run(&path, "cancelled", None, 31);
    Store::open(&path)
        .unwrap()
        .cancel_workflow("cancelled")
        .unwrap();
    age_run(&path, "cancelled", 31);
    insert_run(&path, "completed-recent", completed(), 29);
    insert_run(&path, "running", None, 31);
    insert_run(&path, "suspended", Some(RunOutcome::Suspended), 31);

    let store = Store::open(&path).unwrap();

    let kept = ["completed-recent", "running", "suspended"];
    let remaining = [
        column(&path, "SELECT run_id FROM workflow_runs ORDER BY run_id"),
        column(&path, "SELECT run_id FROM workflow_journal ORDER BY run_id"),
    ];
    assert_eq!(remaining, [kept, kept]);
    assert_eq!(
        store
            .claim_workflow("completed", SCRIPT, "owner", 60_000)
            .unwrap(),
        Claim::Run(Vec::new())
    );
}

#[test]
fn open_checks_user_version() {
    let (_dir, path) = new_database();
    assert_eq!(
        column(
            &path,
            "SELECT CAST(user_version AS TEXT) FROM pragma_user_version"
        ),
        ["1"]
    );
    insert_telemetry(&path, "old", secs_ago(31));
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 2)
        .unwrap();

    let error = Store::open(&path).err().unwrap();

    assert_eq!(
        error.to_string(),
        "database schema version 2 is newer than the supported version 1; upgrade toolweir"
    );
    assert_eq!(
        column(&path, "SELECT event_type FROM context_savings"),
        ["old"]
    );
}
