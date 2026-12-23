#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Barrier};
use std::thread;

use common::*;
use tw_store::{Store, StoreError};

#[test]
fn seq_dense_under_two_writers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let lin = lineage("lin1");
    let mut store = Store::open(&path, &master(), &key()).unwrap();
    let epoch = store
        .acquire(&run, "owner", tw_model::WallMs::new(1_000), TTL)
        .unwrap();
    drop(store);
    let started = Arc::new(Barrier::new(2));

    // Writer a appends RunStarted plus 49 events, writer b 50 events, concurrently
    // once the run exists; each on its own connection.
    let writer = |name: &'static str, first_is_start: bool| {
        let (path, run, lin, started) = (path.clone(), run.clone(), lin.clone(), started.clone());
        thread::spawn(move || {
            let mut store = Store::open(&path, &master(), &key()).unwrap();
            if first_is_start {
                recorded(store.append(&run, epoch, run_started(&lin)).unwrap());
            }
            started.wait();
            let count = if first_is_start { 49 } else { 50 };
            for i in 0..count {
                recorded(
                    store
                        .append(&run, epoch, denied(&format!("{name}{i}")))
                        .unwrap(),
                );
            }
        })
    };
    let handles = [writer("a", true), writer("b", false)];
    for handle in handles {
        handle.join().unwrap();
    }

    let seqs: Vec<u64> = Store::open(&path, &master(), &key())
        .unwrap()
        .read_run(&run)
        .unwrap()
        .iter()
        .map(|event| event.seq.get())
        .collect();
    assert_eq!(seqs, (1..=100).collect::<Vec<u64>>());
}

#[test]
fn append_before_run_started_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let mut store = Store::open(&dir.path().join("tw.db"), &master(), &key()).unwrap();
    let epoch = store
        .acquire(&run, "owner", tw_model::WallMs::new(1_000), TTL)
        .unwrap();

    let err = store.append(&run, epoch, denied("c1")).unwrap_err();

    assert_eq!(err.to_string(), "run run1 has not started");
    assert!(matches!(err, StoreError::UnknownRun(_)));
}

#[test]
fn read_run_returns_appended_events() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let lin = lineage("lin1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    let second = recorded(store.append(&run, epoch, denied("c1")).unwrap());

    let events = store.read_run(&run).unwrap();

    assert_eq!(events.last(), Some(&second));
    assert_eq!(events.len(), 2);
}

#[test]
fn call_id_is_not_intended_again_after_done() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let lin = lineage("lin1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    recorded(store.append(&run, epoch, completed_ok("c1")).unwrap());

    let err = store
        .append(&run, epoch, intended_write("c1", effect_key(&lin, 1)))
        .unwrap_err();

    assert_eq!(
        err.to_string(),
        "run run1 call c1: no not_sent record to move to intended"
    );
}

#[test]
fn not_sent_call_is_not_intended_again_with_another_effect_key() {
    let dir = tempfile::tempdir().unwrap();
    let run = run_id("run1");
    let lin = lineage("lin1");
    let (mut store, epoch) = start_run(&dir.path().join("tw.db"), &run, "owner", &lin);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );
    recorded(store.append(&run, epoch, completed_not_sent("c1")).unwrap());

    let other_key = store.append(&run, epoch, intended_write("c1", effect_key(&lin, 1)));
    let same_key = store.append(&run, epoch, intended_write("c1", effect_key(&lin, 0)));

    assert_eq!(
        (
            other_key.unwrap_err().to_string(),
            same_key
                .map(|appended| matches!(appended, tw_store::Appended::Recorded(_)))
                .unwrap()
        ),
        (
            "run run1 call c1: no not_sent record to move to intended".to_owned(),
            true
        )
    );
}
