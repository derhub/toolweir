#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use tw_model::{
    BlobRef, Body, Compensation, EffectEvent, ForkOrigin, LineageId, RunEnd, RunId, Seq, WallMs,
};
use tw_store::{Blob, EffectState, Epoch, Purged, Store, StoreError};

#[test]
fn shred_makes_payload_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let (run, lin) = (run_id("run1"), lineage("lin1"));
    let (mut store, epoch) = start_run(&path, &run, "owner", &lin);
    let args = store.put_blob(&run, br#"{"title":"t"}"#).unwrap();
    let result = store.put_blob(&run, br#"{"number":7}"#).unwrap();
    recorded(
        store
            .append(&run, epoch, intended_write("c1", effect_key(&lin, 0)))
            .unwrap(),
    );

    let shredded = store.shred_run(&run).unwrap();

    assert_eq!(
        (
            shredded,
            store.get_blob(&run, args).unwrap(),
            store.get_blob(&run, result).unwrap(),
            store
                .effect(&effect_key(&lin, 0))
                .unwrap()
                .map(|row| row.state),
        ),
        (
            true,
            Some(Blob::Shredded),
            Some(Blob::Shredded),
            Some(EffectState::Intended)
        )
    );
}

#[test]
fn shredded_run_takes_no_new_payload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("lin1"));
    store.put_blob(&run, b"first").unwrap();
    store.shred_run(&run).unwrap();

    let err = store.put_blob(&run, b"second").unwrap_err();

    assert!(
        matches!(err, StoreError::Shredded(ref r) if *r == run),
        "{err}"
    );
}

#[test]
fn shred_with_a_wal_reader_is_not_reported_done_until_retried() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("lin1"));
    let blob = store.put_blob(&run, b"payload").unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM events;")
        .unwrap();

    let busy = store.shred_run(&run).map_err(|err| err.to_string());
    reader.execute_batch("COMMIT").unwrap();
    let retried = store.shred_run(&run).unwrap();

    assert_eq!(
        (busy, retried, store.get_blob(&run, blob).unwrap()),
        (
            Err(
                "a reader holds the WAL; the shredded key may remain in it until a retry succeeds"
                    .to_owned()
            ),
            false,
            Some(Blob::Shredded)
        )
    );
}

const DAY: i64 = 86_400_000;

/// `days` from now.
fn in_days(days: i64) -> WallMs {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    WallMs::new(i64::try_from(since.as_millis()).unwrap() + days * DAY)
}

fn completed_run() -> Body {
    Body::Finished {
        end: RunEnd::Completed(BlobRef::new(0)),
    }
}

/// Starts `run` in `lineage` with one payload and gives up nothing yet.
fn add_run(store: &mut Store, run: &RunId, body: Body) -> (Epoch, BlobRef) {
    let epoch = store.acquire(run, "owner", in_days(0), TTL).unwrap();
    recorded(store.append(run, epoch, body).unwrap());
    (epoch, store.put_blob(run, b"payload").unwrap())
}

/// The `RunStarted` of a fork of `parent`.
fn forked_from(parent: &RunId, lineage: &LineageId) -> Body {
    let mut started = run_started(lineage);
    let Body::RunStarted { origin, .. } = &mut started else {
        unreachable!()
    };
    *origin = Some(ForkOrigin {
        parent: parent.clone(),
        at: Seq::new(1),
        dispositions: Vec::new(),
    });
    started
}

fn end(store: &mut Store, run: &RunId, epoch: Epoch) {
    recorded(store.append(run, epoch, completed_run()).unwrap());
    store.release(run, "owner", epoch).unwrap();
}

fn open(dir: &tempfile::TempDir) -> Store {
    Store::open(&dir.path().join("tw.db"), &master(), &key()).unwrap()
}

fn nothing() -> Purged {
    Purged::default()
}

#[test]
fn a_run_loses_payloads_then_events_then_ledger_rows() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let (run, lin) = (run_id("run1"), lineage("lin1"));
    let (epoch, blob) = add_run(&mut store, &run, run_started(&lin));
    let write = effect_key(&lin, 0);
    recorded(
        store
            .append(&run, epoch, intended_write("c1", write))
            .unwrap(),
    );
    recorded(store.append(&run, epoch, completed_ok("c1")).unwrap());
    end(&mut store, &run, epoch);

    assert_eq!(store.purge(in_days(29)).unwrap(), nothing());
    assert_eq!(
        store.get_blob(&run, blob).unwrap(),
        Some(Blob::Data(b"payload".to_vec()))
    );

    let shredded = Purged {
        shredded: 1,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(31)).unwrap(), shredded);
    assert_eq!(store.get_blob(&run, blob).unwrap(), Some(Blob::Shredded));
    assert_eq!(store.read_run(&run).unwrap().len(), 4);

    assert_eq!(store.purge(in_days(179)).unwrap(), nothing());
    let events = Purged {
        events: 1,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(181)).unwrap(), events);
    assert_eq!(
        store.read_run(&run).unwrap_err().to_string(),
        "retention deleted the events of run run1; it cannot be shown, resumed, forked, or rolled back"
    );

    assert_eq!(store.purge(in_days(364)).unwrap(), nothing());
    assert_eq!(
        store.effect(&write).unwrap().map(|row| row.state),
        Some(EffectState::Done)
    );
    let ledger = Purged {
        ledger: 1,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(366)).unwrap(), ledger);
    assert_eq!(store.effect(&write).unwrap(), None);
    assert_eq!(store.list_runs().unwrap(), Vec::new());
}

#[test]
fn pinned_runs_survive_purge() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let (lost, lost_lin) = (run_id("lost"), lineage("lin1"));
    let (epoch, lost_blob) = add_run(&mut store, &lost, run_started(&lost_lin));
    let lost_write = intended_write("c1", effect_key(&lost_lin, 0));
    recorded(store.append(&lost, epoch, lost_write).unwrap());
    recorded(store.append(&lost, epoch, unknown("c1")).unwrap());
    end(&mut store, &lost, epoch);

    let (stuck, stuck_lin) = (run_id("stuck"), lineage("lin2"));
    let (epoch, stuck_blob) = add_run(&mut store, &stuck, run_started(&stuck_lin));
    let stuck_write = intended_write("c1", effect_key(&stuck_lin, 0));
    recorded(store.append(&stuck, epoch, stuck_write).unwrap());
    recorded(store.append(&stuck, epoch, completed_ok("c1")).unwrap());
    end(&mut store, &stuck, epoch);
    // The rollback that tried to reverse it, and what it knows, stay as well.
    let rollback = run_id("rollback");
    let (epoch, rollback_blob) = add_run(&mut store, &rollback, run_started(&stuck_lin));
    let tried = Body::Effect(EffectEvent::CompensationFor {
        call: call_id("c-1"),
        compensates: (stuck.clone(), call_id("c1")),
        by: Compensation::Call,
    });
    recorded(store.append(&rollback, epoch, tried).unwrap());
    end(&mut store, &rollback, epoch);

    let purged = store.purge(in_days(4_000)).unwrap();

    let held = vec![
        (lost.clone(), call_id("c1")),
        (stuck.clone(), call_id("c1")),
    ];
    assert_eq!(purged, Purged { held, ..nothing() });
    let payload = Some(Blob::Data(b"payload".to_vec()));
    assert_eq!(store.get_blob(&lost, lost_blob).unwrap(), payload);
    assert_eq!(store.get_blob(&stuck, stuck_blob).unwrap(), payload);
    assert_eq!(store.get_blob(&rollback, rollback_blob).unwrap(), payload);
    assert_eq!(store.read_run(&lost).unwrap().len(), 4);
    assert!(store.compensation_tried(&stuck, &call_id("c1")).unwrap());
    assert_eq!(
        [
            store
                .effect(&effect_key(&lost_lin, 0))
                .unwrap()
                .map(|row| row.state),
            store
                .effect(&effect_key(&stuck_lin, 0))
                .unwrap()
                .map(|row| row.state),
        ],
        [Some(EffectState::Unknown), Some(EffectState::CompStuck)]
    );
}

#[test]
fn an_unfinished_fork_keeps_every_run_above_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let lin = lineage("lin1");
    let (top, middle, fork) = (run_id("top"), run_id("middle"), run_id("fork"));
    let (epoch, top_blob) = add_run(&mut store, &top, run_started(&lin));
    end(&mut store, &top, epoch);
    let (epoch, middle_blob) = add_run(&mut store, &middle, forked_from(&top, &lin));
    end(&mut store, &middle, epoch);
    let (epoch, _) = add_run(&mut store, &fork, forked_from(&middle, &lin));

    let while_open = store.purge(in_days(4_000)).unwrap();
    let payload = Some(Blob::Data(b"payload".to_vec()));
    assert_eq!(while_open, nothing());
    assert_eq!(store.get_blob(&top, top_blob).unwrap(), payload);
    assert_eq!(store.get_blob(&middle, middle_blob).unwrap(), payload);

    end(&mut store, &fork, epoch);
    let after = Purged {
        shredded: 3,
        events: 3,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(4_000)).unwrap(), after);
}

/// Labeled `toolweir call` runs share one lineage that never goes quiet.
#[test]
fn unrelated_runs_of_one_lineage_lose_payloads_apart_and_keep_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let lin = lineage("cli");
    let (old, open_run) = (run_id("old"), run_id("open"));
    let (epoch, blob) = add_run(&mut store, &old, run_started(&lin));
    let write = effect_key(&lin, 0);
    recorded(
        store
            .append(&old, epoch, intended_write("c1", write))
            .unwrap(),
    );
    recorded(store.append(&old, epoch, completed_ok("c1")).unwrap());
    end(&mut store, &old, epoch);
    let (_, open_blob) = add_run(&mut store, &open_run, run_started(&lin));

    let purged = store.purge(in_days(4_000)).unwrap();

    let expected = Purged {
        shredded: 1,
        events: 1,
        ..nothing()
    };
    assert_eq!(purged, expected);
    assert_eq!(store.get_blob(&old, blob).unwrap(), None);
    assert_eq!(
        store.get_blob(&open_run, open_blob).unwrap(),
        Some(Blob::Data(b"payload".to_vec()))
    );
    assert_eq!(
        store.effect(&write).unwrap().map(|row| row.state),
        Some(EffectState::Done)
    );
}

/// A finished run is leased while it is forked or rolled back.
#[test]
fn a_run_someone_holds_is_not_purged() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let run = run_id("run1");
    let (epoch, _) = add_run(&mut store, &run, run_started(&lineage("lin1")));
    end(&mut store, &run, epoch);
    let epoch = store.acquire(&run, "forker", in_days(40), TTL).unwrap();

    assert_eq!(store.purge(in_days(40)).unwrap(), nothing());
    store.release(&run, "forker", epoch).unwrap();
    let shredded = Purged {
        shredded: 1,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(40)).unwrap(), shredded);
}

#[test]
fn purge_with_a_wal_reader_says_so_until_a_later_one_gets_through() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let run = run_id("run1");
    let (epoch, _) = add_run(&mut store, &run, run_started(&lineage("lin1")));
    end(&mut store, &run, epoch);
    let reader = rusqlite::Connection::open(dir.path().join("tw.db")).unwrap();
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM events;")
        .unwrap();

    let held = store.purge(in_days(31)).unwrap();
    reader.execute_batch("COMMIT").unwrap();
    let retried = store.purge(in_days(31)).unwrap();

    let expected = Purged {
        shredded: 1,
        wal_held: true,
        ..nothing()
    };
    assert_eq!((held, retried), (expected, nothing()));
}

/// The user may settle a write long after its run ended, and then roll the run back.
#[test]
fn the_periods_start_again_when_a_call_is_settled_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let (run, lin) = (run_id("run1"), lineage("lin1"));
    let (epoch, _) = add_run(&mut store, &run, run_started(&lin));
    let write = intended_write("c1", effect_key(&lin, 0));
    recorded(store.append(&run, epoch, write).unwrap());
    recorded(store.append(&run, epoch, completed_ok("c1")).unwrap());
    end(&mut store, &run, epoch);
    // The store stamps with the real clock, so the later decision is dated by hand.
    let settled_at = in_days(20).get();
    let raw = rusqlite::Connection::open(dir.path().join("tw.db")).unwrap();
    raw.execute("UPDATE calls SET at = ?1", [settled_at])
        .unwrap();
    raw.execute("UPDATE effects SET at = ?1", [settled_at])
        .unwrap();
    drop(raw);

    assert_eq!(store.purge(in_days(49)).unwrap(), nothing());
    let log = Purged {
        shredded: 1,
        events: 1,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(384)).unwrap(), log);
    let ledger = Purged {
        ledger: 1,
        ..nothing()
    };
    assert_eq!(store.purge(in_days(386)).unwrap(), ledger);
}
