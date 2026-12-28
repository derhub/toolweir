#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{BlobRef, Body, RunEnd, SignalId, SignalName, WaitEvent, Waiting, WallMs};
use tw_store::{Blob, Epoch, Queued, Store, StoreError};

const FAR: i64 = i64::MAX / 2;

struct Held {
    _dir: tempfile::TempDir,
    store: Store,
    epoch: Epoch,
}

impl Held {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tw.db");
        let (store, epoch) = start_run(&path, &run_id("run1"), "owner", &lineage("l"));
        Self {
            _dir: dir,
            store,
            epoch,
        }
    }

    fn append(&mut self, body: Body) -> Result<(), StoreError> {
        let appended = self.store.append(&run_id("run1"), self.epoch, body)?;
        recorded(appended);
        Ok(())
    }

    fn sleep_until(&mut self, wake_at: i64) {
        self.append(timer(wake_at)).unwrap();
        self.append(Body::Suspended {
            waiting: Waiting::Timer {
                call: call_id("c-1"),
                wake_at: WallMs::new(wake_at),
            },
        })
        .unwrap();
    }

    fn send(&mut self, id: &str, payload: &[u8]) -> Result<Queued, StoreError> {
        let id = SignalId::parse(id).unwrap();
        self.store.put_signal(&run_id("run1"), &id, &go(), payload)
    }

    fn to_wake(&self, at: i64) -> Vec<String> {
        let runs = self.store.runs_to_wake(WallMs::new(at)).unwrap();
        runs.into_iter().map(|(run, _)| run.to_string()).collect()
    }

    fn state(&self) -> String {
        self.store.list_runs().unwrap()[0].state.clone()
    }
}

fn go() -> SignalName {
    SignalName::parse("go").unwrap()
}

fn timer(wake_at: i64) -> Body {
    Body::Wait(WaitEvent::TimerSet {
        call: call_id("c-1"),
        ms: 5,
        wake_at: WallMs::new(wake_at),
    })
}

fn awaited() -> Body {
    Body::Wait(WaitEvent::SignalAwaited {
        call: call_id("c-1"),
        name: go(),
        timeout_ms: None,
        wake_at: None,
    })
}

fn received(signal: &str) -> Body {
    Body::Wait(WaitEvent::SignalReceived {
        call: call_id("c-1"),
        signal: SignalId::parse(signal).unwrap(),
        payload: BlobRef::new(1),
    })
}

fn fired() -> Body {
    Body::Wait(WaitEvent::TimerFired {
        call: call_id("c-1"),
    })
}

#[test]
fn sleeping_run_is_to_wake_from_its_time_on() {
    let mut held = Held::new();
    held.sleep_until(5_000);

    assert_eq!(
        (held.state(), held.to_wake(4_999), held.to_wake(5_000)),
        ("sleeping".to_owned(), vec![], vec!["run1".to_owned()])
    );
}

#[test]
fn timer_fires_once() {
    let mut held = Held::new();
    held.append(timer(5_000)).unwrap();
    held.append(fired()).unwrap();

    let again = held.append(fired()).unwrap_err();

    assert_eq!(
        again.to_string(),
        "run run1 call c-1: no waiting record to move to fired"
    );
}

#[test]
fn a_wait_without_a_timeout_never_fires() {
    let mut held = Held::new();
    held.append(awaited()).unwrap();

    assert!(matches!(
        held.append(fired()),
        Err(StoreError::InvalidTransition { .. })
    ));
}

#[test]
fn signal_of_one_id_is_kept_and_taken_once() {
    let mut held = Held::new();
    held.append(awaited()).unwrap();
    assert_eq!(held.to_wake(0), Vec::<String>::new());

    assert_eq!(held.send("s1", b"1").unwrap(), Queued::New);
    assert_eq!(held.send("s1", b"2").unwrap(), Queued::Duplicate);

    let run = run_id("run1");
    let signal = held.store.next_signal(&run, &go(), None).unwrap().unwrap();
    assert_eq!(
        held.store.get_blob(&run, signal.payload).unwrap(),
        Some(Blob::Data(b"1".to_vec()))
    );
    assert_eq!(held.to_wake(0), ["run1"]);
    held.append(received("s1")).unwrap();
    assert_eq!(held.store.next_signal(&run, &go(), None).unwrap(), None);
    assert!(matches!(
        held.append(received("s1")),
        Err(StoreError::InvalidTransition { .. })
    ));
    assert_eq!(held.send("s1", b"3").unwrap(), Queued::Duplicate);
}

/// The clock stepped back after the signal was sent: the wait's time is still ahead, but the
/// signal came after it.
#[test]
fn a_signal_after_the_time_of_a_wait_does_not_wake_its_run() {
    let mut held = Held::new();
    held.append(Body::Wait(WaitEvent::SignalAwaited {
        call: call_id("c-1"),
        name: go(),
        timeout_ms: Some(5),
        wake_at: Some(WallMs::new(5_000)),
    }))
    .unwrap();
    held.send("s1", b"1").unwrap();

    assert_eq!(
        (held.to_wake(4_999), held.to_wake(5_000)),
        (vec![], vec!["run1".to_owned()])
    );
}

#[test]
fn run_waiting_for_the_user_is_not_to_wake() {
    let mut held = Held::new();
    held.append(timer(5_000)).unwrap();
    held.append(Body::Suspended {
        waiting: Waiting::Approval(call_id("c-2")),
    })
    .unwrap();

    assert_eq!(held.to_wake(FAR), Vec::<String>::new());
}

/// The process that woke it may have died after the timer fired, when no wait is left.
#[test]
fn a_woken_run_stays_to_wake_until_it_ends() {
    let mut held = Held::new();
    held.sleep_until(5_000);
    held.append(Body::Resumed).unwrap();
    held.append(fired()).unwrap();
    assert_eq!(held.to_wake(FAR), ["run1"]);

    let end = RunEnd::Completed(BlobRef::new(1));
    held.append(Body::Finished { end }).unwrap();

    assert_eq!(held.to_wake(FAR), Vec::<String>::new());
    assert!(matches!(
        held.send("s1", b"1"),
        Err(StoreError::RunEnded(_))
    ));
}

#[test]
fn a_signal_to_an_unknown_run_is_refused() {
    let mut held = Held::new();
    let sent = held.store.put_signal(
        &run_id("other"),
        &SignalId::parse("s1").unwrap(),
        &go(),
        b"1",
    );
    assert!(matches!(sent, Err(StoreError::UnknownRun(_))));
}

#[test]
fn a_suspended_run_is_not_to_wake_for_a_wait_it_left() {
    let mut held = Held::new();
    held.append(timer(5_000)).unwrap();
    held.append(Body::Wait(WaitEvent::TimerSet {
        call: call_id("c-2"),
        ms: 5,
        wake_at: WallMs::new(9_000),
    }))
    .unwrap();

    // A resumed run leaves the same wait again.
    for _ in 0..2 {
        let waiting = Waiting::Timer {
            call: call_id("c-2"),
            wake_at: WallMs::new(9_000),
        };
        held.store
            .append_suspended(&run_id("run1"), held.epoch, waiting, &[call_id("c-1")])
            .unwrap();
    }

    assert_eq!(
        (held.state(), held.to_wake(8_999), held.to_wake(9_000)),
        ("sleeping".to_owned(), vec![], vec!["run1".to_owned()])
    );
}
