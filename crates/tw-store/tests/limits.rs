#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{ModuleHash, ServerName, WallMs};
use tw_store::{CircuitBreakerConfig, Store};

const BREAKER: CircuitBreakerConfig = CircuitBreakerConfig {
    circuit_breaker_threshold: 2,
    circuit_breaker_cooldown_ms: 1_000,
};

fn at(ms: i64) -> WallMs {
    WallMs::new(ms)
}

/// Every step uses its own connection, as separate `toolweir` processes would.
#[test]
fn breaker_opens_across_processes_and_half_opens_after_the_cooldown() {
    let dir = tempfile::tempdir().unwrap();
    let store = || Store::open(&dir.path().join("tw.db"), &master(), &key()).unwrap();
    let server = ServerName::parse("github").unwrap();
    let allows = |now| store().breaker_allows(&server, BREAKER, at(now)).unwrap();
    let fails = |now| store().breaker_failed(&server, BREAKER, at(now)).unwrap();

    let mut seen = vec![allows(0)];
    fails(0);
    seen.push(allows(1));
    fails(1);
    seen.extend([allows(2), allows(1_000), allows(1_001)]);
    // One failure of the half-open breaker opens it again.
    fails(1_001);
    seen.push(allows(1_002));
    store().breaker_succeeded(&server).unwrap();
    fails(1_003);
    seen.push(allows(1_004));

    assert_eq!(seen, [true, true, false, false, true, false, true]);
}

#[test]
fn rate_slots_are_shared_and_return_after_a_minute() {
    let dir = tempfile::tempdir().unwrap();
    let store = || Store::open(&dir.path().join("tw.db"), &master(), &key()).unwrap();
    let github = ServerName::parse("github").unwrap();
    let jira = ServerName::parse("jira").unwrap();

    let taken = [
        (&github, 0),
        (&github, 1),
        (&github, 2),
        (&jira, 2),
        (&github, 59_999),
        (&github, 60_001),
    ]
    .map(|(server, now)| store().take_rate_slot(server, 2, at(now)).unwrap());

    assert_eq!(taken, [true, true, false, true, false, true]);
}

#[test]
fn module_is_kept_by_the_hash_of_its_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("tw.db"), &master(), &key()).unwrap();

    let first = store.put_module(b"module a").unwrap();
    let again = store.put_module(b"module a").unwrap();

    assert_eq!(first, again);
    assert_eq!(
        (
            store.module(&first).unwrap(),
            store.module(&ModuleHash::of(b"module b")).unwrap()
        ),
        (Some(b"module a".to_vec()), None)
    );
}
