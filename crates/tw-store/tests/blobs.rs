#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{BlobRef, DigestKey, MasterKey};
use tw_store::{Blob, Store, StoreError};

const PAYLOAD: &[u8] = b"payload-plaintext-7f3a";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Every byte of the database and its WAL.
fn on_disk(path: &std::path::Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    bytes.extend(std::fs::read(wal).unwrap_or_default());
    bytes
}

#[test]
fn blob_round_trips_and_is_sealed_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("l"));

    let blob = store.put_blob(&run, PAYLOAD).unwrap();

    assert_eq!(
        (
            store.get_blob(&run, blob).unwrap(),
            contains(&on_disk(&path), PAYLOAD)
        ),
        (Some(Blob::Data(PAYLOAD.to_vec())), false)
    );
}

#[test]
fn another_master_key_is_refused_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("l"));
    store.put_blob(&run, PAYLOAD).unwrap();
    drop(store);

    let err = Store::open(&path, &MasterKey::from_bytes([5; 32]), &key())
        .err()
        .unwrap();

    assert_eq!(
        err.to_string(),
        "the master key does not match the one this store was created with; restore that key to the keychain"
    );
}

#[test]
fn another_digest_key_is_refused_at_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    drop(start_run(&path, &run_id("run1"), "owner", &lineage("l")));

    let err = Store::open(&path, &master(), &DigestKey::from_bytes([6; 32]))
        .err()
        .unwrap();

    assert!(
        matches!(err, StoreError::WrongKey { which: "digest" }),
        "{err}"
    );
}

#[test]
fn store_with_data_forbids_new_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("l"));
    store.put_blob(&run, PAYLOAD).unwrap();
    drop(store);
    let fresh = Store::prepare(&dir.path().join("fresh.db")).unwrap();

    let used = Store::prepare(&path).unwrap();

    assert_eq!(
        (
            used.may_create_master(),
            used.may_create_digest(),
            fresh.may_create_master(),
            fresh.may_create_digest(),
            used.store_id() == fresh.store_id()
        ),
        (false, false, true, true, false)
    );
}

#[test]
fn blob_swapped_into_another_row_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let run = run_id("run1");
    let (mut store, _) = start_run(&path, &run, "owner", &lineage("l"));
    let first = store.put_blob(&run, b"first payload").unwrap();
    let second = store.put_blob(&run, b"second payload").unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE blobs SET data = (SELECT data FROM blobs WHERE id = ?1) WHERE id = ?2",
            [first.get(), second.get()],
        )
        .unwrap();

    let err = store.get_blob(&run, second).unwrap_err();

    assert_eq!(
        err.to_string(),
        format!(r#"stored blob "{}" is invalid"#, second.get())
    );
}

/// A schema-1 store whose first run stopped before its first event: a plaintext blob, no key.
fn schema_one_store(path: &std::path::Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE events (run TEXT NOT NULL, seq INTEGER NOT NULL, at INTEGER NOT NULL,
             v INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (run, seq)) WITHOUT ROWID;
         CREATE TABLE effects (effect_key BLOB PRIMARY KEY, content_key BLOB NOT NULL,
             lineage TEXT NOT NULL, run TEXT NOT NULL, call TEXT NOT NULL,
             state TEXT NOT NULL, at INTEGER NOT NULL);
         CREATE TABLE blobs (id INTEGER PRIMARY KEY, run TEXT NOT NULL, data BLOB NOT NULL);
         INSERT INTO blobs (id, run, data) VALUES (1, 'run1', CAST('{}' AS BLOB));
         PRAGMA application_id = {};
         PRAGMA user_version = 1;",
        String::from_utf8(PAYLOAD.to_vec()).unwrap(),
        0x5457_4531
    ))
    .unwrap();
}

#[test]
fn schema_one_plaintext_is_sealed_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    schema_one_store(&path);

    // Read while open: closing the last connection would checkpoint on its own.
    let store = Store::open(&path, &master(), &key()).unwrap();
    let read = store.get_blob(&run_id("run1"), BlobRef::new(1)).unwrap();

    assert_eq!(
        (read, contains(&on_disk(&path), PAYLOAD)),
        (Some(Blob::Data(PAYLOAD.to_vec())), false)
    );
}

#[test]
fn unlocked_store_without_sealed_data_forbids_a_new_master_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    drop(Store::open(&path, &master(), &key()).unwrap());

    let reopened = Store::prepare(&path).unwrap();

    assert!(!reopened.may_create_master());
}
