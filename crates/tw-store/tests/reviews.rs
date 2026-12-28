#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{ScriptHash, ScriptName};
use tw_store::{Store, StoredReview};

/// `printf 'return 1;' | shasum -a 256`
const SOURCE_HASH: &str = "sha256:f58b7c3af621b52a2bb7dc67d4491f9ab6c6d16e3cfa1e46e670ff4f9a301fdc";
/// `printf '{"v":1}' | shasum -a 256`
const RECORD_HASH: &str = "sha256:afbf9d0f3560b0fd7795e81c42a0a79ee6b6fc67e064f77826aee642cad28d91";

fn name() -> ScriptName {
    ScriptName::parse("pay").unwrap()
}

fn open(path: &std::path::Path) -> Store {
    Store::open(path, &master(), &key()).unwrap()
}

#[test]
fn every_version_is_kept_and_the_name_has_only_the_last() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir.path().join("tw.db"));

    let first = store
        .put_review(&name(), r#"{"v":1}"#, "return 1;")
        .unwrap();
    let second = store
        .put_review(&name(), r#"{"v":2}"#, "return 2;")
        .unwrap();

    let stored = |hash, record: &str| StoredReview {
        hash,
        record: record.to_owned(),
    };
    let old = ScriptHash::of(b"return 1;");
    assert_eq!(
        (first.to_string(), old.to_string()),
        (RECORD_HASH.to_owned(), SOURCE_HASH.to_owned())
    );
    assert_eq!(
        (
            store.current_reviews().unwrap(),
            store.review(&first).unwrap(),
            store.script(&old).unwrap()
        ),
        (
            vec![stored(second, r#"{"v":2}"#)],
            Some(stored(first, r#"{"v":1}"#)),
            Some("return 1;".to_owned())
        )
    );
    let withdrawn = [
        store.withdraw_review(&name()).unwrap(),
        store.withdraw_review(&name()).unwrap(),
    ];
    assert_eq!(
        (
            withdrawn,
            store.current_review(&name()).unwrap(),
            store.review(&second).unwrap().is_some()
        ),
        ([true, false], None, true)
    );
}

#[test]
fn a_text_or_record_changed_in_the_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    let mut store = open(&path);
    let review = store
        .put_review(&name(), r#"{"v":1}"#, "return 1;")
        .unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("UPDATE scripts SET source = 'return 9;'", [])
        .unwrap();
    raw.execute("UPDATE reviews SET record = '{\"v\":9}'", [])
        .unwrap();

    let refused = [
        store.script(&ScriptHash::of(b"return 1;")).map(|_| ()),
        store.review(&review).map(|_| ()),
        store.current_review(&name()).map(|_| ()),
        store.current_reviews().map(|_| ()),
    ]
    .map(|read| read.unwrap_err().to_string());

    let script = format!("stored script \"{SOURCE_HASH}\" is invalid");
    let review = format!("stored review \"{RECORD_HASH}\" is invalid");
    assert_eq!(refused, [script, review.clone(), review.clone(), review]);
}

#[test]
fn version_5_database_takes_reviews() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    drop(open(&path));
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DROP TABLE scripts; DROP TABLE reviews; DROP TABLE current_reviews;
             PRAGMA user_version = 5;",
        )
        .unwrap();

    let mut store = open(&path);
    store
        .put_review(&name(), r#"{"v":1}"#, "return 1;")
        .unwrap();

    assert_eq!(store.current_reviews().unwrap().len(), 1);
}
