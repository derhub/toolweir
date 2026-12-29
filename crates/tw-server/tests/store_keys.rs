#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use tw_model::{
    ArgsDigest, ContentKey, DigestKey, EffectKey, LineageId, ServerName, StepKey, StepLabel,
    Target, ToolName,
};

/// A store as the first toolweir release left it: schema 1, its own `digest.key` file, and
/// one done labeled write `fake.write_once --step charge:1` keyed under that file.
fn first_release_home(home: &Home, legacy_key: [u8; 32]) {
    std::fs::write(home.path().join("digest.key"), legacy_key).unwrap();
    let key = DigestKey::from_bytes(legacy_key);
    let target = Target::Tool {
        server: ServerName::parse("fake").unwrap(),
        tool: ToolName::parse("write_once").unwrap(),
    };
    let args = ArgsDigest::compute(&key, &serde_json::from_str(WRITE_ARGS).unwrap());
    let content = ContentKey::derive(&key, &target, &args);
    let step = StepKey::Labeled {
        target,
        label: StepLabel::parse("charge:1").unwrap(),
    };
    let effect = EffectKey::derive(&key, &LineageId::parse("cli").unwrap(), &step, 0);
    let conn = rusqlite::Connection::open(home.path().join("tw.db")).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE events (run TEXT NOT NULL, seq INTEGER NOT NULL, at INTEGER NOT NULL,
             v INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (run, seq)) WITHOUT ROWID;
         CREATE TABLE effects (effect_key BLOB PRIMARY KEY, content_key BLOB NOT NULL,
             lineage TEXT NOT NULL, run TEXT NOT NULL, call TEXT NOT NULL,
             state TEXT NOT NULL, at INTEGER NOT NULL);
         CREATE TABLE blobs (id INTEGER PRIMARY KEY, run TEXT NOT NULL, data BLOB NOT NULL);
         PRAGMA application_id = 1415005489;
         PRAGMA user_version = 1;",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO effects VALUES (?1, ?2, 'cli', 'r-old', 'c-old', 'done', 1)",
        rusqlite::params![effect.as_bytes(), content.as_bytes()],
    )
    .unwrap();
}

#[test]
fn a_store_of_the_first_release_is_refused_and_keeps_its_key() {
    let home = Home::fake("");
    first_release_home(&home, [1; 32]);
    let kept =
        || ["tw.db", "digest.key"].map(|file| std::fs::read(home.path().join(file)).unwrap());
    let before = kept();

    let call = ["call", "fake.write_once", WRITE_ARGS, "--approve"];
    let refused = [home.tw(&call), home.tw(&["runs", "list"])];

    for out in refused {
        let shown = stderr(&out);
        assert!(
            out.status.code() == Some(1)
                && shown.starts_with("toolweir: the store ")
                && shown.contains(
                    "tw.db was written by an older toolweir (schema 1, this toolweir needs 6)"
                ),
            "{shown}"
        );
    }
    assert!(kept() == before, "the store or its key was changed");
    assert_eq!(home.call_log(), Vec::<String>::new());
}

#[test]
fn two_homes_of_one_keychain_keep_their_own_keys() {
    let keychain = tempfile::tempdir().unwrap();
    let a = Home::fake("").sharing_keystore(keychain.path().to_path_buf());
    let b = Home::fake("").sharing_keystore(keychain.path().to_path_buf());

    let write = |home: &Home| {
        let labeled = ["--step", "charge:1", "--approve"];
        let args = [&["call", "fake.write_once", WRITE_ARGS], &labeled[..]].concat();
        let out = stdout(&home.tw(&args));
        out.split(' ').next().unwrap_or_default().to_owned()
    };
    let outcomes = [write(&a), write(&b), write(&a), write(&b)];

    assert_eq!(
        (outcomes, a.call_log().len(), b.call_log().len()),
        (
            ["ok", "ok", "duplicate_blocked", "duplicate_blocked"].map(ToOwned::to_owned),
            1,
            1
        )
    );
}

#[test]
fn lost_master_key_refuses_to_open() {
    let home = Home::fake("");
    let first = home.tw(&["call", "fake.write_once", WRITE_ARGS, "--approve"]);
    assert!(first.status.success(), "{}", stderr(&first));
    // Drop the master key entry, as a reset keychain would.
    for entry in std::fs::read_dir(home.keystore()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let user = name.split('.').nth(1).unwrap();
        let user = (0..user.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&user[i..i + 2], 16).unwrap() as char)
            .collect::<String>();
        if user.starts_with("master-key:") {
            std::fs::remove_file(path).unwrap();
        }
    }

    let out = home.tw(&["runs", "list"]);

    let shown = stderr(&out);
    assert_eq!(
        (
            out.status.code(),
            shown.starts_with("toolweir: keychain entry master-key:"),
            shown.ends_with(
                "is missing but its store already holds data; restore it, a new key would not match\n"
            )
        ),
        (Some(1), true, true)
    );
}
