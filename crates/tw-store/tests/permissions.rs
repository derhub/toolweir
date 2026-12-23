#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::*;
use tw_store::Store;

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn store_files_are_owner_only() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    let path = dir.join("tw.db");
    let run = run_id("run1");
    // An open connection after a write keeps -wal and -shm on disk.
    let (_store, _) = start_run(&path, &run, "owner", &lineage("l"));
    let file = |suffix: &str| dir.join(format!("tw.db{suffix}"));

    assert_eq!(
        [
            mode(&dir),
            mode(&path),
            mode(&file("-wal")),
            mode(&file("-shm"))
        ],
        [0o700, 0o600, 0o600, 0o600]
    );
}

#[test]
fn existing_database_is_tightened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tw.db");
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = mode(dir.path());

    Store::open(&path, &master(), &key()).unwrap();

    assert_eq!((mode(&path), mode(dir.path())), (0o600, before));
}
