#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use common::*;

/// Closing any handle to a file drops every lock the process holds on it. Without its locks
/// the database looks unused to the next `tw`, which then removes the live log beside it.
#[test]
fn a_refused_read_of_the_database_keeps_its_locks() {
    let home = Home::fake("");
    home.decide(&[("slow", "allow")]);
    writeln!(
        std::fs::File::options()
            .append(true)
            .open(home.path().join("policy.toml"))
            .unwrap(),
        "[fs.root.home]\npath = {:?}\n[fs.root.database]\npath = {:?}",
        home.path(),
        home.path().join("tw.db")
    )
    .unwrap();
    let log = || {
        let log = std::fs::metadata(home.path().join("tw.db-wal"));
        log.ok().map(|log| log.ino())
    };
    let mut mcp = home.mcp(&[], &[]).initialize();

    let script = std::thread::spawn(move || {
        mcp.execute(
            r#"const out = [];
               for (const [root, path] of [["home", "tw.db"], ["home", "tw.db-shm"], ["database", "x"]])
                   out.push(await tw.fs.read(root, path).catch((e) => e.message));
               await tw.call("fake.slow", {});
               return out;"#,
        )
    });
    let start = Instant::now();
    while home.call_log().is_empty() && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let before = log();
    let other = home.tw(&["runs", "list"]);
    let after = log();
    let answer = script.join().unwrap();

    assert!(other.status.success(), "{}", stderr(&other));
    assert_eq!((before.is_some(), after), (true, before));
    assert_eq!(
        (
            &answer["result"],
            home.calls(&home.only_run()).last().cloned()
        ),
        (
            &serde_json::json!([
                "nothing was sent: refused by fs:own_file",
                "nothing was sent: refused by fs:own_file",
                "nothing was sent: refused by fs:root_unavailable"
            ]),
            Some("target=fake.slow class=write state=done".to_owned())
        )
    );
}
