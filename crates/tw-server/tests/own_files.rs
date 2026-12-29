#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use common::*;

/// Closing any handle to a file drops every lock the process holds on it. Without its locks
/// the database looks unused to the next `toolweir`, which then removes the live log beside it.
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

/// What toolweir runs to get at secrets and servers lies in a directory a script may use.
#[test]
fn programs_and_secret_files_of_tw_in_a_granted_root_are_refused() {
    let files = tempfile::tempdir().unwrap();
    let put = |name: &str, contents: &str| {
        let path = files.path().join(name);
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        path
    };
    std::fs::create_dir(files.path().join("env")).unwrap();
    std::fs::create_dir(files.path().join("bin")).unwrap();
    put("bin/real-varlock", "#!/bin/sh\n");
    std::os::unix::fs::symlink("real-varlock", files.path().join("bin/varlock")).unwrap();
    put("env/.env.schema", "OTHER=");
    put("env/.env", "OTHER=value");
    put("env/notes.txt", "notes");
    let server = put("server", "#!/bin/sh\n");
    let script = put("script.py", "pass");
    let home = Home::command(
        server.to_str().unwrap(),
        &format!("args = [\"-u\", {script:?}]\n"),
    );
    std::fs::write(
        home.path().join("policy.toml"),
        format!(
            "[fs.root.work]\npath = {:?}\nwrite = \"allow\"\n",
            files.path()
        ),
    )
    .unwrap();
    std::fs::write(
        home.path().join("secrets.toml"),
        format!("[varlock]\ndir = {:?}\n", files.path().join("env")),
    )
    .unwrap();
    let search = format!("{}:/usr/bin:/bin", files.path().join("bin").display());

    let answer = home
        .mcp(&[], &[("PATH", &search)])
        .initialize()
        .execute(
            r#"const out = {};
               const paths = ["bin/real-varlock", "env/.env.schema", "env/.env", "env/.ENV.local",
                              "server", "script.py", "env/notes.txt"];
               const say = (done) => done.then(() => "done", (e) => e.message.split(" ").pop());
               for (const path of paths)
                   out[path] = [await say(tw.fs.read("work", path)), await say(tw.fs.write("work", path, "x"))];
               return out;"#,
        );

    let own = ["fs:own_file", "fs:own_file"];
    assert_eq!(
        answer["result"],
        serde_json::json!({
            "bin/real-varlock": own,
            "env/.env.schema": own,
            "env/.env": own,
            "env/.ENV.local": own,
            "server": ["done", "fs:program"],
            "script.py": ["done", "fs:program"],
            "env/notes.txt": ["done", "done"],
        }),
        "{answer}"
    );
}

/// Whoever may write to one of these paths decides what toolweir runs next, also where there is no
/// file yet.
#[test]
fn programs_named_inside_an_argument_or_not_there_yet_cannot_be_written() {
    let files = tempfile::tempdir().unwrap();
    let path = |name: &str| files.path().join(name).display().to_string();
    for directory in ["first", "second"] {
        std::fs::create_dir(path(directory)).unwrap();
    }
    for name in ["flag.py", "second/tool", "data.txt"] {
        std::fs::write(path(name), "x").unwrap();
    }
    std::os::unix::fs::symlink("target.py", path("link.py")).unwrap();
    let args = [
        "-u".to_owned(),
        format!("--require={}", path("flag.py")),
        format!("--env=HOOK={}", path("later-flag.py")),
        path("later.py"),
        path("link.py"),
        files.path().display().to_string(),
    ];
    let home = Home::command(
        &path("later-server"),
        &format!(
            "args = {args:?}\n[servers.other]\ntransport = \"stdio\"\ncommand = \"tool\"\nenv = {{ PATH = {:?} }}\n",
            format!("{}:{}", path("first"), path("second"))
        ),
    );
    std::fs::write(
        home.path().join("policy.toml"),
        format!(
            "[fs.root.work]\npath = {:?}\nwrite = \"allow\"\n",
            files.path()
        ),
    )
    .unwrap();

    let answer = home.mcp(&[], &[]).initialize().execute(
        r#"const out = {};
           const paths = ["flag.py", "later-flag.py", "later.py", "LATER.py", "target.py",
                          "later-server", "first/tool", "second/tool", "data.txt", "new.txt"];
           for (const path of paths)
               out[path] = await tw.fs.write("work", path, "y")
                   .then(() => "done", (e) => e.message.split(" ").pop());
           return out;"#,
    );

    let program = "fs:program";
    assert_eq!(
        answer["result"],
        serde_json::json!({
            "flag.py": program,
            "later-flag.py": program,
            "later.py": program,
            "LATER.py": program,
            "target.py": program,
            "later-server": program,
            "first/tool": program,
            "second/tool": program,
            "data.txt": "done",
            "new.txt": "done",
        }),
        "{answer}"
    );
}

/// A file system that ignores case may take each of the written names for the program.
#[test]
fn a_program_not_there_yet_cannot_be_written_under_another_case_of_any_letter() {
    let files = tempfile::tempdir().unwrap();
    let path = |name: &str| files.path().join(name).display().to_string();
    for directory in ["accent", "kelvin", "there"] {
        std::fs::create_dir(path(directory)).unwrap();
    }
    std::fs::write(path("there/d\u{e9}j\u{e0}"), "x").unwrap();
    let args = [path("accent/serv\u{e9}"), path("kelvin/kit")];
    let home = Home::command(&path("there/d\u{e9}j\u{e0}"), &format!("args = {args:?}\n"));
    std::fs::write(
        home.path().join("policy.toml"),
        format!(
            "[fs.root.work]\npath = {:?}\nwrite = \"allow\"\n",
            files.path()
        ),
    )
    .unwrap();

    let answer = home.mcp(&[], &[]).initialize().execute(
        r#"const out = [];
           const paths = ["accent/SERV\u00c9", "accent/notes", "kelvin/\u212ait", "kelvin/notes",
                          "there/\u00fcber"];
           for (const path of paths)
               out.push(await tw.fs.write("work", path, "y")
                   .then(() => "done", (e) => e.message.split(" ").pop()));
           return out;"#,
    );

    // "accent/notes" could not be told from the program without the rules of the file system.
    let program = "fs:program";
    assert_eq!(
        answer["result"],
        serde_json::json!([program, program, program, "done", "done"]),
        "{answer}"
    );
}
