#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::cell::RefCell;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use common::{Fixture, NeverAsked, approve, call, events, sandbox};
use serde_json::{Value, json};
use tw_gateway::{
    ApprovalRequest, Approver, Choice, Delivered, ForkRequest, Gateway, Rollback, RollbackRequest,
    Stuck,
};
use tw_model::{RuleId, RunId, Waiting};
use tw_sandbox::{End, Report};
use tw_store::EffectState;

/// Files a script may use, and toolweir's own directory beside them.
struct Files {
    dir: tempfile::TempDir,
}

/// Says no and keeps what was asked about.
struct Declines(Rc<RefCell<Vec<String>>>);

impl Approver for Declines {
    fn approve(&self, request: &ApprovalRequest<'_>) -> bool {
        let args = Value::Object(request.args.clone());
        self.0.borrow_mut().push(format!(
            "{} in {:?} {args}",
            request.target, request.directory
        ));
        false
    }
}

impl Files {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("home")).unwrap();
        std::fs::create_dir(dir.path().join("work")).unwrap();
        Self { dir }
    }

    fn fixture(&self) -> Fixture {
        Fixture::at(&self.dir.path().join("home"))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join("work").join(name)
    }

    /// Root `work` with `rules`, and root `all`, which holds toolweir's own directory too.
    fn gateway_asking(&self, rules: &str, approver: impl Approver + 'static) -> Gateway {
        let all = self.dir.path();
        let policy = format!(
            "[fs.root.work]\npath = {:?}\n{rules}\n[fs.root.all]\npath = {all:?}\nwrite = \"allow\"\n",
            all.join("work")
        );
        self.fixture().gateway_of(&[], &policy, "", approver)
    }

    fn gateway(&self) -> Gateway {
        self.gateway_asking("write = \"allow\"", NeverAsked)
    }

    fn put(&self, name: &str, contents: &str) {
        std::fs::write(self.path(name), contents).unwrap();
    }

    fn get(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.path(name)).ok()
    }

    /// Every name in the root `work`.
    fn names(&self) -> Vec<String> {
        names(&self.dir.path().join("work"))
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

async fn execute(gateway: &Gateway, script: &str) -> Report {
    sandbox().execute(gateway, script).await.unwrap()
}

/// What the script gets for each of `calls`: its result, or the message it throws.
async fn outcomes(gateway: &Gateway, calls: &[String]) -> Vec<String> {
    let calls = calls.join(", ");
    let script = format!(
        "const out = []; for (const f of [{calls}]) out.push(await f().then(JSON.stringify, (e) => e.message)); return out;"
    );
    match execute(gateway, &script).await.end {
        End::Completed(Value::Array(out)) => out
            .into_iter()
            .map(|text| text.as_str().unwrap().to_owned())
            .collect(),
        other => panic!("{other:?}"),
    }
}

/// A read and a write of `path` for [`outcomes`].
fn both(root: &str, path: &str) -> [String; 2] {
    [
        format!("() => tw.fs.read({root:?}, {path:?})"),
        format!("() => tw.fs.write({root:?}, {path:?}, \"changed\")"),
    ]
}

fn refused(rule: &str) -> String {
    format!("nothing was sent: refused by {rule}")
}

fn of(run: &RunId) -> RollbackRequest<'_> {
    RollbackRequest {
        run,
        retry: &[],
        skip: &[],
        compensated: &[],
    }
}

/// What rolling back `request` does, without the id of the run it did it in.
async fn roll_back(gateway: &Gateway, request: &RollbackRequest<'_>) -> Rollback {
    let done = gateway.rollback(request).await.unwrap();
    Rollback { run: None, ..done }
}

fn compensated(ids: &[&str]) -> Rollback {
    Rollback {
        run: None,
        compensated: ids.iter().map(|id| call(id)).collect(),
        stuck: None,
        left: Vec::new(),
    }
}

fn stuck(id: &str, rule: &str) -> Rollback {
    Rollback {
        run: None,
        compensated: Vec::new(),
        stuck: Some(Stuck {
            call: call(id),
            outcome: Delivered::Denied {
                call: call("c-1"),
                rule: RuleId::parse(rule).unwrap(),
            },
        }),
        left: Vec::new(),
    }
}

#[tokio::test]
async fn fs_outside_root_denied() {
    let files = Files::new();
    let outside = files.dir.path().join("outside.txt");
    std::fs::write(&outside, "outside").unwrap();
    symlink(&outside, files.path("link")).unwrap();
    symlink("../outside.txt", files.path("relative_link")).unwrap();
    symlink(files.dir.path(), files.path("up")).unwrap();
    let gateway = files.gateway();

    let calls: Vec<String> = [
        "../outside.txt",
        outside.to_str().unwrap(),
        "link",
        "relative_link",
        "up/outside.txt",
        "up/new.txt",
    ]
    .iter()
    .flat_map(|path| both("work", path))
    .chain(both("other", "a.txt"))
    .collect();
    let out = outcomes(&gateway, &calls).await;

    let mut expected = vec![refused("fs:outside_root"); 12];
    expected.extend(vec![refused("fs:unknown_root"); 2]);
    assert_eq!(
        (
            out,
            std::fs::read_to_string(&outside).unwrap(),
            names(files.dir.path()),
            files.names()
        ),
        (
            expected,
            "outside".to_owned(),
            ["home", "outside.txt", "work"].map(String::from).to_vec(),
            ["link", "relative_link", "up"].map(String::from).to_vec(),
        )
    );
}

#[tokio::test]
async fn fs_own_files_denied() {
    let files = Files::new();
    let home = files.dir.path().join("home");
    let policy = files.path("policy_elsewhere.toml");
    std::fs::write(&policy, "policy").unwrap();
    symlink("../work/policy_elsewhere.toml", home.join("policy.toml")).unwrap();
    std::fs::write(files.dir.path().join("home.bin"), "binary").unwrap();
    let gateway = files.gateway();
    std::fs::hard_link(home.join("tw.db"), files.path("other_name")).unwrap();
    std::fs::create_dir_all(home.join("sub/dir")).unwrap();
    std::fs::write(home.join("sub/dir/deep"), "deep").unwrap();
    std::fs::hard_link(home.join("sub/dir/deep"), files.path("deep")).unwrap();
    symlink("../home/tw.db", files.path("link")).unwrap();

    let calls: Vec<String> = [
        "home/tw.db",
        "home/tw.db-wal",
        "home/policy.toml",
        "home/not_there_yet",
        "home.bin",
        "home/sub/dir/deep",
        "work/other_name",
        "work/deep",
        "work/link",
        "work/policy_elsewhere.toml",
    ]
    .iter()
    .flat_map(|path| both("all", path))
    .collect();
    let out = outcomes(&gateway, &calls).await;

    assert_eq!(out, vec![refused("fs:own_file"); 20]);
    assert_eq!(std::fs::read_to_string(&policy).unwrap(), "policy");
    assert!(!home.join("not_there_yet").exists());
}

/// Such a link leads to no file, so it hides none.
#[tokio::test]
async fn a_dead_link_among_the_own_files_does_not_refuse_the_others() {
    let files = Files::new();
    files.put("a.txt", "old");
    let home = files.dir.path().join("home");
    symlink("../work/a.txt/deeper", home.join("through_a_file")).unwrap();
    symlink("loop", home.join("loop")).unwrap();
    let gateway = files.gateway();

    let out = outcomes(&gateway, &both("work", "a.txt")).await;

    assert_eq!(out, ["\"old\"", "null"]);
}

/// The user is shown the path the script gave, so it has to be the file that is changed.
#[tokio::test]
async fn a_write_through_a_symlink_is_refused() {
    let files = Files::new();
    std::fs::create_dir(files.path("sub")).unwrap();
    files.put("sub/real.txt", "old");
    symlink("sub/real.txt", files.path("notes.txt")).unwrap();
    symlink("sub", files.path("dir")).unwrap();
    let write = |path: &str| format!("() => tw.fs.write(\"work\", {path:?}, \"new\")");
    let script = |path: &str| format!("return await ({})()", write(path));

    let asking = files.gateway_asking("", NeverAsked);
    let asked = execute(&asking, &script("notes.txt")).await.end;
    let out = outcomes(
        &files.gateway(),
        &[
            write("notes.txt"),
            write("dir/real.txt"),
            write("dir/new.txt"),
            write("dir/../made.txt"),
            "() => tw.fs.read(\"work\", \"dir/real.txt\")".to_owned(),
            write("sub/../sub/./real.txt"),
        ],
    )
    .await;

    let End::Failed(asked) = asked else {
        panic!("{asked:?}");
    };
    assert!(asked.contains(&refused("fs:symlink")), "{asked}");
    let mut expected = vec![refused("fs:symlink"); 4];
    expected.extend(["\"old\"".to_owned(), "null".to_owned()]);
    assert_eq!(
        (out, files.names(), files.get("sub/real.txt")),
        (
            expected,
            ["dir", "notes.txt", "sub"].map(String::from).to_vec(),
            Some("new".to_owned())
        )
    );
}

#[tokio::test]
async fn a_read_that_asks_is_refused_through_a_symlink() {
    let files = Files::new();
    files.put("real.txt", "old");
    symlink("real.txt", files.path("link")).unwrap();
    let gateway = files.gateway_asking("read = \"approve\"", NeverAsked);

    let end = execute(
        &gateway,
        r#"return await tw.fs.read("work", "link").catch((e) => e.message)"#,
    )
    .await
    .end;

    assert_eq!(end, End::Completed(json!(refused("fs:symlink"))));
}

/// The file became a symlink after the write was approved, or made.
#[tokio::test]
async fn a_path_that_became_a_symlink_is_neither_written_nor_undone() {
    let files = Files::new();
    files.put("a.txt", "old");
    files.put("other.txt", "new");
    let gateway = files.gateway_asking("", NeverAsked);
    let script = r#"return await tw.fs.write("work", "a.txt", "new").catch((e) => e.message)"#;
    let become_link = || {
        std::fs::remove_file(files.path("a.txt")).unwrap();
        symlink("other.txt", files.path("a.txt")).unwrap();
    };
    let waiting = execute(&gateway, script).await.run;
    approve(&gateway, &waiting, "c-1");
    become_link();
    let resumed = sandbox().resume(&gateway, &waiting).await.unwrap().end;
    std::fs::remove_file(files.path("a.txt")).unwrap();
    let gateway = files.gateway();
    let made = execute(&gateway, script).await.run;
    become_link();

    let undone = gateway.rollback(&of(&made)).await.unwrap_err().to_string();

    assert_eq!(resumed, End::Completed(json!(refused("fs:symlink"))));
    assert!(undone.contains("(fs:symlink)"), "{undone}");
    assert_eq!(files.get("other.txt"), Some("new".to_owned()));
}

/// Only where the file system ignores case do the two names mean one file.
#[tokio::test]
async fn fs_own_files_denied_in_other_case() {
    let files = Files::new();
    let gateway = files.gateway();
    if !files.dir.path().join("HOME").exists() {
        return;
    }

    let out = outcomes(&gateway, &both("all", "HOME/TW.DB")).await;

    assert_eq!(out, vec![refused("fs:own_file"); 2]);
}

#[tokio::test]
async fn fs_refuses_what_is_no_plain_text_file() {
    let files = Files::new();
    std::fs::write(files.path("binary"), [0xff, 0xfe]).unwrap();
    files.put("limit", &"a".repeat(1 << 20));
    files.put("large", &"a".repeat((1 << 20) + 1));
    files.put("locked", "locked");
    std::fs::set_permissions(files.path("locked"), PermissionsExt::from_mode(0o444)).unwrap();
    std::fs::create_dir(files.path("sub")).unwrap();
    symlink("nowhere", files.path("dangling")).unwrap();
    symlink("no/such/dir", files.path("dangling_deep")).unwrap();
    symlink("loop", files.path("loop")).unwrap();
    let gateway = files.gateway();
    let read = |path: &str| format!("() => tw.fs.read(\"work\", {path:?})");
    let write = |path: &str| format!("() => tw.fs.write(\"work\", {path:?}, \"x\")");

    let out = outcomes(
        &gateway,
        &[
            read("binary"),
            write("binary"),
            read("large"),
            write("large"),
            read("sub"),
            write("sub"),
            read("dangling"),
            write("dangling"),
            read("dangling_deep"),
            read("loop"),
            write("locked"),
            write("no/such/dir"),
            "() => tw.fs.write(\"work\", \"new\", \"a\".repeat((1 << 20) + 1))".to_owned(),
            "() => tw.fs.read(\"work\", \"limit\").then((text) => text.length)".to_owned(),
        ],
    )
    .await;

    let mut expected = [
        "fs:not_text",
        "fs:not_text",
        "fs:too_large",
        "fs:too_large",
        "fs:not_a_file",
        "fs:not_a_file",
        "fs:not_a_file",
        "fs:not_a_file",
        "fs:not_a_file",
        "fs:unreadable",
        "fs:read_only",
        "fs:no_directory",
        "fs:too_large",
    ]
    .map(refused)
    .to_vec();
    expected.push("1048576".to_owned());
    assert_eq!(out, expected);
}

/// Opening a pipe waits for its other end, so this runs on a thread that can be given up.
#[test]
fn fs_refuses_a_pipe_without_opening_it() {
    let (send, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let files = Files::new();
        let made = std::process::Command::new("mkfifo")
            .arg(files.path("pipe"))
            .status();
        assert!(made.unwrap().success());
        symlink("pipe", files.path("link")).unwrap();
        let gateway = files.gateway();
        let calls = [both("work", "pipe"), both("work", "link")].concat();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        send.send(runtime.block_on(outcomes(&gateway, &calls)))
            .unwrap();
    });

    let out = outcome.recv_timeout(std::time::Duration::from_secs(20));

    assert_eq!(out, Ok(vec![refused("fs:not_a_file"); 4]));
}

/// Its mode bits allow the write; only the access list does not.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn fs_refuses_a_write_the_access_list_denies() {
    let files = Files::new();
    files.put("a.txt", "old");
    let denied = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone deny write"])
        .arg(files.path("a.txt"))
        .status();
    assert!(denied.unwrap().success());
    let gateway = files.gateway();

    let out = outcomes(&gateway, &both("work", "a.txt")).await;

    assert_eq!(
        (out, files.get("a.txt")),
        (
            vec!["\"old\"".to_owned(), refused("fs:read_only")],
            Some("old".to_owned())
        )
    );
}

#[tokio::test]
async fn an_approved_write_is_refused_once_its_root_leads_elsewhere() {
    let files = Files::new();
    files.put("a.txt", "old");
    let elsewhere = files.dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("a.txt"), "other").unwrap();
    let root = files.dir.path().join("root");
    symlink("work", &root).unwrap();
    let policy = format!("[fs.root.work]\npath = {root:?}\n");
    let gateway = files.fixture().gateway_of(&[], &policy, "", NeverAsked);
    let script = r#"return await tw.fs.write("work", "a.txt", "new").catch((e) => e.message)"#;
    let run = execute(&gateway, script).await.run;
    let pending = gateway.pending_approval(&run, &call("c-1")).unwrap();
    assert_eq!(
        pending.request().directory,
        Some(
            files
                .dir
                .path()
                .join("work")
                .canonicalize()
                .unwrap()
                .as_path()
        )
    );
    gateway.decide(&pending, true).unwrap();

    std::fs::remove_file(&root).unwrap();
    symlink("elsewhere", &root).unwrap();
    let resumed = sandbox().resume(&gateway, &run).await.unwrap();

    assert_eq!(
        (
            resumed.end,
            files.get("a.txt"),
            std::fs::read_to_string(elsewhere.join("a.txt")).unwrap()
        ),
        (
            End::Completed(json!(refused("fs:root_changed"))),
            Some("old".to_owned()),
            "other".to_owned()
        )
    );
}

#[tokio::test]
async fn an_undo_is_refused_once_its_root_leads_elsewhere() {
    let files = Files::new();
    let run = execute(
        &files.gateway(),
        r#"await tw.fs.write("work", "a.txt", "new")"#,
    )
    .await
    .run;
    let elsewhere = files.dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("a.txt"), "new").unwrap();
    let policy = format!("[fs.root.work]\npath = {elsewhere:?}\nwrite = \"allow\"\n");
    let moved = files.fixture().gateway_of(&[], &policy, "", NeverAsked);

    let refused = moved.rollback(&of(&run)).await.unwrap_err().to_string();

    assert_eq!(
        (refused, names(&elsewhere), files.names()),
        (
            format!(
                "run {run} cannot be rolled back: say what to do with c-1 (file work/a.txt): its compensator would be refused (fs:root_changed); use --retry, --skip, or --compensated"
            ),
            vec!["a.txt".to_owned()],
            vec!["a.txt".to_owned()]
        )
    );
}

#[tokio::test]
async fn fs_read_replays_recorded() {
    let files = Files::new();
    files.put("a.txt", "before");
    let gateway = files.gateway_asking("", NeverAsked);
    let suspended = execute(
        &gateway,
        r#"const a = await tw.fs.read("work", "a.txt");
           const none = await tw.fs.read("work", "gone").catch((e) => [e.name, e.result.code]);
           await tw.fs.write("work", "b.txt", a);
           return [a, none, await tw.fs.read("work", "a.txt")];"#,
    )
    .await;
    files.put("a.txt", "after");
    files.put("gone", "here now");

    approve(&gateway, &suspended.run, "c-3");
    let resumed = sandbox().resume(&gateway, &suspended.run).await.unwrap();

    assert_eq!(
        (suspended.end, resumed.end, files.get("b.txt")),
        (
            End::Suspended(Waiting::Approval(call("c-3"))),
            End::Completed(json!(["before", ["ToolError", "not_found"], "after"])),
            Some("before".to_owned())
        )
    );
}

#[tokio::test]
async fn fork_keeps_reads_up_to_its_step_and_makes_later_ones_again() {
    let files = Files::new();
    files.put("a.txt", "1");
    files.put("b.txt", "1");
    let gateway = files.gateway();
    let script = r#"return [await tw.fs.read("work", "a.txt"), await tw.fs.read("work", "b.txt")]"#;
    let parent = execute(&gateway, script).await.run;
    files.put("a.txt", "2");
    files.put("b.txt", "2");

    let request = ForkRequest {
        parent: &parent,
        at: "c-1",
        keep: &[],
        rerun: &[],
        rest: None,
        source: None,
        dry_run: false,
    };
    let child = sandbox().fork(&gateway, &request).await.unwrap();

    assert_eq!(child.end, End::Completed(json!(["1", "2"])));
}

#[tokio::test]
async fn fork_keeps_or_repeats_a_file_write_as_chosen() {
    let files = Files::new();
    let gateway = files.gateway();
    let script = r#"await tw.fs.read("work", "a.txt").catch(() => {}); await tw.fs.write("work", "a.txt", "written")"#;
    let parent = execute(&gateway, script).await.run;
    let request = |rest| ForkRequest {
        parent: &parent,
        at: "c-1",
        keep: &[],
        rerun: &[],
        rest: Some(rest),
        source: None,
        dry_run: false,
    };
    files.put("a.txt", "edited");

    sandbox()
        .fork(&gateway, &request(Choice::Keep))
        .await
        .unwrap();
    let kept = files.get("a.txt");
    let rerun = sandbox()
        .fork(&gateway, &request(Choice::Rerun))
        .await
        .unwrap();
    let repeated = files.get("a.txt");
    roll_back(&gateway, &of(&rerun.run)).await;

    assert_eq!(
        [kept, repeated, files.get("a.txt")],
        ["edited", "written", "edited"].map(|text| Some(text.to_owned()))
    );
}

#[tokio::test]
async fn fs_write_undo_restores() {
    let files = Files::new();
    let old = "old \u{e9}\r\nno newline at the end";
    files.put("a.txt", old);
    std::fs::set_permissions(files.path("a.txt"), PermissionsExt::from_mode(0o640)).unwrap();
    let gateway = files.gateway();
    let report = execute(
        &gateway,
        r#"return [
            await tw.fs.write("work", "a.txt", "one"),
            await tw.fs.write("work", "./a.txt", "two"),
            await tw.fs.write("work", "created.txt", ""),
        ]"#,
    )
    .await;
    let written = (files.get("a.txt"), files.get("created.txt"), files.names());

    let rolled_back = roll_back(&gateway, &of(&report.run)).await;

    let mode = std::fs::metadata(files.path("a.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(
        (report.end, written),
        (
            End::Completed(json!([null, null, null])),
            (
                Some("two".to_owned()),
                Some(String::new()),
                ["a.txt", "created.txt"].map(String::from).to_vec()
            )
        )
    );
    assert_eq!(
        (rolled_back, files.get("a.txt"), files.names(), mode & 0o777),
        (
            compensated(&["c-3", "c-2", "c-1"]),
            Some(old.to_owned()),
            vec!["a.txt".to_owned()],
            0o640
        )
    );
}

#[tokio::test]
async fn fs_undo_refuses_changed_file() {
    let files = Files::new();
    files.put("a.txt", "old");
    let gateway = files.gateway();
    let run = execute(&gateway, r#"await tw.fs.write("work", "a.txt", "new")"#)
        .await
        .run;
    files.put("a.txt", "edited by hand");

    let refused = roll_back(&gateway, &of(&run)).await;
    let left = files.get("a.txt");
    let state = gateway.store().applied_effect(&run, &call("c-1")).unwrap();
    files.put("a.txt", "new");
    let retried = roll_back(
        &gateway,
        &RollbackRequest {
            retry: &[call("c-1")],
            ..of(&run)
        },
    )
    .await;

    assert_eq!(
        (refused, left, state.unwrap().state),
        (
            stuck("c-1", "fs:changed"),
            Some("edited by hand".to_owned()),
            EffectState::CompStuck
        )
    );
    assert_eq!(
        (retried, files.get("a.txt")),
        (compensated(&["c-1"]), Some("old".to_owned()))
    );
}

#[tokio::test]
async fn an_undo_asks_like_the_write_did() {
    let files = Files::new();
    files.put("a.txt", "old");
    let asked = Rc::new(RefCell::new(Vec::new()));
    let gateway = files.gateway_asking("", Declines(asked.clone()));
    let run = execute(&gateway, r#"await tw.fs.write("work", "a.txt", "new")"#)
        .await
        .run;
    let before = files.get("a.txt");
    approve(&gateway, &run, "c-1");
    sandbox().resume(&gateway, &run).await.unwrap();

    let declined = roll_back(&gateway, &of(&run)).await;
    let work = files.dir.path().join("work").canonicalize().unwrap();

    assert_eq!(
        (before, declined, files.get("a.txt"), asked.take()),
        (
            Some("old".to_owned()),
            stuck("c-1", "approval:declined"),
            Some("new".to_owned()),
            vec![format!(
                r#"file work/a.txt in Some({work:?}) {{"contents":"old","directory":{work:?},"expected":"new"}}"#
            )]
        )
    );
}

#[tokio::test]
async fn equal_writes_of_two_runs_do_not_ask() {
    let files = Files::new();
    let gateway = files.gateway();
    let script = r#"return await tw.fs.write("work", "a.txt", "same")"#;

    let ends = [
        execute(&gateway, script).await.end,
        execute(&gateway, script).await.end,
    ];

    assert_eq!(ends, [json!(null), json!(null)].map(End::Completed));
}

#[tokio::test]
async fn a_write_that_fails_changes_nothing_and_is_not_applied() {
    let files = Files::new();
    let sub = files.path("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("a.txt"), "old").unwrap();
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o555)).unwrap();
    let gateway = files.gateway();

    let report = execute(
        &gateway,
        r#"return await tw.fs.write("work", "sub/a.txt", "new").catch((e) => e.name)"#,
    )
    .await;
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o755)).unwrap();

    assert_eq!(
        (report.end, names(&sub), files.get("sub/a.txt")),
        (
            End::Completed(json!("NotSent")),
            vec!["a.txt".to_owned()],
            Some("old".to_owned())
        )
    );
}

#[tokio::test]
async fn a_dry_run_reads_what_it_would_have_written_also_after_a_resume() {
    let files = Files::new();
    files.put("a.txt", "real");
    let ask = files.dir.path().join("ask");
    std::fs::create_dir(&ask).unwrap();
    std::fs::write(ask.join("b.txt"), "asked").unwrap();
    let policy = format!(
        "[fs.root.work]\npath = {:?}\n[fs.root.ask]\npath = {ask:?}\nread = \"approve\"\n",
        files.dir.path().join("work")
    );
    let gateway = files.fixture().gateway_of(&[], &policy, "", NeverAsked);
    let script = r#"
        const read = (path) => tw.fs.read("work", path);
        await tw.fs.write("work", "a.txt", "draft");
        await tw.fs.write("work", "new.txt", "created");
        const live = await read("./a.txt");
        const asked = await tw.fs.read("ask", "b.txt");
        return [live, asked, await read("a.txt"), await read("new.txt")];
    "#;

    let suspended = sandbox().dry_run(&gateway, script).await.unwrap();
    approve(&gateway, &suspended.run, "c-4");
    let resumed = sandbox().resume(&gateway, &suspended.run).await.unwrap();

    assert_eq!(
        (resumed.end, files.get("a.txt"), files.get("new.txt")),
        (
            End::Completed(json!(["draft", "asked", "draft", "created"])),
            Some("real".to_owned()),
            None
        )
    );
}

#[tokio::test]
async fn a_denied_root_is_not_used() {
    let files = Files::new();
    files.put("a.txt", "old");
    let gateway = files.gateway_asking("read = \"deny\"\nwrite = \"deny\"", NeverAsked);

    let out = outcomes(&gateway, &both("work", "a.txt")).await;
    let run = gateway.store().list_runs().unwrap()[0].run.clone();

    assert_eq!(
        (out, events(&gateway, &run), files.get("a.txt")),
        (
            vec![refused("policy:deny"); 2],
            ["started", "denied c-1", "denied c-2", "finished"]
                .map(String::from)
                .to_vec(),
            Some("old".to_owned())
        )
    );
}
