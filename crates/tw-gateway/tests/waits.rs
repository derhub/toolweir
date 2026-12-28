//! `tw.sleep` and `tw.signal` across suspends, restarts, forks, and competing processes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{Fixture, approve, call, events, sandbox};
use serde_json::{Value, json};
use tw_gateway::{Choice, ForkRequest, Gateway, GatewayError, Queued, Standing};
use tw_model::{RunId, SignalId, SignalName, Waiting};
use tw_sandbox::{End, SandboxError};

const CHILD_DIR: &str = "TW_WAITS_CHILD_DIR";

fn name(raw: &str) -> SignalName {
    SignalName::parse(raw).unwrap()
}

fn send(gateway: &Gateway, run: &RunId, signal: &str, payload: &Value, id: &str) -> Queued {
    let id = SignalId::parse(id).unwrap();
    let (_, queued) = gateway
        .signal(run, &name(signal), payload, Some(id))
        .unwrap();
    queued
}

/// Runs `script` until it leaves this process, then tells what it left.
async fn execute(gateway: &Gateway, script: &str) -> (RunId, End) {
    let report = sandbox().execute(gateway, script).await.unwrap();
    (report.run, report.end)
}

async fn resume(gateway: &Gateway, run: &RunId) -> End {
    sandbox().resume(gateway, run).await.unwrap().end
}

async fn until_due(gateway: &Gateway, run: &RunId) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !gateway.due_runs().unwrap().contains(run) {
        assert!(Instant::now() < deadline, "{run} never came due");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn a_day() -> i64 {
    24 * 60 * 60 * 1000
}

/// The test starts itself again as the process that is killed while its run sleeps.
#[tokio::test]
async fn sleep_survives_restart() {
    let script = r#"
        await tw.call("fake.write_once", { n: 1 });
        const before = Date.now();
        await tw.sleep(5000);
        const slept = Date.now() - before;
        await tw.call("fake.write_once", { n: 2 });
        return slept >= 5000;
    "#;
    let servers = [("fake", 0.0)];
    let allowed = ["fake.write_once"];
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let fx = Fixture::at(&PathBuf::from(dir));
        let gateway = fx.gateway(&servers, &allowed);
        let (run, _) = execute(&gateway, script).await;
        println!("\nrun={run}");
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "sleep_survives_restart", "--nocapture"])
        .env(CHILD_DIR, dir.path())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let run = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .find_map(|line| Some(line.unwrap().strip_prefix("run=")?.to_owned()))
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let run = RunId::parse(run).unwrap();

    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&servers, &allowed);
    assert_eq!(
        (gateway.due_runs().unwrap(), fx.call_log()),
        (vec![], vec![r#"write_once {"n": 1}"#.to_owned()])
    );
    until_due(&gateway, &run).await;

    assert_eq!(resume(&gateway, &run).await, End::Completed(json!(true)));
    assert_eq!(
        fx.call_log(),
        [r#"write_once {"n": 1}"#, r#"write_once {"n": 2}"#]
    );
    let fired = |event: &&String| *event == "timer_fired c-2";
    assert_eq!(events(&gateway, &run).iter().filter(fired).count(), 1);
    assert_eq!(gateway.due_runs().unwrap(), []);
}

#[tokio::test]
async fn signal_delivery_once() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        const first = await tw.signal("go");
        const second = await tw.signal("go", { timeoutMs: 0 });
        return [first, second === undefined];
    "#;
    let (run, end) = execute(&gateway, script).await;
    assert_eq!(
        end,
        End::Suspended(Waiting::Signal {
            call: call("c-1"),
            name: name("go"),
            wake_at: None
        })
    );

    assert_eq!(
        [
            send(&gateway, &run, "go", &json!({"n": 1}), "s-1"),
            send(&gateway, &run, "go", &json!({"n": 2}), "s-1"),
        ],
        [Queued::New, Queued::Duplicate]
    );

    assert_eq!(gateway.due_runs().unwrap(), std::slice::from_ref(&run));
    assert_eq!(
        resume(&gateway, &run).await,
        End::Completed(json!([{"n": 1}, true]))
    );
}

#[tokio::test]
async fn signals_wait_in_the_order_they_were_sent() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        await tw.signal("start");
        return [await tw.signal("go"), await tw.signal("go")];
    "#;
    let (run, _) = execute(&gateway, script).await;
    send(&gateway, &run, "go", &json!(null), "s-1");
    send(&gateway, &run, "go", &json!("b"), "s-2");
    assert_eq!(gateway.due_runs().unwrap(), []);
    send(&gateway, &run, "start", &json!(1), "s-3");

    assert_eq!(
        resume(&gateway, &run).await,
        End::Completed(json!([null, "b"]))
    );
}

/// The signal came while no process ran, after the script had stopped waiting for it.
#[tokio::test]
async fn a_signal_after_the_timeout_is_kept_for_a_later_wait() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        const late = await tw.signal("go", { timeoutMs: 2000 });
        return [late === undefined, await tw.signal("go")];
    "#;
    let (run, _) = execute(&gateway, script).await;
    until_due(&gateway, &run).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    send(&gateway, &run, "go", &json!("late"), "s-1");

    assert_eq!(
        resume(&gateway, &run).await,
        End::Completed(json!([true, "late"]))
    );
}

/// The clock stepped back between the two signals, so only the second came in time.
#[tokio::test]
async fn a_signal_from_after_the_timeout_does_not_hold_up_one_in_time() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        const in_time = await tw.signal("go", { timeoutMs: 60000 });
        return [in_time, await tw.signal("go")];
    "#;
    let (run, _) = execute(&gateway, script).await;
    send(&gateway, &run, "go", &json!("late"), "s-1");
    rusqlite::Connection::open(dir.path().join("tw.db"))
        .unwrap()
        .execute("UPDATE signals SET at = at + 100000", [])
        .unwrap();
    assert_eq!(gateway.due_runs().unwrap(), []);
    send(&gateway, &run, "go", &json!("in time"), "s-2");

    assert_eq!(
        resume(&gateway, &run).await,
        End::Completed(json!(["in time", "late"]))
    );
}

/// Both sleeps are over when the run is resumed; the shorter one must still win.
#[tokio::test]
async fn the_earliest_wait_wins_a_race_also_after_downtime() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        const after = async (ms) => { await tw.sleep(ms); return ms; };
        return await Promise.race([after(2200), after(2000)]);
    "#;
    let (run, end) = execute(&gateway, script).await;
    assert!(
        matches!(&end, End::Suspended(Waiting::Timer { call: first, .. }) if *first == call("c-2")),
        "{end:?}"
    );
    tokio::time::sleep(Duration::from_millis(2300)).await;

    assert_eq!(resume(&gateway, &run).await, End::Completed(json!(2000)));
}

#[tokio::test]
async fn a_sleep_ends_while_a_call_is_in_flight() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 2.0)], &["fake.slow"]);
    let script = r#"
        const slow = tw.call("fake.slow").then(() => "call");
        const first = await Promise.race([slow, tw.sleep(100).then(() => "sleep")]);
        return [first, await slow];
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(end, End::Completed(json!(["sleep", "call"])));
}

#[tokio::test]
async fn woken_run_asks_before_a_write_that_needs_approval() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let script = r#"await tw.sleep(2000); return await tw.call("fake.write_once");"#;
    let (run, _) = execute(&gateway, script).await;
    until_due(&gateway, &run).await;

    let waits = Waiting::Approval(call("c-2"));
    assert_eq!(resume(&gateway, &run).await, End::Suspended(waits.clone()));

    assert_eq!(
        (
            fx.call_log(),
            gateway.due_runs().unwrap(),
            gateway.standing(&run).unwrap()
        ),
        (vec![], vec![], Standing::Waits(waits))
    );
    approve(&gateway, &run, "c-2");
    assert_eq!(gateway.standing(&run).unwrap(), Standing::Ready);
    assert!(matches!(resume(&gateway, &run).await, End::Completed(_)));
    assert_eq!(fx.call_log().len(), 1);
}

/// The open sleep must not wake a run that waits for the user, nor be lost by it.
#[tokio::test]
async fn approval_comes_before_an_open_sleep() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &[]);
    let script = r#"
        const [, reply] = await Promise.all([tw.sleep(10), tw.call("fake.write_once")]);
        return reply !== undefined;
    "#;
    let (run, end) = execute(&gateway, script).await;
    assert_eq!(end, End::Suspended(Waiting::Approval(call("c-2"))));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(gateway.due_runs().unwrap(), []);

    approve(&gateway, &run, "c-2");

    assert_eq!(resume(&gateway, &run).await, End::Completed(json!(true)));
}

#[tokio::test]
async fn only_one_process_drives_a_due_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let servers = [("fake", 1.0)];
    let first = fx.gateway(&servers, &["fake.slow"]);
    let second = fx.gateway(&servers, &["fake.slow"]);
    let script = r#"await tw.sleep(2000); await tw.call("fake.slow"); return "done";"#;
    let (run, _) = execute(&first, script).await;
    until_due(&first, &run).await;

    let (one, two) = (sandbox(), sandbox());
    let (one, two) = tokio::join!(one.resume(&first, &run), two.resume(&second, &run));

    let refused = |end: &Result<_, SandboxError>| {
        matches!(end, Err(SandboxError::Gateway(GatewayError::RunBusy(_))))
    };
    assert_eq!((one.is_ok(), refused(&two)), (true, true));
    assert_eq!(fx.call_log().len(), 1);
}

#[tokio::test]
async fn one_gateway_holds_the_scheduler_lease() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let (first, second) = (fx.gateway(&[], &[]), fx.gateway(&[], &[]));

    let epoch = first.lead_scheduler().unwrap().unwrap();
    assert_eq!(first.lead_scheduler().unwrap(), Some(epoch));
    assert_eq!(second.lead_scheduler().unwrap(), None);
    assert!(second.scheduler_runs().unwrap());

    first.leave_scheduler(epoch).unwrap();
    assert!(!second.scheduler_runs().unwrap());
    assert!(second.lead_scheduler().unwrap().is_some());
}

#[tokio::test]
async fn dry_run_does_not_wait() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.5)], &[]);
    let script = format!(
        r#"
        const start = Date.now();
        const read = tw.read("fake", "mem://slow").then(() => "read");
        const first = await Promise.race([read, tw.sleep(1000).then(() => "sleep")]);
        await tw.sleep({});
        const signal = await tw.signal("go");
        return [first, Date.now() - start >= {}, signal === undefined];
        "#,
        a_day(),
        a_day()
    );

    let report = sandbox().dry_run(&gateway, &script).await.unwrap();

    assert_eq!(report.end, End::Completed(json!(["read", true, true])));
}

#[tokio::test]
async fn a_changed_wait_is_not_matched_to_the_log() {
    for (script, changed) in [
        ("await tw.sleep(9000);", "await tw.sleep(9001);"),
        ("await tw.sleep(9000);", r#"await tw.signal("go");"#),
        (r#"await tw.signal("a");"#, r#"await tw.signal("b");"#),
        ("await tw.sleep(9000);", r#"await tw.read("fake", "a");"#),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &[]);
        let source = format!("{script} return 1;");
        let (run, _) = execute(&gateway, &source).await;
        replace_source(&fx, &run, &format!("{changed} return 1;"));

        assert_eq!(resume(&gateway, &run).await, End::Diverged, "{changed}");
        assert_eq!(gateway.standing(&run).unwrap(), Standing::Diverged);
    }
}

/// Points `RunStarted` of `run` at another script.
fn replace_source(fx: &Fixture, run: &RunId, source: &str) {
    let blob = fx.store().put_blob(run, source.as_bytes()).unwrap();
    let conn = rusqlite::Connection::open(fx.path().join("tw.db")).unwrap();
    let changed = conn
        .execute(
            "UPDATE events SET body = json_set(body, '$.run_started.source', ?1)
             WHERE run = ?2 AND seq = 1",
            (blob.get(), run.as_str()),
        )
        .unwrap();
    assert_eq!(changed, 1);
}

#[tokio::test]
async fn fork_takes_over_the_waits_that_ended_by_the_cut() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let script = r#"
        await tw.sleep(50);
        const missed = await tw.signal("go", { timeoutMs: 1 });
        const first = await tw.signal("go");
        await tw.call("fake.write_once", {}, { step: "cut" });
        const second = await tw.signal("go");
        return [missed === undefined, first, second];
    "#;
    let (parent, _) = execute(&gateway, script).await;
    let waits_for_first = |run| {
        let standing = gateway.standing(run).unwrap();
        matches!(standing, Standing::Waits(Waiting::Signal { call: at, .. }) if at == call("c-3"))
    };
    while !waits_for_first(&parent) {
        until_due(&gateway, &parent).await;
        resume(&gateway, &parent).await;
    }
    send(&gateway, &parent, "go", &json!(1), "s-1");
    let waits = End::Suspended(Waiting::Signal {
        call: call("c-5"),
        name: name("go"),
        wake_at: None,
    });
    assert_eq!(resume(&gateway, &parent).await, waits);

    let request = ForkRequest {
        parent: &parent,
        at: "cut",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    };
    let fork = sandbox().fork(&gateway, &request).await.unwrap();

    assert_eq!(fork.end, waits);
    send(&gateway, &fork.run, "go", &json!(2), "s-2");
    assert_eq!(
        resume(&gateway, &fork.run).await,
        End::Completed(json!([true, 1, 2]))
    );
    assert_eq!(fx.call_log().len(), 1);
}

/// The first step kept, and every later write.
fn fork_at_cut(parent: &RunId) -> ForkRequest<'_> {
    ForkRequest {
        parent,
        at: "cut",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    }
}

/// `<id> <name>` of the signals the fork's parent had and the fork did not get.
fn left(gateway: &Gateway, fork: &RunId) -> Vec<String> {
    let left = gateway.signals_left(fork).unwrap();
    left.iter()
        .map(|(id, name)| format!("{id} {name}"))
        .collect()
}

#[tokio::test]
async fn fork_gets_the_signals_the_run_it_replaces_had_not_taken() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        await tw.signal("start");
        return [await tw.signal("go"), await tw.signal("go")];
    "#;
    let (parent, _) = execute(&gateway, script).await;
    send(&gateway, &parent, "go", &json!({"n": 1}), "s-1");
    send(&gateway, &parent, "go", &json!(2), "s-2");

    let mut run = parent;
    // A fork of the fork gets them as well.
    for _ in 0..2 {
        let request = fork_at_cut(&run);
        let fork = sandbox().fork(&gateway, &request).await.unwrap().run;
        run = fork;
    }

    assert_eq!(left(&gateway, &run), Vec::<String>::new());
    assert_eq!(
        send(&gateway, &run, "go", &json!(3), "s-1"),
        Queued::Duplicate
    );
    send(&gateway, &run, "start", &json!(0), "s-3");
    assert_eq!(
        resume(&gateway, &run).await,
        End::Completed(json!([{"n": 1}, 2]))
    );
}

/// The parent took the first signal after the fork point, so the fork waits for that one
/// again and must not get the second in its place.
#[tokio::test]
async fn fork_does_not_get_a_signal_in_place_of_an_earlier_one() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        const first = await tw.signal("go");
        await tw.signal("other");
        return [first, await tw.signal("go")];
    "#;
    let (parent, _) = execute(&gateway, script).await;
    send(&gateway, &parent, "go", &json!(1), "s-1");
    resume(&gateway, &parent).await;
    send(&gateway, &parent, "go", &json!(2), "s-2");
    send(&gateway, &parent, "later", &json!(3), "s-3");

    let request = fork_at_cut(&parent);
    let fork = sandbox().fork(&gateway, &request).await.unwrap();

    assert_eq!(
        (fork.end, left(&gateway, &fork.run)),
        (
            End::Suspended(Waiting::Signal {
                call: call("c-2"),
                name: name("go"),
                wake_at: None,
            }),
            vec!["s-2 go".to_owned()]
        )
    );
}

/// Any number of forks can be made of a run that ended, and each would deliver them.
#[tokio::test]
async fn fork_of_an_ended_run_does_not_get_its_signals() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        await tw.signal("start");
        const go = await tw.signal("go", { timeoutMs: 0 });
        return go === undefined;
    "#;
    let (parent, _) = execute(&gateway, script).await;
    send(&gateway, &parent, "start", &json!(1), "s-1");
    send(&gateway, &parent, "unused", &json!(2), "s-2");
    assert_eq!(resume(&gateway, &parent).await, End::Completed(json!(true)));

    let mut seen = Vec::new();
    for dry_run in [true, false] {
        let request = ForkRequest {
            dry_run,
            ..fork_at_cut(&parent)
        };
        let fork = sandbox().fork(&gateway, &request).await.unwrap().run;
        seen.push(left(&gateway, &fork));
    }

    // A dry run takes no signal, so it misses none.
    assert_eq!(seen, [vec![], vec!["s-2 unused".to_owned()]]);
}

#[tokio::test]
async fn malformed_waits_throw() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        const caught = async (f) => { try { await f(); return "waited"; } catch (e) { return e.name; } };
        return [
            await caught(() => tw.sleep()),
            await caught(() => tw.sleep(-1)),
            await caught(() => tw.sleep(Infinity)),
            await caught(() => tw.sleep(367 * 24 * 60 * 60 * 1000)),
            await caught(() => tw.sleep("1")),
            await caught(() => tw.signal("")),
            await caught(() => tw.signal("go", { timeoutMs: NaN })),
            await caught(() => tw.sleep(0.5)),
            await caught(() => tw.sleep(0)),
        ];
    "#;
    let (run, end) = execute(&gateway, script).await;
    let end = match end {
        End::Suspended(_) => {
            until_due(&gateway, &run).await;
            resume(&gateway, &run).await
        }
        end => end,
    };

    let refused = ["TypeError"; 7];
    let expected: Vec<&str> = refused.into_iter().chain(["waited", "waited"]).collect();
    assert_eq!(end, End::Completed(json!(expected)));
}

#[tokio::test]
async fn a_finished_run_takes_no_signal() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let (run, _) = execute(&gateway, "return 7;").await;

    let sent = gateway.signal(&run, &name("go"), &json!(1), None);

    assert_eq!(
        sent.unwrap_err().to_string(),
        format!("run {run} has already ended")
    );
    assert_eq!(
        gateway.standing(&run).unwrap(),
        Standing::Completed(json!(7))
    );
}

/// Before the fork came to its wait, it was sent a signal of another name under the id of the
/// signal its parent got.
#[tokio::test]
async fn a_fork_goes_on_when_the_id_of_a_taken_signal_is_used_for_another_name() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[], &[]);
    let script = r#"
        const go = await tw.signal("go");
        await tw.call("gone.pay", {}).catch(() => 0);
        return go;
    "#;
    let (parent, _) = execute(&gateway, script).await;
    send(&gateway, &parent, "go", &json!("parent"), "s-1");
    resume(&gateway, &parent).await;
    let edited = format!(r#"await tw.signal("start"); {script}"#);
    let request = ForkRequest {
        parent: &parent,
        at: "c-2",
        keep: &[],
        rerun: &[],
        rest: None,
        source: Some(&edited),
        dry_run: false,
    };
    let fork = sandbox().fork(&gateway, &request).await.unwrap().run;
    send(&gateway, &fork, "other", &json!("other"), "s-1");
    send(&gateway, &fork, "start", &json!(1), "s-2");

    let waits = resume(&gateway, &fork).await;
    send(&gateway, &fork, "go", &json!("fork"), "s-3");

    assert_eq!(
        (waits, resume(&gateway, &fork).await),
        (
            End::Suspended(Waiting::Signal {
                call: call("c-2"),
                name: name("go"),
                wake_at: None
            }),
            End::Completed(json!("fork"))
        )
    );
}
