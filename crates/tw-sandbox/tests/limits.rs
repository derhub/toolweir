#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use common::{Fixture, approve, sandbox};
use serde_json::json;
use tw_sandbox::{End, FUEL_BUDGET, Report, Sandbox};

/// Runs a script that calls no server.
async fn run(script: &str) -> Report {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    sandbox().execute(&gateway, script).await.unwrap()
}

const OUT_OF_MEMORY: &str = "out of memory: the script used more than 64 MiB";

#[tokio::test]
async fn runaway_script_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.read_thing"]);
    let sandbox = sandbox();

    let runaway = sandbox
        .execute(
            &gateway,
            r#"await tw.call("fake.read_thing"); tw.call("fake.read_thing"); while (true) {}"#,
        )
        .await
        .unwrap();
    let next = sandbox.execute(&gateway, "return 1;").await.unwrap();

    assert_eq!(
        (runaway.end, next.end, fx.call_log()),
        (
            End::Failed("the script used up its CPU budget".to_owned()),
            End::Completed(json!(1)),
            // The call of the stopped stretch was never sent.
            vec!["read_thing {}".to_owned()],
        )
    );
}

#[tokio::test]
async fn replay_charges_no_fuel() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &[]);
    let sandbox = sandbox();
    // Burned before the call, and again after it: both do not fit in one budget unless
    // the replayed part is free.
    let script = r#"
        const burn = () => { let x = 0; for (let i = 0; i < 8e6; i++) x = (x + i) | 0; return x; };
        burn();
        await tw.call("fake.write_once");
        burn();
        return "done";
    "#;

    let live = sandbox.execute(&gateway, script).await.unwrap();
    approve(&gateway, &live.run, "c-1");
    let resumed = sandbox.resume(&gateway, &live.run).await.unwrap();

    assert_eq!(resumed.end, End::Completed(json!("done")));
    for charged in [live.usage.fuel, resumed.usage.fuel] {
        assert!(
            (FUEL_BUDGET / 2..FUEL_BUDGET).contains(&charged),
            "{charged} of {FUEL_BUDGET} is not most of the budget"
        );
    }
}

/// How far the memory script got before it was stopped.
static PROGRESS: AtomicUsize = AtomicUsize::new(0);

async fn kept_until_out_of_memory() -> (End, usize, u64) {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let sandbox = Sandbox::new(|line| PROGRESS.store(line.parse().unwrap(), Relaxed)).unwrap();
    let script = r#"
        const kept = [];
        for (;;) { kept.push("x".repeat(1000) + kept.length); console.log(kept.length); }
    "#;
    let report = sandbox.execute(&gateway, script).await.unwrap();
    (
        report.end,
        PROGRESS.swap(0, Relaxed),
        report.usage.memory_bytes,
    )
}

#[tokio::test]
async fn memory_and_stack_limits_repeat() {
    let first = kept_until_out_of_memory().await;
    assert_eq!(first, kept_until_out_of_memory().await);
    assert_eq!(first.0, End::Failed(OUT_OF_MEMORY.to_owned()));
    assert!(first.1 > 1000, "stopped after {} strings", first.1);

    let recursion = r#"
        let depth = 0;
        const recurse = () => { depth++; recurse(); };
        try { recurse(); } catch (e) { return [e.name, depth]; }
    "#;
    let first = run(recursion).await.end;
    assert_eq!(first, run(recursion).await.end);
    let End::Completed(caught) = first else {
        panic!("recursion was not catchable: {first:?}");
    };
    assert_eq!(caught[0], "RangeError");
}

#[tokio::test]
async fn memory_cap_counts_large_allocations() {
    let report = run("const kept = []; for (;;) kept.push(new Uint8Array(4 << 20));").await;

    assert_eq!(report.end, End::Failed(OUT_OF_MEMORY.to_owned()));
    assert!(
        report.usage.memory_bytes < 80 << 20,
        "linear memory grew to {} bytes",
        report.usage.memory_bytes
    );
}

/// QuickJS can hand `null` to `catch` when it is out of memory, so a script could carry
/// on with a value it never got.
#[tokio::test]
async fn out_of_memory_cannot_be_caught() {
    let report = run(
        "try { const kept = []; for (;;) kept.push(new Uint8Array(4 << 20)); } catch {} return 1;",
    )
    .await;

    assert_eq!(report.end, End::Failed(OUT_OF_MEMORY.to_owned()));
}

#[tokio::test]
async fn deep_nesting_is_catchable() {
    let script = r#"
        const caught = (f) => { try { f(); return "nothing"; } catch (e) { return e.name; } };
        const deep = 100000;
        let nested = [];
        for (let i = 0; i < deep; i++) nested = [nested];
        const text = "[".repeat(deep) + "]".repeat(deep);
        return [
            caught(function f() { f(); }),
            caught(() => JSON.stringify(nested)),
            caught(() => JSON.parse(text)),
            caught(() => new Function("return " + text)),
        ];
    "#;

    assert_eq!(
        run(script).await.end,
        End::Completed(json!([
            "RangeError",
            "RangeError",
            "RangeError",
            "RangeError"
        ]))
    );
}

#[tokio::test]
async fn malformed_requests_throw_and_send_nothing() {
    let script = r#"
        const caught = async (f) => { try { await f(); return "sent"; } catch (e) { return e.name; } };
        return [
            await caught(() => tw.call("no-dot")),
            await caught(() => tw.call("fake.write_once", [1])),
            await caught(() => tw.call("fake.write_once", {}, { step: "" })),
            await caught(() => tw.read("fake", "")),
        ];
    "#;

    assert_eq!(
        run(script).await.end,
        End::Completed(json!(["TypeError", "TypeError", "TypeError", "TypeError"]))
    );
}

#[tokio::test]
async fn oversized_request_stops_the_script() {
    let report = run(r#"tw.call("fake.write_once", { text: "x".repeat(9 << 20) });"#).await;

    assert_eq!(
        report.end,
        End::Failed(
            "the script handed over more than 8 MiB of requests and log lines at once".to_owned()
        )
    );
}

#[tokio::test]
async fn promise_nothing_settles_fails_the_run() {
    assert_eq!(
        run("await new Promise(() => {});").await.end,
        End::Failed("the script waits on a promise that no call can settle".to_owned())
    );
}
