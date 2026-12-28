#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Fixture, call, committed_at, sandbox};
use serde_json::json;
use tw_sandbox::End;

#[tokio::test]
async fn race_and_clock_replay() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let allowed = ["a.slow", "b.slow"];
    let sandbox = sandbox();
    let script = r#"
        const winner = await Promise.race(
            ["a", "b"].map((name) => tw.call(`${name}.slow`).then(() => name)));
        const seen = {
            winner,
            now: Date.now(),
            performance: [performance.timeOrigin, performance.now()],
            random: [Math.random(), Math.random()],
            bytes: Array.from(crypto.getRandomValues(new Uint8Array(4))),
        };
        await tw.call("a.write_once", seen);
        return seen;
    "#;

    let live = fx.gateway(&[("a", 1.5), ("b", 0.1)], &allowed);
    let run = sandbox.execute(&live, script).await.unwrap().run;
    let pending = live.pending_approval(&run, &call("c-3")).unwrap();
    let seen_live = json!(pending.request().args);
    live.decide(&pending, true).unwrap();
    let won_at = committed_at(&live, &run, "completed c-2");
    drop(live);
    let swapped = fx.gateway(&[("a", 0.1), ("b", 1.5)], &allowed);
    let resumed = sandbox.resume(&swapped, &run).await.unwrap();

    let sent: Vec<_> = fx
        .call_log()
        .iter()
        .map(|line| line.split(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(
        (resumed.end, sent),
        (
            End::Completed(seen_live.clone()),
            ["slow", "slow", "write_once"]
                .map(ToOwned::to_owned)
                .to_vec(),
        )
    );
    assert_eq!(
        (&seen_live["winner"], &seen_live["now"]),
        (&json!("b"), &json!(won_at))
    );
}

#[tokio::test]
async fn two_runs_draw_different_random_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let sandbox = sandbox();
    let script = "return [Math.random(), ...crypto.getRandomValues(new Uint8Array(8))];";

    let first = sandbox.execute(&gateway, script).await.unwrap().end;
    let second = sandbox.execute(&gateway, script).await.unwrap().end;

    assert_ne!(first, second);
}

#[tokio::test]
async fn sources_of_nondeterminism_are_absent() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        return ["WeakRef", "FinalizationRegistry", "setTimeout", "setInterval", "fetch",
            "process", "require", "Worker"]
            .filter((name) => name in globalThis);
    "#;

    let end = sandbox().execute(&gateway, script).await.unwrap().end;

    assert_eq!(end, End::Completed(json!([])));
}
