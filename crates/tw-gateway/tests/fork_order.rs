//! A script that races calls, sleeps, and signals takes the same branch in a fork, and after
//! a resume, as it took in the run that was recorded. Where it cannot, the fork asks before it
//! sends a write the recorded run did not send.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::{Fixture, NeverAsked, approve, sandbox};
use serde_json::{Value, json};
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{RunId, SchemaHash, SignalId, SignalName, Waiting};
use tw_sandbox::{End, Sandbox};

const ALLOWED: [&str; 3] = ["fake.write_once", "fake.make_thing", "fake.slow"];

/// Every later write is kept.
fn at<'a>(parent: &'a RunId, step: &'a str) -> ForkRequest<'a> {
    ForkRequest {
        parent,
        at: step,
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    }
}

fn send(gateway: &Gateway, run: &RunId, signal: &str) {
    let name = SignalName::parse(signal).unwrap();
    let id = SignalId::parse(signal).unwrap();
    gateway.signal(run, &name, &json!(1), Some(id)).unwrap();
}

/// Resumes `run` whenever it is due until it ended. `sandbox` is the one that started it, so
/// the guest module is compiled already and no resume spends a script's sleeps on that.
async fn finish(sandbox: &Sandbox, gateway: &Gateway, run: &RunId, mut end: End) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match end {
            End::Completed(result) => return result,
            End::Suspended(_) => {}
            other => panic!("{other:?}"),
        }
        while !gateway.due_runs().unwrap().contains(run) {
            assert!(Instant::now() < deadline, "{run} never came due");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        end = sandbox.resume(gateway, run).await.unwrap().end;
    }
}

/// Runs `script`, then forks it at its step `cut`, dry and live: what each returned, and what
/// the forks sent.
async fn run_and_fork(
    script: &str,
    slow: f32,
    allowed: &[&str],
    signal: Option<&str>,
) -> ([Value; 3], Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", slow)], allowed);
    let sandbox = sandbox();
    let parent = sandbox.execute(&gateway, script).await.unwrap();
    if let Some(signal) = signal {
        send(&gateway, &parent.run, signal);
    }
    let recorded = finish(&sandbox, &gateway, &parent.run, parent.end).await;
    let sent = fx.call_log().len();
    let mut forks = Vec::new();
    for dry_run in [true, false] {
        let request = ForkRequest {
            dry_run,
            ..at(&parent.run, "cut")
        };
        let fork = sandbox.fork(&gateway, &request).await.unwrap();
        forks.push(finish(&sandbox, &gateway, &fork.run, fork.end).await);
    }
    let live = forks.pop().unwrap();
    let dry = forks.pop().unwrap();
    ([recorded, dry, live], fx.call_log().split_off(sent))
}

fn all(winner: &str) -> [Value; 3] {
    [json!(winner), json!(winner), json!(winner)]
}

#[tokio::test]
async fn a_call_that_beat_a_sleep_beats_it_in_a_fork() {
    let script = r#"
        const pay = tw.call("fake.write_once", { n: 1 }).then(() => "paid");
        const winner = await Promise.race([pay, tw.sleep(5000).then(() => "timeout")]);
        if (winner === "timeout") await tw.call("fake.make_thing", { n: 2 });
        await tw.sleep(5200);
        await tw.call("fake.write_once", {}, { step: "cut" });
        return winner;
    "#;
    assert_eq!(
        run_and_fork(script, 0.0, &ALLOWED, None).await,
        (all("paid"), vec![])
    );
}

#[tokio::test]
async fn a_call_that_beat_a_signal_beats_it_in_a_fork() {
    let script = r#"
        const pay = tw.call("fake.write_once", { n: 1 }).then(() => "paid");
        const cancel = tw.signal("cancel").then(() => "cancelled");
        const winner = await Promise.race([cancel, pay]);
        if (winner === "cancelled") await tw.call("fake.make_thing", { n: 2 });
        await tw.sleep(100);
        await cancel;
        await tw.call("fake.write_once", {}, { step: "cut" });
        return winner;
    "#;
    assert_eq!(
        run_and_fork(script, 0.0, &ALLOWED, Some("cancel")).await,
        (all("paid"), vec![])
    );
}

#[tokio::test]
async fn the_faster_of_two_calls_wins_in_a_fork() {
    let script = r#"
        const slow = tw.call("fake.slow").then(() => "slow");
        const fast = tw.call("fake.write_once").then(() => "fast");
        const winner = await Promise.race([slow, fast]);
        await slow;
        await tw.call("fake.make_thing", {}, { step: "cut" });
        return winner;
    "#;
    assert_eq!(
        run_and_fork(script, 2.0, &ALLOWED, None).await,
        (all("fast"), vec![])
    );
}

/// The second short sleep is not issued yet when the long one could be taken over.
#[tokio::test]
async fn two_short_sleeps_beat_a_long_one_in_a_fork() {
    let script = r#"
        const short = async () => { await tw.sleep(50); await tw.sleep(51); return "short"; };
        const long = tw.sleep(6000).then(() => "long");
        const winner = await Promise.race([long, short()]);
        await long;
        await tw.call("fake.write_once", {}, { step: "cut" });
        return winner;
    "#;
    assert_eq!(
        run_and_fork(script, 0.0, &ALLOWED, None).await,
        (all("short"), vec![])
    );
}

/// A refused call is made again, under current policy, but keeps its place.
#[tokio::test]
async fn a_refused_call_that_beat_a_sleep_beats_it_in_a_fork() {
    let script = r#"
        const gone = tw.call("gone.pay", {}).then(() => "paid", () => "refused");
        const winner = await Promise.race([tw.sleep(5000).then(() => "timeout"), gone]);
        if (winner === "timeout") await tw.call("fake.make_thing", { n: 2 });
        await tw.sleep(5200);
        await tw.call("fake.write_once", {}, { step: "cut" });
        return winner;
    "#;
    assert_eq!(
        run_and_fork(script, 0.0, &ALLOWED, None).await,
        (all("refused"), vec![])
    );
}

/// The read after the fork point is made again, the write after it is kept.
#[tokio::test]
async fn a_read_made_again_still_beats_a_later_kept_write_in_a_fork() {
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        const read = tw.read("fake", "mem://a").then(() => "read");
        const slow = tw.call("fake.slow").then(() => "write");
        const winner = await Promise.race([slow, read]);
        await slow;
        return winner;
    "#;
    let again = vec!["read mem://a".to_owned(); 2];
    assert_eq!(
        run_and_fork(script, 2.0, &ALLOWED, None).await,
        (all("read"), again)
    );
}

/// The middle fork stopped before it took over the race, so only the first run's log says
/// who won.
#[tokio::test]
async fn a_race_the_parent_never_reached_goes_as_in_the_run_above_it() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 2.0)], &ALLOWED);
    let script = r#"
        await tw.call("fake.make_thing", {}, { step: "cut" });
        const slow = tw.call("fake.slow").then(() => "slow");
        const winner = await Promise.race([slow, tw.call("fake.write_once").then(() => "fast")]);
        await slow;
        return winner;
    "#;
    let first = sandbox().execute(&gateway, script).await.unwrap();
    let sent = fx.call_log();
    let stops = r#"
        await tw.call("fake.make_thing", {}, { step: "cut" });
        await tw.signal("never");
    "#;
    let request = ForkRequest {
        source: Some(stops),
        ..at(&first.run, "cut")
    };
    let middle = sandbox().fork(&gateway, &request).await.unwrap();
    let request = ForkRequest {
        source: Some(script),
        ..at(&middle.run, "cut")
    };
    let last = sandbox().fork(&gateway, &request).await.unwrap();

    assert_eq!(
        (first.end, last.end, fx.call_log()),
        (
            End::Completed(json!("fast")),
            End::Completed(json!("fast")),
            sent
        )
    );
}

/// The call won just before the process stopped; by the resume the sleep is over as well.
/// The fork is resumed too: what it took over must replay in the order it was delivered.
#[tokio::test]
async fn a_resumed_run_and_its_resumed_fork_keep_the_winner() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let script = r#"
        const late = tw.sleep(5000).then(() => "timeout");
        const pay = tw.call("fake.write_once", { n: 1 }).then(() => "paid");
        const winner = await Promise.race([late, pay]);
        await late;
        await tw.call("fake.write_once", {}, { step: "cut" });
        await tw.call("fake.make_thing", { winner });
        return winner;
    "#;
    let parent = sandbox().execute(&gateway, script).await.unwrap().run;
    let resume = async |run: &RunId| sandbox().resume(&gateway, run).await.unwrap().end;
    tokio::time::sleep(Duration::from_millis(5100)).await;
    let asked = resume(&parent).await;

    let fork = sandbox().fork(&gateway, &at(&parent, "cut")).await.unwrap();
    approve(&gateway, &fork.run, "c-4");
    let ended = resume(&fork.run).await;

    assert_eq!(
        (asked, ended, fx.call_log()),
        (
            fork.end,
            End::Completed(json!("paid")),
            vec![
                r#"write_once {"n": 1}"#.to_owned(),
                "write_once {}".to_owned(),
                r#"make_thing {"winner": "paid"}"#.to_owned(),
            ]
        )
    );
}

/// A script run up to its end and then forked at its step `cut`, by another gateway.
struct Forked {
    _dir: tempfile::TempDir,
    fx: Fixture,
    gateway: Gateway,
    run: RunId,
    end: End,
    /// How many calls the upstream had received before the fork.
    before: usize,
}

impl Forked {
    /// `signals` are sent to the parent once it waits.
    async fn new(script: &str, signals: &[&str]) -> Self {
        let allowed = |fx: &Fixture| fx.gateway(&[("fake", 2.0)], &ALLOWED);
        Self::with(script, signals, allowed, allowed).await
    }

    async fn with(
        script: &str,
        signals: &[&str],
        first: impl Fn(&Fixture) -> Gateway,
        second: impl Fn(&Fixture) -> Gateway,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = first(&fx);
        let sandbox = sandbox();
        let parent = sandbox.execute(&gateway, script).await.unwrap();
        for signal in signals {
            send(&gateway, &parent.run, signal);
        }
        finish(&sandbox, &gateway, &parent.run, parent.end).await;
        let before = fx.call_log().len();
        let gateway = second(&fx);
        let fork = sandbox.fork(&gateway, &at(&parent.run, "cut")).await;
        let fork = fork.unwrap();
        Self {
            _dir: dir,
            fx,
            gateway,
            run: fork.run,
            end: fork.end,
            before,
        }
    }

    /// Resumes the fork until it ended or waits for the user.
    async fn until_asked(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while let End::Suspended(Waiting::Timer { .. } | Waiting::Signal { .. }) = self.end {
            while !self.gateway.due_runs().unwrap().contains(&self.run) {
                assert!(Instant::now() < deadline, "{} never came due", self.run);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            self.resume().await;
        }
    }

    async fn resume(&mut self) {
        self.end = sandbox()
            .resume(&self.gateway, &self.run)
            .await
            .unwrap()
            .end;
    }

    /// The write the fork waits for approval of, and whether that is because no run above it
    /// sent it.
    fn asks(&self) -> Option<(Value, bool)> {
        let End::Suspended(Waiting::Approval(call)) = &self.end else {
            return None;
        };
        let pending = self.gateway.pending_approval(&self.run, call).unwrap();
        let request = pending.request();
        Some((Value::Object(request.args.clone()), request.not_in_parent))
    }

    /// The writes the fork sent.
    fn sent(&self) -> Vec<String> {
        let mut sent = self.fx.call_log().split_off(self.before);
        sent.retain(|line| !line.starts_with("read ") && !line.starts_with("slow "));
        sent
    }
}

/// The sleep ended after the fork point, so the fork sleeps again, and the kept write wins.
#[tokio::test]
async fn a_write_only_a_flipped_race_leads_to_is_asked_about() {
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        const pay = tw.call("fake.slow").then(() => "paid");
        const winner = await Promise.race([pay, tw.sleep(100).then(() => "timeout")]);
        if (winner === "paid") await tw.call("fake.make_thing", { n: 1 });
        await pay;
        return winner;
    "#;
    let mut fork = Forked::new(script, &[]).await;
    fork.until_asked().await;
    let asked = (fork.asks(), fork.sent());
    approve(&fork.gateway, &fork.run, "c-4");
    fork.resume().await;

    assert_eq!(asked, (Some((json!({"n": 1}), true)), vec![]));
    assert_eq!(
        (fork.end.clone(), fork.sent()),
        (
            End::Completed(json!("paid")),
            vec![r#"make_thing {"n": 1}"#.to_owned()]
        )
    );
}

#[tokio::test]
async fn a_write_only_a_late_signal_leads_to_is_asked_about() {
    let script = r#"
        await tw.sleep(2000);
        await tw.call("fake.write_once", {}, { step: "cut" });
        const cancel = tw.signal("cancel").then(() => "cancelled");
        const pay = tw.sleep(100).then(() => tw.call("fake.slow")).then(() => "paid");
        const winner = await Promise.race([pay, cancel]);
        if (winner === "paid") await tw.call("fake.make_thing", { n: 1 });
        await pay;
        return winner;
    "#;
    let mut fork = Forked::new(script, &["cancel"]).await;
    fork.until_asked().await;

    assert_eq!(
        (fork.asks(), fork.sent()),
        (Some((json!({"n": 1}), true)), vec![])
    );
}

/// The first fork stops at the signal, before the race its parent recorded.
#[tokio::test]
async fn a_write_only_a_flipped_race_leads_to_is_asked_about_in_a_fork_of_a_fork() {
    for racer in [
        r#"tw.read("fake", "mem://a")"#,
        "tw.sleep(100)",
        r#"tw.call("gone.pay", {}).catch(() => 0)"#,
    ] {
        let script = format!(
            r#"
            await tw.call("fake.write_once", {{}}, {{ step: "cut" }});
            await tw.signal("go");
            const pay = tw.call("fake.slow").then(() => "paid");
            const winner = await Promise.race([pay, {racer}.then(() => "other")]);
            if (winner === "paid") await tw.call("fake.make_thing", {{ n: 1 }});
            await pay;
            return winner;
        "#
        );
        let mut fork = Forked::new(&script, &["go"]).await;
        let second = sandbox().fork(&fork.gateway, &at(&fork.run, "cut")).await;
        let second = second.unwrap();
        send(&fork.gateway, &second.run, "go");
        (fork.run, fork.end) = (second.run, second.end);
        fork.until_asked().await;

        assert_eq!(fork.sent(), Vec::<String>::new(), "{racer}");
        let ended = End::Completed(json!("other"));
        assert!(
            fork.asks() == Some((json!({"n": 1}), true)) || fork.end == ended,
            "{racer}: {:?}",
            fork.end
        );
    }
}

/// Both are read again in the fork, where the other server is the slow one.
#[tokio::test]
async fn a_write_only_the_order_of_two_reads_leads_to_is_asked_about() {
    let schema = SchemaHash::of_tool(Some("slow"), &json!({"type": "object", "properties": {}}));
    let policy = format!(
        "[server.fake.tool.write_once]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{}\"\n\
         [server.fake.tool.make_thing]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{}\"\n\
         [server.fake.tool.slow]\nclass = \"read\"\ndecision = \"allow\"\nschema = \"{schema}\"\n\
         [server.other.tool.slow]\nclass = \"read\"\ndecision = \"allow\"\nschema = \"{schema}\"\n",
        SchemaHash::of_tool(
            Some("write_once"),
            &json!({"type": "object", "properties": {}})
        ),
        SchemaHash::of_tool(
            Some("make_thing"),
            &json!({"type": "object", "properties": {}})
        ),
    );
    let gateway = |fake: f32, other: f32| {
        let policy = policy.clone();
        move |fx: &Fixture| {
            fx.gateway_of(&[("fake", fake), ("other", other)], &policy, "", NeverAsked)
        }
    };
    let script = r#"
        await tw.call("fake.write_once", {}, { step: "cut" });
        const reads = [tw.call("fake.slow"), tw.call("other.slow")];
        const winner = await Promise.race(reads.map((read, i) => read.then(() => i)));
        if (winner === 1) await tw.call("fake.make_thing", { n: 1 });
        return winner;
    "#;
    let mut fork = Forked::with(script, &[], gateway(0.0, 3.0), gateway(3.0, 0.0)).await;
    fork.until_asked().await;

    assert_eq!(
        (fork.asks(), fork.sent()),
        (Some((json!({"n": 1}), true)), vec![])
    );
}

/// The parent got the signal, the fork gets none.
#[tokio::test]
async fn a_write_only_a_timeout_leads_to_is_asked_about() {
    let script = r#"
        await tw.sleep(2000);
        await tw.call("fake.write_once", {}, { step: "cut" });
        const go = await tw.signal("go", { timeoutMs: 200 });
        if (go === undefined) await tw.call("fake.make_thing", { n: 1 });
        return "done";
    "#;
    let mut fork = Forked::new(script, &["go"]).await;
    fork.until_asked().await;

    assert_eq!(
        (fork.asks(), fork.sent()),
        (Some((json!({"n": 1}), true)), vec![])
    );
}

/// The sleeps the fork takes over do not move its clock, so it goes round more often.
#[tokio::test]
async fn a_write_only_the_clock_leads_to_is_asked_about() {
    let script = r#"
        const until = Date.now() + 2000;
        let n = 0;
        while (Date.now() < until) {
            await tw.sleep(400);
            await tw.call("fake.make_thing", { n: n++ });
        }
        await tw.call("fake.write_once", {}, { step: "cut" });
        return "done";
    "#;
    let mut fork = Forked::new(script, &[]).await;
    let turns = fork.before - 1;
    fork.until_asked().await;

    assert_eq!(
        (fork.asks(), fork.sent()),
        (Some((json!({ "n": turns }), true)), vec![])
    );
}
