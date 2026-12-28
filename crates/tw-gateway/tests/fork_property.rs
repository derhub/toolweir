//! Whatever an unedited script waits for, a fork of its run, and a fork of that fork, sends no
//! write that the runs above did not send and nobody approved. The scripts are generated from
//! fixed seeds; each is forked at every call it made.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{Fixture, approve, events};
use serde_json::json;
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{RunId, SignalName, Waiting};
use tw_sandbox::{End, Sandbox};

const SCRIPTS: u64 = 32;
const THREADS: usize = 8;
const ALLOWED: [&str; 2] = ["fake.make_thing", "fake.slow"];
const SIGNALS: [&str; 3] = ["a", "b", "c"];

/// Splitmix64.
struct Random(u64);

impl Random {
    fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % end
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[usize::try_from(self.below(from.len() as u64)).unwrap()]
    }

    /// One call or wait. Every write has a number of its own.
    fn effect(&mut self, number: &mut u32) -> String {
        *number += 10;
        let n = *number;
        match self.below(9) {
            0 => format!(r#"tw.read("fake", "mem://{n}")"#),
            1 => format!(r#"tw.call("fake.make_thing", {{ n: {n} }})"#),
            2 => format!(r#"tw.call("fake.make_thing", {{ n: {n} }}, {{ step: "w{n}" }})"#),
            3 => format!(r#"tw.call("fake.slow", {{ n: {n} }})"#),
            4 => format!(r#"tw.call("gone.pay", {{ n: {n} }}).catch(() => 0)"#),
            5 | 6 => format!("tw.sleep({})", self.pick(&[1, 40, 90, 200])),
            7 => {
                let (name, ms) = (self.pick(&SIGNALS), self.pick(&[30, 150]));
                format!(r#"tw.signal("{name}", {{ timeoutMs: {ms} }})"#)
            }
            _ => format!(r#"tw.signal("{}")"#, self.pick(&SIGNALS)),
        }
    }

    /// One effect, or two in a row.
    fn racer(&mut self, number: &mut u32) -> String {
        let first = self.effect(number);
        if self.below(3) > 0 {
            return first;
        }
        let second = self.effect(number);
        format!("(async () => {{ await {first}; await {second}; }})()")
    }

    /// Something whose winner decides what is written next.
    fn block(&mut self, number: &mut u32) -> String {
        *number += 10;
        let n = *number;
        let racers: Vec<String> = (0..2 + self.below(2))
            .map(|index| format!("{}.then(() => {index})", self.racer(number)))
            .collect();
        let racers = racers.join(", ");
        let next = if self.below(2) == 0 {
            format!(r#"await tw.call("fake.make_thing", {{ n: {n} + w }});"#)
        } else {
            let on = self.below(2);
            format!(r#"if (w === {on}) await tw.call("fake.make_thing", {{ n: {n} }});"#)
        };
        format!(
            "{{ const ps = [{racers}]; pending.push(...ps); const w = await Promise.race(ps); {next} }}"
        )
    }

    /// Stops once at the start, so that signals can be there before anything else is.
    fn script(&mut self) -> String {
        let mut number = 0;
        let mut script = "const pending = [];\nawait tw.sleep(1);\n".to_owned();
        for _ in 0..3 {
            writeln!(script, "{}", self.block(&mut number)).unwrap();
        }
        if self.below(2) == 0 {
            script.push_str("await Promise.allSettled(pending);\n");
        }
        script + "return 1;"
    }
}

struct Case<'a> {
    sandbox: &'a Sandbox,
    gateway: &'a Gateway,
    fx: &'a Fixture,
    random: Random,
}

impl Case<'_> {
    fn writes(&self) -> Vec<String> {
        let mut writes = self.fx.call_log();
        writes.retain(|line| !line.starts_with("read "));
        writes
    }

    /// Goes on with `run` until it ended or waits for a signal nobody sends. Now and then it
    /// is sent one, and a write is approved; returns the approved ones as the upstream logs
    /// them.
    async fn finish(&mut self, run: &RunId, mut end: End, signals: u64) -> Vec<String> {
        let mut approved = Vec::new();
        for _ in 0..40 {
            let End::Suspended(waiting) = end else {
                return approved;
            };
            for name in SIGNALS {
                if self.random.below(100) < signals {
                    let name = SignalName::parse(name).unwrap();
                    self.gateway.signal(run, &name, &json!(1), None).unwrap();
                }
            }
            if let Waiting::Approval(call) = &waiting {
                if self.random.below(2) == 0 {
                    return approved;
                }
                let pending = self.gateway.pending_approval(run, call).unwrap();
                let request = pending.request();
                let target = request.target.to_string();
                let tool = target.strip_prefix("fake.").unwrap();
                approved.push(format!(r#"{tool} {{"n": {}}}"#, request.args["n"]));
                approve(self.gateway, run, call.as_str());
            } else {
                while !self.gateway.due_runs().unwrap().contains(run) {
                    if matches!(&waiting, Waiting::Signal { wake_at: None, .. }) {
                        return approved;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            end = self.sandbox.resume(self.gateway, run).await.unwrap().end;
        }
        panic!("{run} goes on and on");
    }

    /// Forks `parent` at `at`. `None` when it cannot be forked there. Panics when it sends a
    /// write that is not among `sent`, those of the runs above, and that nobody approved.
    async fn fork(
        &mut self,
        parent: &RunId,
        at: &str,
        dry_run: bool,
        sent: &[String],
        script: &str,
    ) -> Option<(RunId, Vec<String>)> {
        let before = self.writes().len();
        let rest = self
            .random
            .pick(&[Choice::Keep, Choice::Keep, Choice::Rerun]);
        let request = ForkRequest {
            parent,
            at,
            keep: &[],
            rerun: &[],
            rest: Some(rest),
            source: None,
            dry_run,
        };
        let fork = self.sandbox.fork(self.gateway, &request).await.ok()?;
        let signals = self.random.pick(&[0, 40, 90]);
        let approved = self.finish(&fork.run, fork.end, signals).await;
        let new = self.writes().split_off(before);
        let mut may = approved;
        if !dry_run && rest == Choice::Rerun {
            may.extend_from_slice(sent);
        }
        for line in &new {
            let at_line = may.iter().position(|allowed| allowed == line);
            let Some(at_line) = at_line else {
                panic!(
                    "a fork at {at} ({rest:?}, dry {dry_run}) sent {line} on its own\n{script}\nparent {:?}\nfork {:?}",
                    events(self.gateway, parent),
                    events(self.gateway, &fork.run),
                );
            };
            may.swap_remove(at_line);
        }
        Some((fork.run, new))
    }
}

/// The ids of the calls `run` made.
fn calls(gateway: &Gateway, run: &RunId) -> Vec<String> {
    let mut calls: Vec<String> = Vec::new();
    for event in events(gateway, run) {
        let Some((kind, id)) = event.split_once(' ') else {
            continue;
        };
        if matches!(kind, "completed" | "reused" | "denied") && !calls.iter().any(|c| c == id) {
            calls.push(id.to_owned());
        }
    }
    calls
}

/// Returns how many forks it made.
async fn check(sandbox: &Sandbox, seed: u64) -> u32 {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.12)], &ALLOWED);
    let mut case = Case {
        sandbox,
        gateway: &gateway,
        fx: &fx,
        random: Random(seed),
    };
    let script = case.random.script();
    let parent = sandbox.execute(&gateway, &script).await.unwrap();
    case.finish(&parent.run, parent.end, 60).await;
    let sent = case.writes();
    let mut forks = 0;
    for at in calls(&gateway, &parent.run) {
        let dry = case.fork(&parent.run, &at, true, &sent, &script).await;
        let live = case.fork(&parent.run, &at, false, &sent, &script).await;
        forks += u32::from(dry.is_some());
        let Some((one, new)) = live else {
            continue;
        };
        let above = [sent.clone(), new].concat();
        let cuts = calls(&gateway, &one);
        forks += 1;
        if cuts.is_empty() {
            continue;
        }
        let at = cuts[usize::try_from(case.random.below(cuts.len() as u64)).unwrap()].clone();
        let two = case.fork(&one, &at, false, &above, &script).await;
        forks += u32::from(two.is_some());
    }
    forks
}

#[test]
fn a_fork_of_an_unedited_script_sends_no_write_of_its_own_unasked() {
    let next = AtomicU64::new(0);
    let forks: u32 = std::thread::scope(|scope| {
        let work = || {
            let sandbox = common::sandbox();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let mut forks = 0;
            loop {
                let seed = next.fetch_add(1, Ordering::Relaxed);
                if seed >= SCRIPTS {
                    return forks;
                }
                forks += runtime.block_on(check(&sandbox, seed));
            }
        };
        let threads: Vec<_> = (0..THREADS).map(|_| scope.spawn(work)).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert!(forks > 200, "only {forks} forks were made");
}
