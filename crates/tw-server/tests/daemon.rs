//! `toolweir daemon`: one HTTP server in the background, found again by its record.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output, Stdio};

use common::*;
use serde_json::{Value, json};

/// Stops the daemon of its home when a test ends, however it ends.
struct Daemon<'a>(&'a Home);

impl<'a> Daemon<'a> {
    fn start(home: &'a Home) -> (Self, String) {
        let addr = free_address();
        let started = Self(home);
        let out = home.tw(&["daemon", "start", "--addr", &addr]);
        assert!(out.status.success(), "{}", stderr(&out));
        (started, addr)
    }

    fn record(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.0.path().join("daemon.json")).unwrap()).unwrap()
    }

    fn pid(&self) -> String {
        self.record()["pid"].to_string()
    }

    fn set_record(&self, record: &Value) {
        std::fs::write(self.0.path().join("daemon.json"), record.to_string()).unwrap();
    }
}

impl Drop for Daemon<'_> {
    fn drop(&mut self) {
        let _ = self.0.command_for(&["daemon", "stop"]).output();
    }
}

fn free_address() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn has_record(home: &Home) -> bool {
    home.path().join("daemon.json").exists()
}

fn command_line(pid: &str) -> String {
    let ps = Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", pid])
        .output()
        .unwrap();
    stdout(&ps)
}

fn shown(out: &Output) -> (String, String, Option<i32>) {
    (stdout(out), stderr(out), out.status.code())
}

#[test]
fn daemon_token_via_env_and_stop_identity() {
    let home = Home::servers("");
    let (daemon, addr) = Daemon::start(&home);
    let record = daemon.record();
    let (pid, token) = (daemon.pid(), record["token"].as_str().unwrap());

    assert_eq!(token.len(), 64);
    let line = command_line(&pid);
    assert!(line.contains(" --daemon-id "), "{line}");
    assert!(!line.contains(token), "{line}");
    assert_eq!(
        [None, Some("wrong"), Some(token)].map(|auth| post(&addr, &addr, auth)),
        ["401", "401", "200"]
    );
    let mode = |name: &str| {
        let file = std::fs::metadata(home.path().join(name)).unwrap();
        file.permissions().mode() & 0o777
    };
    assert_eq!([mode("daemon.json"), mode("daemon.log")], [0o600; 2]);

    let mut bystander = Command::new("sleep").arg("60").spawn().unwrap();
    let mut reused = record.clone();
    reused["pid"] = json!(bystander.id());
    daemon.set_record(&reused);
    let mistaken = home.tw(&["daemon", "stop"]);
    let bystander_lives = bystander.try_wait().unwrap().is_none();
    bystander.kill().unwrap();
    bystander.wait().unwrap();

    assert_eq!(
        (shown(&mistaken), bystander_lives, has_record(&home)),
        (
            ("no daemon is running\n".to_owned(), String::new(), Some(0)),
            true,
            false
        )
    );

    daemon.set_record(&record);
    let stopped = home.tw(&["daemon", "stop"]);

    assert_eq!(
        shown(&stopped),
        (
            format!("stopped daemon pid={pid}\n"),
            String::new(),
            Some(0)
        )
    );
    assert!(!command_line(&pid).contains("--daemon-id"));
    assert!(!has_record(&home));
}

#[test]
fn status_and_a_second_start_find_the_running_daemon() {
    let home = Home::servers("");
    let before = home.tw(&["daemon", "status"]);
    let (daemon, addr) = Daemon::start(&home);
    let pid = daemon.pid();
    let id = daemon.record()["id"].as_str().unwrap().to_owned();
    let line = format!("daemon pid={pid} url=http://{addr}/mcp\n");

    let again = home.tw(&["daemon", "start"]);
    let elsewhere = home.tw(&["daemon", "start", "--addr", &free_address()]);
    let status = home.tw(&["daemon", "status"]);
    let status_json = home.tw(&["daemon", "status", "--json"]);

    assert_eq!(
        shown(&before),
        ("no daemon is running\n".to_owned(), String::new(), Some(1))
    );
    assert_eq!(shown(&again), (line.clone(), String::new(), Some(0)));
    assert_eq!(
        shown(&elsewhere),
        (
            String::new(),
            format!(
                "toolweir: a daemon already runs at {addr}; stop it first with toolweir daemon stop\n"
            ),
            Some(1)
        )
    );
    assert_eq!(shown(&status), (line, String::new(), Some(0)));
    assert_eq!(
        serde_json::from_str::<Value>(&stdout(&status_json)).unwrap(),
        json!({"running": true, "ready": true, "pid": pid.parse::<u32>().unwrap(), "url": format!("http://{addr}/mcp")})
    );
    assert_eq!(
        [get(&addr, "/healthz"), get(&addr, "/other")],
        [
            format!("200 {}", json!({"daemon": id, "status": "ok"})),
            "404 not found".to_owned()
        ]
    );
}

#[test]
fn a_daemon_that_cannot_listen_leaves_no_record() {
    let home = Home::servers("");
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();

    let busy = home.tw(&["daemon", "start", "--addr", &addr]);
    let open = home.tw(&["daemon", "start", "--addr", "0.0.0.0:1"]);

    let busy = shown(&busy);
    assert!(
        busy.1.starts_with(&format!(
            "toolweir: the daemon ended at once: toolweir: cannot listen on {addr}: "
        )),
        "{busy:?}"
    );
    assert_eq!((busy.0, busy.2), (String::new(), Some(1)));
    assert_eq!(
        shown(&open),
        (
            String::new(),
            "toolweir: a daemon listens on a loopback address only, not on 0.0.0.0\n".to_owned(),
            Some(1)
        )
    );
    assert!(!has_record(&home));
}

fn attach(home: &Home) -> Mcp {
    let mut command = home.command_for(&["daemon", "attach"]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Mcp::spawn(command).initialize()
}

#[test]
fn attach_passes_calls_on_and_outlives_a_restart_of_the_daemon() {
    let home = Home::fake("");
    let without = home.tw(&["daemon", "attach"]);
    let (first, _) = Daemon::start(&home);
    let mut client = attach(&home);

    let tools = client.request("tools/list", json!({})).unwrap();
    let names: Vec<_> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].clone())
        .collect();
    let found = client
        .call("search", json!({"query": "read_thing"}))
        .unwrap();
    let run = client.execute("return 1 + 1");
    let refused = client.request("tools/call", json!({"name": "nope", "arguments": {}}));
    drop(first);
    let down = client.call("execute", json!({"code": "return 1"})).unwrap();
    let (_second, _) = Daemon::start(&home);
    let after = client.execute("return 3");

    assert_eq!(
        shown(&without),
        (
            String::new(),
            "toolweir: no daemon is running; start one with toolweir daemon start\n".to_owned(),
            Some(1)
        )
    );
    assert_eq!(names, ["search", "execute"]);
    assert!(found.contains("read_thing"), "{found}");
    assert_eq!(
        [&run, &after].map(|run| (run["status"].clone(), run["result"].clone())),
        [
            (json!("completed"), json!(2)),
            (json!("completed"), json!(3))
        ]
    );
    assert_eq!(
        refused.unwrap()["error"]["message"],
        "unknown tool \"nope\"; there are search and execute"
    );
    assert_eq!(
        down,
        "nothing was run: no daemon is running; start one with toolweir daemon start"
    );
}

#[test]
fn a_run_whose_answer_is_lost_is_not_to_be_executed_again() {
    let home = Home::fake("");
    home.decide(&[("slow", "allow")]);
    let (daemon, _) = Daemon::start(&home);
    let pid = daemon.pid();
    let mut client = attach(&home);

    let answer = std::thread::scope(|scope| {
        let call = scope.spawn(|| {
            client.call(
                "execute",
                json!({"code": "return await tw.call('fake.slow', {})"}),
            )
        });
        wait_until("the call is under way", || !home.call_log().is_empty());
        let killed = Command::new("kill").args(["-KILL", &pid]).status();
        assert!(killed.unwrap().success());
        call.join().unwrap()
    });

    assert_eq!(
        answer.unwrap(),
        "the answer of the daemon was lost. Do not execute the script again: that would repeat the writes it sent. Ask the user to find the run with toolweir runs list and continue it with: toolweir resume <run>"
    );
}

/// The write that left its answer behind, sent again by the first server that starts.
const LOST_WRITE: &str = r#"{"on_repeat": "wait"}"#;
const STARTING: &str = "toolweir: the daemon is still starting: it first settles calls an earlier process left open. Calls are refused until then; see toolweir daemon status\n";

/// A home whose `fake` answers a repeated write only once [`open_gate`] was called.
fn gated_home(timeout_ms: u32) -> Home {
    let env = r#"APPLIED = "{dir}/applied", GATE = "{dir}/gate""#;
    let home = Home::fake_env(env, &format!("call_timeout_ms = {timeout_ms}\n"));
    home.allow_keyed_write();
    home
}

fn open_gate(home: &Home) {
    std::fs::write(home.path().join("gate"), "").unwrap();
}

/// Leaves a write with `args` unknown and returns its run.
fn lose_write(home: &Home, args: &str) -> String {
    let lost = home.tw(&["call", "fake.keyed_write", args]);
    assert_eq!(lost.status.code(), Some(3), "{}", stderr(&lost));
    field(&lost, "run")
}

/// Starts a daemon and gives it 300 ms to be ready.
fn start_briefly<'a>(home: &'a Home) -> (Daemon<'a>, String, Output) {
    let addr = free_address();
    let daemon = Daemon(home);
    let started = home.tw(&["daemon", "start", "--addr", &addr, "--wait-ms", "300"]);
    (daemon, addr, started)
}

fn is_ready(home: &Home) -> bool {
    let status = home.tw(&["daemon", "status", "--json"]);
    serde_json::from_slice::<Value>(&status.stdout).unwrap()["ready"] == true
}

#[test]
fn a_daemon_that_still_settles_a_write_is_left_running_and_refuses_calls() {
    let home = gated_home(20_000);
    let run = lose_write(&home, LOST_WRITE);

    let (daemon, addr, started) = start_briefly(&home);
    wait_until("the write is sent again", || home.call_log().len() == 2);
    let (pid, record) = (daemon.pid(), daemon.record());
    let status = home.tw(&["daemon", "status"]);
    let status_json = home.tw(&["daemon", "status", "--json"]);
    let again = home.tw(&["daemon", "start"]);
    let health = get(&addr, "/healthz");
    let answers = [None, record["token"].as_str()].map(|token| post(&addr, &addr, token));
    let mut client = attach(&home);
    let refused = client.call("execute", json!({"code": "return 1"})).unwrap();
    open_gate(&home);
    wait_until("the daemon is ready", || is_ready(&home));
    let served = client.execute("return 2");

    let url = format!("http://{addr}/mcp");
    let line = format!("daemon pid={pid} url={url} state=starting\n");
    assert_eq!(
        [&started, &again].map(shown),
        [(); 2].map(|()| (line.clone(), STARTING.to_owned(), Some(0)))
    );
    assert_eq!(shown(&status), (line, String::new(), Some(0)));
    assert_eq!(
        serde_json::from_str::<Value>(&stdout(&status_json)).unwrap(),
        json!({"running": true, "ready": false, "pid": pid.parse::<u32>().unwrap(), "url": url})
    );
    assert_eq!(
        health,
        format!(
            "200 {}",
            json!({"daemon": record["id"], "status": "starting"})
        )
    );
    assert_eq!(answers, ["401", "503"]);
    assert_eq!(
        refused,
        "nothing was run: the daemon is still starting: it first settles calls an earlier process left open. Try again in a moment"
    );
    assert_eq!(served["result"], json!(2), "{served}");
    assert_eq!(
        (home.calls(&run), home.call_log().len()),
        (
            vec![
                "target=fake.keyed_write class=write state=done resolved_by=upstream_key_retry"
                    .to_owned()
            ],
            2
        )
    );
}

#[test]
fn a_server_that_hangs_does_not_keep_the_daemon_from_starting() {
    let home = gated_home(1_500);
    let run = lose_write(&home, LOST_WRITE);

    let (_daemon, _, started) = start_briefly(&home);
    wait_until("the daemon is ready", || is_ready(&home));

    assert_eq!(started.status.code(), Some(0), "{}", stderr(&started));
    assert_eq!(
        (home.calls(&run), home.call_log().len()),
        (
            vec!["target=fake.keyed_write class=write state=unknown cause=timeout".to_owned()],
            2
        )
    );
}

#[test]
fn stop_waits_for_the_write_a_starting_daemon_sent_and_sends_no_other() {
    let home = gated_home(20_000);
    let runs = [1, 2].map(|n| lose_write(&home, &format!(r#"{{"on_repeat": "wait", "n": {n}}}"#)));

    let (daemon, _, _started) = start_briefly(&home);
    wait_until("a write is sent again", || home.call_log().len() == 3);
    let pid = daemon.pid();
    let mut stop = home.command_for(&["daemon", "stop"]);
    let stopping = stop.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let log = home.path().join("daemon.log");
    wait_until("the daemon is told to stop", || {
        std::fs::read_to_string(&log).unwrap().contains("stopping")
    });
    let runs_on = command_line(&pid).contains("--daemon-id");
    open_gate(&home);
    let stopped = stopping.unwrap().wait_with_output().unwrap();

    assert!(runs_on);
    assert_eq!(
        shown(&stopped),
        (
            format!("stopped daemon pid={pid}\n"),
            String::new(),
            Some(0)
        )
    );
    let left = home.store().unknown_writes().unwrap();
    assert_eq!((left.len(), home.call_log().len()), (1, 3));
    assert!(runs.contains(&left[0].0.to_string()));
}

#[test]
fn a_damaged_record_is_reported_with_what_to_do() {
    let home = Home::servers("");
    let path = home.path().join("daemon.json");
    std::fs::write(&path, "{").unwrap();

    let status = home.tw(&["daemon", "status"]);

    let path = path.display();
    let told = stderr(&status);
    assert!(
        told.starts_with(&format!(
            "toolweir: {path} is not a daemon record. If a process with --daemon-id in its command line still runs, end it with kill; then delete the file: "
        )),
        "{told}"
    );
}
