#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tw_model::{Body, EffectEvent, Outcome, RunId};
use tw_store::Store;

const FAKE_MCP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py");

/// A private `TW_HOME` with one upstream named `fake`.
pub struct Home {
    dir: tempfile::TempDir,
    pub call_log: PathBuf,
}

impl Home {
    /// `fake` runs the python fixture; `extra` adds `servers.toml` keys.
    pub fn fake(extra: &str) -> Self {
        Self::fake_env("", extra)
    }

    /// [`Self::fake`] with `env` (`KEY = "value", ...`) added to the server's env.
    pub fn fake_env(env: &str, extra: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let call_log = dir.path().join("call.log");
        let env = env.replace("{dir}", dir.path().to_str().unwrap());
        let servers = format!(
            "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\n\
             env = {{ CALL_LOG = {:?}, SLOW_SECONDS = \"2\"{}{env} }}\n{extra}",
            FAKE_MCP,
            call_log.to_str().unwrap(),
            if env.is_empty() { "" } else { ", " }
        );
        std::fs::write(dir.path().join("servers.toml"), servers).unwrap();
        Self { dir, call_log }
    }

    /// `fake` runs `command`, which need not exist.
    pub fn command(command: &str, extra: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let call_log = dir.path().join("call.log");
        let servers =
            format!("[servers.fake]\ntransport = \"stdio\"\ncommand = {command:?}\n{extra}");
        std::fs::write(dir.path().join("servers.toml"), servers).unwrap();
        Self { dir, call_log }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn command_for(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tw"));
        cmd.args(args)
            .env("TW_HOME", self.dir.path())
            .env_remove("TW_FAILPOINT")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null());
        cmd
    }

    pub fn tw(&self, args: &[&str]) -> Output {
        self.command_for(args).output().unwrap()
    }

    pub fn tw_failing_at(&self, failpoint: &str, args: &[&str]) -> Output {
        self.command_for(args)
            .env("TW_FAILPOINT", failpoint)
            .output()
            .unwrap()
    }

    pub fn call_log(&self) -> Vec<String> {
        std::fs::read_to_string(&self.call_log)
            .unwrap_or_default()
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    }

    /// The id of the only run `tw runs list` shows.
    pub fn only_run(&self) -> String {
        let list = stdout(&self.tw(&["runs", "list"]));
        let runs: Vec<&str> = list.lines().collect();
        assert_eq!(runs.len(), 1, "runs list: {list}");
        runs[0].split(' ').next().unwrap().to_owned()
    }

    /// Each call line of `tw runs show <run>` without its `call=<id> ` prefix.
    pub fn calls(&self, run: &str) -> Vec<String> {
        let shown = self.tw(&["runs", "show", run]);
        assert!(shown.status.success(), "{}", stderr(&shown));
        stdout(&shown)
            .lines()
            .skip(1)
            .map(|line| line.split_once(' ').unwrap().1.to_owned())
            .collect()
    }

    /// `(Intended, Completed(NotSent))` event counts of `run`.
    pub fn intents_and_not_sent(&self, run: &str) -> (usize, usize) {
        let store = Store::open(&self.dir.path().join("tw.db")).unwrap();
        let events = store.read_run(&RunId::parse(run).unwrap()).unwrap();
        let count = |want: fn(&EffectEvent) -> bool| {
            events
                .iter()
                .filter(|e| matches!(&e.body, Body::Effect(effect) if want(effect)))
                .count()
        };
        (
            count(|e| matches!(e, EffectEvent::Intended { .. })),
            count(|e| {
                matches!(
                    e,
                    EffectEvent::Completed {
                        outcome: Outcome::NotSent,
                        ..
                    }
                )
            }),
        )
    }
}

pub fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// The value of `key=` in the first stdout line.
pub fn field(out: &Output, key: &str) -> String {
    let text = stdout(out);
    let first = text.lines().next().unwrap_or_default();
    first
        .split(' ')
        .find_map(|token| {
            token
                .strip_prefix(&format!("{key}="))
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| panic!("no {key}= in {first:?}"))
}

pub const WRITE_ARGS: &str = r#"{"n":1}"#;
