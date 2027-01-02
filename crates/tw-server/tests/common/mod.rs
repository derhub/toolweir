#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tw_model::{Body, EffectEvent, Outcome, RunId};
use tw_secrets::{FileKeyStore, SecretsFile, Vault};
use tw_store::Store;

/// The question every approval ends with.
pub const APPROVE: &str = "Approve? [y/N]: ";

const FAKE_MCP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py");

/// A private `TW_HOME` with one upstream named `fake`.
pub struct Home {
    dir: tempfile::TempDir,
    pub call_log: PathBuf,
    /// Overrides the per-home key store, so several homes can share one "keychain".
    shared_keystore: Option<PathBuf>,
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
        Self {
            dir,
            call_log,
            shared_keystore: None,
        }
    }

    /// `fake` runs `command`, which need not exist.
    pub fn command(command: &str, extra: &str) -> Self {
        Self::servers(&format!(
            "[servers.fake]\ntransport = \"stdio\"\ncommand = {command:?}\n{extra}"
        ))
    }

    /// `servers` is the whole `servers.toml`.
    pub fn servers(servers: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let call_log = dir.path().join("call.log");
        std::fs::write(dir.path().join("servers.toml"), servers).unwrap();
        Self {
            dir,
            call_log,
            shared_keystore: None,
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// How `toolweir` starts a command it tells the user to run in this home.
    pub fn toolweir(&self) -> String {
        let dir = self.dir.path().canonicalize().unwrap();
        format!("toolweir --home '{}'", dir.display())
    }

    /// The test build of `toolweir` keeps its keychain entries here, never in the OS keychain.
    pub fn keystore(&self) -> PathBuf {
        self.shared_keystore
            .clone()
            .unwrap_or_else(|| self.dir.path().join("keystore"))
    }

    /// This home keeps its keychain entries in `dir`, as homes of one user share the OS
    /// keychain.
    pub fn sharing_keystore(mut self, dir: PathBuf) -> Self {
        self.shared_keystore = Some(dir);
        self
    }

    /// The store, opened with the master key `toolweir` created in [`Self::keystore`].
    pub fn store(&self) -> Store {
        let vault = Vault::new(
            Box::new(FileKeyStore::new(self.keystore())),
            self.dir.path().join("keys.lock"),
            SecretsFile::default(),
        );
        let unkeyed = Store::prepare(&self.dir.path().join("tw.db")).unwrap();
        let master = vault.master_key(unkeyed.store_id(), false).unwrap();
        let digest = vault
            .digest_key(
                unkeyed.store_id(),
                &self.dir.path().join("digest.key"),
                unkeyed.digest_check(),
                false,
            )
            .unwrap();
        unkeyed.unlock(&master, &digest).unwrap()
    }

    /// Runs `toolweir` with `input` on stdin.
    pub fn tw_with_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command_for(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Runs `toolweir` with a terminal on stdin where the user types `answer` once asked to approve.
    #[cfg(unix)]
    pub fn tw_on_terminal(&self, args: &[&str], answer: &str) -> Output {
        self.tw_typing(args, "", &[(APPROVE, answer)])
    }

    /// Runs `toolweir` with a terminal on stdin that holds `ahead` from the start. Each text of
    /// `answers` is typed once its prompt is on stderr; one whose prompt never shows is not typed.
    #[cfg(unix)]
    pub fn tw_typing(&self, args: &[&str], ahead: &str, answers: &[(&str, &str)]) -> Output {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::ptr::null_mut;
        let (mut user, mut terminal) = (-1, -1);
        // SAFETY: openpty fills in the two descriptors; the null pointers ask for defaults.
        let opened =
            unsafe { libc::openpty(&mut user, &mut terminal, null_mut(), null_mut(), null_mut()) };
        assert_eq!(opened, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: openpty opened both and nothing else owns them.
        let (user, terminal) =
            unsafe { (OwnedFd::from_raw_fd(user), OwnedFd::from_raw_fd(terminal)) };
        let mut user = std::fs::File::from(user);
        user.write_all(ahead.as_bytes()).unwrap();
        let mut child = self
            .command_for(args)
            .stdin(terminal)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut shown = Vec::new();
        let mut pipe = child.stderr.take().unwrap();
        for (prompt, answer) in answers {
            let from = shown.len();
            while !shown[from..].ends_with(prompt.as_bytes()) {
                let mut byte = [0];
                if pipe.read(&mut byte).unwrap() == 0 {
                    break;
                }
                shown.push(byte[0]);
            }
            if shown[from..].ends_with(prompt.as_bytes()) {
                user.write_all(answer.as_bytes()).unwrap();
            }
        }
        pipe.read_to_end(&mut shown).unwrap();
        let mut output = child.wait_with_output().unwrap();
        output.stderr = shown;
        output
    }

    pub fn command_for(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_toolweir"));
        cmd.args(args)
            .env("TW_HOME", self.dir.path())
            .env("TW_INSECURE_FILE_KEYSTORE", self.keystore())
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

    /// Allows or denies `fake.<tool>` in `policy.toml`, replacing what was there.
    pub fn decide(&self, rules: &[(&str, &str)]) {
        let schema_of = |tool| {
            tw_model::SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}))
        };
        let policy: String = rules
            .iter()
            .map(|(tool, decision)| {
                format!(
                    "[server.fake.tool.{tool}]\nclass = \"write\"\ndecision = \"{decision}\"\nschema = \"{}\"\n",
                    schema_of(tool)
                )
            })
            .collect();
        std::fs::write(self.dir.path().join("policy.toml"), policy).unwrap();
    }

    /// `policy.toml` that sends `keyed_write` without asking and resends it by its key.
    pub fn allow_keyed_write(&self) {
        self.decide(&[("keyed_write", "allow")]);
        self.resend_by_key("keyed_write");
    }

    /// Declares an upstream key for `fake.<tool>`, which [`Self::decide`] has put in
    /// `policy.toml`.
    pub fn resend_by_key(&self, tool: &str) {
        let path = self.dir.path().join("policy.toml");
        let policy = std::fs::read_to_string(&path).unwrap();
        let entry = format!("[server.fake.tool.{tool}]\n");
        assert!(policy.contains(&entry), "{policy}");
        let keyed = format!("{entry}upstream_key = {{ arg = \"/key\", window_hours = 24 }}\n");
        std::fs::write(&path, policy.replace(&entry, &keyed)).unwrap();
    }

    /// Which `undo_thing` calls fail, as lines of the fixture's UNDO file.
    pub fn undo_fails(&self, how: &str) {
        std::fs::write(self.dir.path().join("undo"), how).unwrap();
    }

    /// Adds `fake.<tool>` to `policy.toml` as a read that needs approval.
    pub fn ask_before_read(&self, tool: &str) {
        let path = self.dir.path().join("policy.toml");
        let schema =
            tw_model::SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
        let entry = format!(
            "[server.fake.tool.{tool}]\nclass = \"read\"\ndecision = \"approve\"\nschema = \"{schema}\"\n"
        );
        let policy = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, policy + &entry).unwrap();
    }

    /// `toolweir mcp <args>` with piped stdio.
    pub fn mcp(&self, args: &[&str], env: &[(&str, &str)]) -> Mcp {
        self.mcp_writing_to(Stdio::piped(), args, env)
    }

    /// [`Self::mcp`] whose stderr has no reader, so every write to it fails.
    pub fn mcp_unread(&self, args: &[&str]) -> Mcp {
        let (_, unread) = std::io::pipe().unwrap();
        self.mcp_writing_to(unread.into(), args, &[])
    }

    fn mcp_writing_to(&self, stderr: Stdio, args: &[&str], env: &[(&str, &str)]) -> Mcp {
        let mut command = self.command_for(&[&["mcp"], args].concat());
        command
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr);
        Mcp::spawn(command)
    }

    /// `tw <args>` with piped stdio and at most `limit` open file descriptors.
    #[cfg(unix)]
    pub fn tw_with_descriptors(&self, limit: u32, args: &[&str]) -> Mcp {
        let tw = self.command_for(args);
        let mut command = Command::new("sh");
        command
            .args(["-c", &format!("ulimit -n {limit}; exec \"$0\" \"$@\"")])
            .arg(tw.get_program())
            .args(tw.get_args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (name, value) in tw.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        Mcp::spawn(command)
    }

    pub fn call_log(&self) -> Vec<String> {
        std::fs::read_to_string(&self.call_log)
            .unwrap_or_default()
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    }

    /// Makes everything that has a time in retention `days` older.
    pub fn age(&self, days: i64) {
        let db = rusqlite::Connection::open(self.dir.path().join("tw.db")).unwrap();
        db.execute_batch(&format!(
            "UPDATE runs SET ended_at = ended_at - {days} * 86400000;
             UPDATE calls SET at = at - {days} * 86400000;
             UPDATE effects SET at = at - {days} * 86400000;"
        ))
        .unwrap();
    }

    /// The id of the only run `toolweir runs list` shows.
    pub fn only_run(&self) -> String {
        let list = stdout(&self.tw(&["runs", "list"]));
        let runs: Vec<&str> = list.lines().collect();
        assert_eq!(runs.len(), 1, "runs list: {list}");
        runs[0].split(' ').next().unwrap().to_owned()
    }

    /// Each call line of `toolweir runs show <run>` without its `call=<id> ` prefix.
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
        let store = self.store();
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

/// A `toolweir mcp` process, killed on drop.
pub struct Mcp {
    pub child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    last_id: u32,
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Mcp {
    pub fn spawn(mut command: Command) -> Self {
        let mut child = command.spawn().unwrap();
        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
            last_id: 0,
        }
    }

    pub fn initialize(mut self) -> Self {
        self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0" },
            }),
        )
        .unwrap();
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        self
    }

    fn send(&mut self, message: &Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    /// The response to one request, `None` when the process ended without one.
    pub fn request(&mut self, method: &str, params: Value) -> Option<Value> {
        self.last_id += 1;
        let id = self.last_id;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let mut line = String::new();
            if self.stdout.read_line(&mut line).unwrap() == 0 {
                return None;
            }
            let message: Value = serde_json::from_str(&line).unwrap();
            if message["id"] == id {
                return Some(message);
            }
        }
    }

    /// The text of a tool's answer, `None` when the process died first.
    pub fn call(&mut self, tool: &str, args: Value) -> Option<String> {
        let response = self.request("tools/call", json!({ "name": tool, "arguments": args }))?;
        let text = &response["result"]["content"][0]["text"];
        Some(
            text.as_str()
                .unwrap_or_else(|| panic!("{response}"))
                .to_owned(),
        )
    }

    pub fn execute(&mut self, code: &str) -> Value {
        let text = self.call("execute", json!({ "code": code })).unwrap();
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("{text}"))
    }

    /// Closes stdin and waits; returns what is left on stderr.
    pub fn finish(mut self) -> String {
        self.stdin = None;
        let mut text = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut text).unwrap();
        self.child.wait().unwrap();
        text
    }
}

/// Polls `done` for up to 20 seconds.
pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(100));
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

/// The address in the line a `toolweir mcp --http` server prints once it listens.
pub fn http_address(line: &str) -> String {
    line.trim()
        .strip_prefix("toolweir: serving MCP at http://")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .unwrap_or_else(|| panic!("{line}"))
        .to_owned()
}

/// Status code and body of a GET.
pub fn get(addr: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    format!("{} {body}", head.split(' ').nth(1).unwrap())
}

/// Status code of a POST of `initialize`.
pub fn post(addr: &str, host: &str, token: Option<&str>) -> String {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" },
        },
    })
    .to_string();
    let auth = token.map_or_else(String::new, |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\n{auth}Connection: close\r\n\
         Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut head = [0; 12];
    stream.read_exact(&mut head).unwrap();
    String::from_utf8_lossy(&head[9..]).into_owned()
}
