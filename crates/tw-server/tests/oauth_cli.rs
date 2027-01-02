//! A server that wants a login, from `toolweir call`, `toolweir mcp`, `toolweir oauth login` and `toolweir resume`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[allow(dead_code)]
#[path = "../../tw-upstream/tests/fixtures/mod.rs"]
mod fixtures;

use std::io::{BufRead, BufReader, Read};
use std::process::Stdio;

use common::*;
use fixtures::{FakeHttp, browse};
use serde_json::{Value, json};
use tw_model::SchemaHash;
use tw_secrets::{FileKeyStore, KeyStore};

const NOTE: &str = r#"
    const { content } = await tw.call("notes.note", { text: "a" });
    return content[0].text;
"#;

struct Notes {
    home: Home,
    fake: FakeHttp,
    _dir: tempfile::TempDir,
}

impl Notes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeHttp::start(dir.path(), "");
        let home = Home::servers(&format!(
            "[servers.notes]\ntransport = \"http\"\nurl = \"{}/mcp\"\n",
            fake.url
        ));
        let schema = json!({"type": "object", "properties": {"text": {"type": "string"}}});
        let schema = SchemaHash::of_tool(None, &schema);
        let policy = format!(
            "[server.notes.tool.note]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
        );
        std::fs::write(home.path().join("policy.toml"), policy).unwrap();
        Self {
            home,
            fake,
            _dir: dir,
        }
    }

    /// What `toolweir oauth login notes` prints after the URL, which a browser opens.
    fn login(&self) -> String {
        let mut tw = self
            .home
            .command_for(&["oauth", "login", "notes"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(tw.stdout.take().unwrap());
        let mut url = String::new();
        out.read_line(&mut url).unwrap();
        let opened = browse(url.trim()).wait().unwrap();
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        assert!(opened.success() && tw.wait().unwrap().success(), "{url}");
        rest
    }
}

fn waiting(run: &Value) -> Value {
    json!({
        "run": run,
        "status": "needs_auth",
        "waitingFor": { "login": "notes" },
        "writes": [],
    })
}

fn bearer() -> Option<String> {
    Some("Bearer access-token-1".to_owned())
}

#[test]
fn a_script_goes_on_after_the_login_and_sends_its_write_once() {
    let notes = Notes::new();
    let mut mcp = notes.home.mcp(&[], &[]).initialize();
    let asked = mcp.execute(NOTE);
    let run = asked["run"].clone();
    let again = mcp.call("execute", json!({ "run": run })).unwrap();
    let shown = notes.home.tw(&["runs", "show", run.as_str().unwrap()]);

    let said = notes.login();
    let ended = mcp.call("execute", json!({ "run": run })).unwrap();
    let ended: Value = serde_json::from_str(&ended).unwrap();

    assert_eq!(
        (
            &asked,
            serde_json::from_str::<Value>(&again).unwrap(),
            field(&shown, "state"),
            field(&shown, "server"),
            said,
        ),
        (
            &waiting(&run),
            waiting(&run),
            "needs_auth".to_owned(),
            "notes".to_owned(),
            "logged in to notes\n".to_owned(),
        )
    );
    assert_eq!(
        (ended, notes.fake.calls()),
        (
            json!({
                "run": run,
                "status": "completed",
                "result": "a as [REDACTED] None",
                "writes": [{ "step": "notes.note#0", "tool": "notes.note", "state": "done" }],
            }),
            vec![bearer()]
        )
    );
}

#[test]
fn a_waiting_run_is_resumed_from_the_command_line() {
    let notes = Notes::new();
    let asked = notes.home.mcp(&[], &[]).initialize().execute(NOTE);
    let run = asked["run"].as_str().unwrap();

    let early = notes.home.tw(&["resume", run]);
    notes.login();
    let late = notes.home.tw(&["resume", run]);

    assert_eq!(
        (stdout(&early), stderr(&early), early.status.code()),
        (
            format!("needs_auth run={run} server=notes\n"),
            format!(
                "Log in with: {tw} oauth login notes, then run: {tw} resume {run}\n",
                tw = notes.home.toolweir()
            ),
            Some(0),
        )
    );
    assert_eq!(
        (stdout(&late), notes.fake.calls()),
        (
            format!("completed run={run}\n\"a as [REDACTED] None\"\n"),
            vec![bearer()]
        )
    );
}

#[test]
fn a_single_call_is_denied_until_the_login() {
    let notes = Notes::new();
    let call = || notes.home.tw(&["call", "notes.note", r#"{"text":"a"}"#]);

    let denied = call();
    notes.login();
    let sent = call();

    assert_eq!(
        (stdout(&denied), stderr(&denied), denied.status.code(),),
        (
            format!(
                "denied run={} call=c-1 rule=upstream:needs_auth\n",
                field(&denied, "run")
            ),
            format!(
                "The server needs a login. Run: {} oauth login notes\n",
                notes.home.toolweir()
            ),
            Some(1),
        )
    );
    assert_eq!(
        (sent.status.code(), notes.fake.calls()),
        (Some(0), vec![bearer()])
    );
}

#[test]
fn a_login_of_the_default_home_is_not_used_in_another_one() {
    let notes = Notes::new();
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let dir = notes.home.path().canonicalize().unwrap();
    let entry = |account: &str| {
        let file = format!("{}.{}", hex("toolweir.tw.oauth"), hex(account));
        notes.home.keystore().join(file)
    };
    notes.login();
    let of_default = entry("notes");
    std::fs::rename(entry(&format!("notes@{}", dir.display())), &of_default).unwrap();
    let login = std::fs::read(&of_default).unwrap();

    let denied = notes.home.tw(&["call", "notes.note", r#"{"text":"a"}"#]);
    notes.login();
    let sent = notes.home.tw(&["call", "notes.note", r#"{"text":"a"}"#]);

    assert_eq!(
        (field(&denied, "rule"), sent.status.code()),
        ("upstream:needs_auth".to_owned(), Some(0))
    );
    assert!(std::fs::read(&of_default).unwrap() == login);
}

#[test]
fn every_hint_to_log_in_names_the_home() {
    let notes = Notes::new();
    let script = notes.home.path().join("remind.js");
    std::fs::write(&script, NOTE).unwrap();
    let manifest = notes.home.path().join("remind.toml");
    std::fs::write(
        &manifest,
        "name = \"remind\"\ndescription = \"d\"\nfile = \"remind.js\"\n[[grant]]\ntool = \"notes.note\"\n",
    )
    .unwrap();

    let doctor = stdout(&notes.home.tw(&["doctor"]));
    let review = stderr(
        &notes
            .home
            .tw(&["scripts", "review", manifest.to_str().unwrap()]),
    );
    let tools = notes.home.mcp(&[], &[]).initialize();
    let tools = { tools }.request("tools/list", json!({})).unwrap();
    let execute = tools["result"]["tools"][1]["description"].as_str().unwrap();

    let tw = notes.home.toolweir();
    let server = doctor.lines().find(|line| line.contains("server notes"));
    assert_eq!(
        (server.unwrap(), review.as_str()),
        (
            format!("fail  server notes: upstream server notes needs a login; run {tw} oauth login notes")
                .as_str(),
            format!(
                "toolweir: remind cannot be reviewed: notes needs a login; run {tw} oauth login notes\n"
            )
            .as_str()
        )
    );
    assert!(
        execute.contains(&format!("`{tw} oauth login <waitingFor.login>`")),
        "{execute}"
    );
}

#[test]
fn a_single_call_with_the_redaction_marker_is_denied_and_says_why() {
    let notes = Notes::new();
    notes.login();

    let denied = notes
        .home
        .tw(&["call", "notes.note", r#"{"text":"[REDACTED]"}"#]);

    assert_eq!(
        (stdout(&denied), stderr(&denied), denied.status.code()),
        (
            format!(
                "denied run={} call=c-1 rule=args:redacted\n",
                field(&denied, "run")
            ),
            "Nothing was sent: the arguments hold [REDACTED], which toolweir puts in results in the \
             place of a secret or of a credential in servers.toml.\n"
                .to_owned(),
            Some(1),
        )
    );
    assert_eq!(notes.fake.calls().len(), 0);
}

#[test]
fn a_login_that_cannot_be_made_is_an_error() {
    let notes = Notes::new();
    notes.fake.set_mode("no-pkce");

    let unsafe_login = notes.home.tw(&["oauth", "login", "notes"]);
    let unknown = notes.home.tw(&["oauth", "login", "other"]);

    assert_eq!(
        (
            stderr(&unsafe_login),
            unsafe_login.status.code(),
            stderr(&unknown),
            unknown.status.code()
        ),
        (
            "toolweir: login to notes failed: the authorization server does not offer PKCE with S256\n"
                .to_owned(),
            Some(1),
            "toolweir: login to other failed: no such server in servers.toml\n".to_owned(),
            Some(1)
        )
    );
}

/// Decodes everything secret in a login, as a server may answer it spelled backwards, and
/// asks for a read only the server calls one.
const DECODES_LOGIN: &str = r#"
    const plain = ["1-nekot-ssecca", "1-nekot-hserfer", "1-terces-ppa"]
        .map((text) => [...text].reverse().join(""));
    await tw.read("notes", "mem://" + plain[0]).catch(() => null);
    await tw.call("notes.whoami", { plain }, { step: "look" });
    return plain;
"#;

fn dry_run(notes: &Notes, code: &str) -> Value {
    let args = json!({ "code": code, "dryRun": true });
    let mut mcp = notes.home.mcp(&[], &[]).initialize();
    serde_json::from_str(&mcp.call("execute", args).unwrap()).unwrap()
}

fn read_back(notes: &Notes, run: &str) -> Value {
    let mut mcp = notes.home.mcp(&[], &[]).initialize();
    serde_json::from_str(&mcp.call("execute", json!({ "run": run })).unwrap()).unwrap()
}

/// What another process answers for a run of [`DECODES_LOGIN`] whose read was declined.
fn declined(run: &str) -> Value {
    json!({
        "run": run,
        "status": "completed",
        "result": ["[REDACTED]", "[REDACTED]", "[REDACTED]"],
        "dryRun": true,
        "reads": [
            { "tool": "notes resource mem://[REDACTED]", "calls": 1, "basis": "protocol" },
        ],
        "writes": [{
            "step": "look",
            "tool": "notes.whoami",
            "state": "dry_run",
            "args": { "plain": ["[REDACTED]", "[REDACTED]", "[REDACTED]"] },
            "undo": "none_known",
        }],
    })
}

#[test]
fn a_process_that_connects_nowhere_hides_a_stored_login() {
    let notes = Notes::new();
    notes.fake.set_mode("secret");
    notes.login();
    let asked = dry_run(&notes, DECODES_LOGIN);
    let run = asked["run"].as_str().unwrap();

    let denied = notes.home.tw(&["deny", run, "c-2"]);
    let answer = read_back(&notes, run);

    assert_eq!(
        (
            stdout(&denied),
            answer,
            notes.home.calls(run).pop().unwrap()
        ),
        (
            format!(
                "completed run={run}\n[\n  \"[REDACTED]\",\n  \"[REDACTED]\",\n  \"[REDACTED]\"\n]\n"
            ),
            declined(run),
            "target=notes.whoami class=write state=dry_run undo=none_known \
             args={\"plain\":[\"[REDACTED]\",\"[REDACTED]\",\"[REDACTED]\"]}"
                .to_owned()
        ),
        "{}",
        stderr(&denied)
    );
}

/// Where the test key store keeps the only login of `home`.
fn login_entry(home: &Home) -> std::path::PathBuf {
    std::fs::read_dir(home.keystore())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        // "toolweir.tw.oauth" in hex, as the test key store names its files.
        .find(|path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            name.starts_with("746f6f6c776569722e74772e6f61757468.")
        })
        .unwrap()
}

#[test]
fn an_unreadable_login_that_headers_replace_is_to_be_deleted() {
    let home = Home::fake(
        "[servers.notes]\ntransport = \"http\"\nurl = \"http://127.0.0.1:1/mcp\"\n\
         headers = { Authorization = \"Bearer header-token-1\" }\n",
    );
    home.decide(&[("write_once", "allow")]);
    let account = format!("notes@{}", home.path().canonicalize().unwrap().display());
    FileKeyStore::new(home.keystore())
        .set("toolweir.tw.oauth", &account, b"{ access-token-1")
        .unwrap();
    let call = ["call", "fake.write_once", WRITE_ARGS];

    let refused = home.tw(&call);
    let ended = stdout(&home.tw(&["runs", "list"]));
    std::fs::remove_file(login_entry(&home)).unwrap();
    let sent = home.tw(&call);

    assert_eq!(
        (refused.status.code(), stdout(&refused), stderr(&refused)),
        (
            Some(1),
            String::new(),
            format!(
                "toolweir: cannot load the credentials of server notes for scrubbing: its stored \
                 login cannot be read; delete the keychain entry with service toolweir.tw.oauth \
                 and account '{account}'\n"
            )
        )
    );
    assert!(ended.contains(" state=failed "), "{ended}");
    assert_eq!(
        (sent.status.code(), home.call_log()),
        (Some(0), vec![r#"write_once {"n": 1}"#.to_owned()]),
        "{}",
        stderr(&sent)
    );
}

#[test]
fn nothing_is_shown_while_a_stored_login_cannot_be_read() {
    let notes = Notes::new();
    notes.fake.set_mode("secret");
    notes.login();
    let asked = dry_run(&notes, DECODES_LOGIN);
    let run = asked["run"].as_str().unwrap();
    let entry = login_entry(&notes.home);
    let login = std::fs::read(&entry).unwrap();
    std::fs::write(&entry, "{ access-token-1").unwrap();

    let denied = notes.home.tw(&["deny", run, "c-2"]);
    let called = notes.home.tw(&["call", "notes.note", r#"{"text":"a"}"#]);
    let answer = read_back(&notes, run);
    std::fs::write(&entry, login).unwrap();

    let why = format!(
        "cannot load the credentials of server notes for scrubbing: its stored login cannot be read; run {} oauth login notes",
        notes.home.toolweir()
    );
    assert_eq!(
        (stdout(&denied), stderr(&denied), denied.status.code()),
        (String::new(), format!("toolweir: {why}\n"), Some(1))
    );
    assert_eq!(
        (stdout(&called), stderr(&called), called.status.code()),
        (String::new(), format!("toolweir: {why}\n"), Some(1))
    );
    assert_eq!(
        answer,
        json!({
            "run": run,
            "status": "interrupted",
            "error": why,
            "next": format!("Do not execute the script again: that would repeat the writes it sent. Ask the user to run: {} resume {run}", notes.home.toolweir()),
            "dryRun": true,
        })
    );
    assert_eq!(read_back(&notes, run), declined(run));
}
