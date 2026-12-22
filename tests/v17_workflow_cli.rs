use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

const ARGS: &str = r#"{"id":"order-1","n":21}"#;

/// A config dir with the active script `flow`, which journals one step and then
/// waits for the signal `approve`.
struct Cli {
    dir: TempDir,
}

impl Cli {
    fn new() -> Self {
        let cli = Self {
            dir: tempdir().expect("tempdir"),
        };
        fs::create_dir_all(cli.config_dir().join("scripts")).expect("scripts dir");
        fs::write(
            cli.config_dir().join("scripts/flow.toml"),
            "name = \"flow\"\ndescription = \"Double, then wait for approval\"\nrequires_mcp = []\n",
        )
        .expect("write manifest");
        fs::write(
            cli.config_dir().join("scripts/flow.js"),
            "async function run(args) {
                return await toolweir.workflow(args.id, async (ctx) => {
                    const doubled = await ctx.run('double', () => args.n * 2);
                    const approval = await ctx.waitForSignal('approve');
                    return { doubled, approval };
                });
            }\n",
        )
        .expect("write script");
        cli
    }

    fn config_dir(&self) -> PathBuf {
        self.dir.path().join("cfg")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_toolweir"));
        command
            .arg("--config-dir")
            .arg(self.config_dir())
            .arg("--data-dir")
            .arg(self.dir.path().join("data"))
            .args(args);
        command
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("spawn toolweir")
    }

    /// Stdout of a command that must succeed.
    fn ok(&self, args: &[&str]) -> String {
        stdout(self.output(args))
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.ok(args)).expect("json stdout")
    }

    /// Stderr of a command that must fail.
    fn err(&self, args: &[&str]) -> String {
        let out = self.output(args);
        assert!(!out.status.success(), "{args:?} succeeded");
        String::from_utf8(out.stderr).expect("utf8 stderr")
    }

    fn suspend(&self) -> Value {
        self.json(&["run", "flow", "--args", ARGS])
    }
}

fn stdout(out: Output) -> String {
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

/// The list rows without their trailing `updated_at_ms` column.
fn list_rows(listing: &str) -> Vec<String> {
    listing
        .lines()
        .map(|line| {
            let (row, updated_at_ms) = line.rsplit_once('\t').expect("tab separated row");
            updated_at_ms.parse::<i64>().expect("updated_at_ms");
            row.to_owned()
        })
        .collect()
}

#[test]
fn suspend_resolve_resume_completes_the_run() {
    let cli = Cli::new();
    assert_eq!(
        cli.ok(&["workflow", "list"]),
        "No workflow runs recorded yet.\n"
    );

    assert_eq!(
        cli.suspend()["value"],
        json!({ "workflow": {
            "run_id": "order-1",
            "status": "suspended",
            "waiting": { "seq": 1, "kind": "signal", "name": "approve", "wake_at_ms": null }
        } })
    );
    assert_eq!(
        list_rows(&cli.ok(&["workflow", "list"])),
        ["order-1\tsuspended\tsignal:approve"]
    );

    assert_eq!(
        cli.ok(&[
            "workflow",
            "resolve",
            "order-1",
            "approve",
            "--value",
            r#"{"ok":true}"#,
        ]),
        "Resolved step \"approve\" of workflow run \"order-1\"\n"
    );
    let resumed = cli.json(&["workflow", "resume", "order-1"]);
    assert_eq!(
        resumed["value"],
        json!({ "doubled": 42, "approval": { "ok": true } })
    );
    assert_eq!(resumed["calls"], json!(["scripts.flow"]));
    assert_eq!(
        list_rows(&cli.ok(&["workflow", "list"])),
        ["order-1\tcompleted\t-"]
    );
    assert_eq!(
        cli.err(&["workflow", "resume", "order-1"]),
        "Error: workflow run \"order-1\" is completed; nothing to resume\n"
    );
}

#[test]
fn inspect_prints_the_run_and_its_journal() {
    let cli = Cli::new();
    cli.suspend();

    let mut detail = cli.json(&["workflow", "inspect", "order-1"]);
    let run = detail["run"].as_object_mut().expect("run object");
    run.remove("created_at_ms");
    run.remove("updated_at_ms");
    for entry in detail["journal"].as_array_mut().expect("journal array") {
        entry
            .as_object_mut()
            .expect("entry object")
            .remove("updated_at_ms");
    }

    assert_eq!(
        detail,
        json!({
            "run": {
                "run_id": "order-1",
                "script_sha256": "70eac18d05b6ebc723722c1faf74a5290ccc4c93263bc1369358b05f4df54925",
                "script": "return await scripts.flow({\"id\":\"order-1\",\"n\":21});",
                "status": "suspended",
                "claim_owner": null,
                "claim_expires_at_ms": null,
                "result": null,
                "error": null
            },
            "journal": [
                { "seq": 0, "name": "double", "kind": "run", "status": "done",
                  "value": 42, "error": null, "wake_at_ms": null },
                { "seq": 1, "name": "approve", "kind": "signal", "status": "pending",
                  "value": null, "error": null, "wake_at_ms": null }
            ]
        })
    );
    assert_eq!(
        cli.err(&["workflow", "inspect", "nope"]),
        "Error: workflow run \"nope\" not found\n"
    );
}

#[test]
fn cancel_stops_the_run_from_resuming() {
    let cli = Cli::new();
    cli.suspend();

    assert_eq!(
        cli.ok(&["workflow", "cancel", "order-1"]),
        "Cancelled workflow run \"order-1\"\n"
    );
    assert_eq!(
        cli.err(&["workflow", "resume", "order-1"]),
        "Error: workflow run \"order-1\" is cancelled; nothing to resume\n"
    );
}

#[test]
fn resolve_scrubs_secrets_before_storing_them() {
    for (flag, given, field, stored) in [
        (
            "--value",
            r#"{"token":"sk_live_abc123"}"#,
            "value",
            json!({ "token": "[REDACTED]" }),
        ),
        (
            "--error",
            "rejected sk_live_abc123",
            "error",
            json!("rejected [REDACTED]"),
        ),
    ] {
        let cli = Cli::new();
        cli.suspend();
        // Written after the run so no command tries to start this server.
        let config = cli.config_dir().join("config.toml");
        fs::write(
            &config,
            "[varlock]\nenabled = false\n\n[servers.ops]\ntransport = \"stdio\"\ncommand = \"true\"\nenv = { TOKEN = \"${WF_TOKEN}\" }\n",
        )
        .expect("write config");
        stdout(
            cli.command(&["workflow", "resolve", "order-1", "approve", flag, given])
                .env("WF_TOKEN", "sk_live_abc123")
                .output()
                .expect("spawn toolweir"),
        );
        // Read back without the secret, so only the stored form can redact it.
        fs::remove_file(&config).expect("remove config");
        let detail = cli.json(&["workflow", "inspect", "order-1"]);
        assert_eq!(detail["journal"][1][field], stored, "{flag}");
    }
}
