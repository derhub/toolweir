//! Writes that carry `[REDACTED]`, which stands for text the script never saw.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "../../tw-upstream/tests/fixtures/mod.rs"]
mod fixtures;

use common::{Fixture, NeverAsked, call, sandbox};
use fixtures::FakeHttp;
use serde_json::{Value, json};
use tw_gateway::{CallRequest, Delivered, ForkRequest, Gateway, RollbackRequest};
use tw_model::{RuleId, SchemaHash, ServerName, Target, ToolName};
use tw_policy::Manifest;
use tw_sandbox::End;

const REFUSED: &str = "nothing was sent: refused by args:redacted: the arguments hold [REDACTED], \
                       which toolweir puts in results in the place of a secret or of a credential in \
                       servers.toml";

/// The server `notes`, whose URL makes `full` a credential, and the file root `work`.
struct Notes {
    dir: tempfile::TempDir,
    fake: FakeHttp,
}

impl Notes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["home", "work"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let fake = FakeHttp::start(&dir.path().join("home"), "open");
        Self { dir, fake }
    }

    fn gateway(&self) -> Gateway {
        let servers = format!(
            "[servers.notes]\ntransport = \"http\"\nurl = \"{}/mcp?mode=full\"\n",
            self.fake.url
        );
        let schema = json!({"type": "object", "properties": {"text": {"type": "string"}}});
        let read = SchemaHash::of_tool(Some("answers "), &schema);
        let schema = SchemaHash::of_tool(None, &schema);
        let policy = format!(
            "[server.notes.tool.note]\nclass = \"write\"\ndecision = \"allow\"\n\
             schema = \"{schema}\"\n[server.notes.tool.whoami]\nclass = \"read\"\n\
             decision = \"allow\"\nschema = \"{read}\"\n[fs.root.work]\npath = {:?}\nwrite = \"allow\"\n",
            self.dir.path().join("work")
        );
        let home = Fixture::at(&self.dir.path().join("home"));
        home.gateway_of(&[], &policy, &servers, NeverAsked)
    }

    /// What is in the root `work`, by name.
    fn files(&self) -> Vec<(String, String)> {
        let work = self.dir.path().join("work");
        let mut files: Vec<_> = std::fs::read_dir(work)
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                (name, std::fs::read_to_string(entry.path()).unwrap())
            })
            .collect();
        files.sort();
        files
    }
}

/// What `script` returns.
async fn completed(gateway: &Gateway, script: &str) -> Value {
    match sandbox().execute(gateway, script).await.unwrap().end {
        End::Completed(value) => value,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_scrubbed_result_is_not_written_back() {
    let notes = Notes::new();
    let gateway = notes.gateway();

    let seen = completed(
        &gateway,
        r#"
        const { content: [{ text }] } = await tw.call("notes.note", { text: "all in full" });
        const again = tw.call("notes.note", { text: text + " and more" });
        return [text, await again.catch((e) => [e.name, e.message])];
        "#,
    )
    .await;

    assert_eq!(
        (seen, notes.fake.calls().len()),
        (
            json!(["all in [REDACTED] as  None", ["ToolDenied", REFUSED]]),
            1
        )
    );
}

#[tokio::test]
async fn no_kind_of_write_carries_the_marker_and_a_read_may() {
    let notes = Notes::new();
    let gateway = notes.gateway();
    let manifest = "name = \"remind\"\ndescription = \"d\"\nfile = \"remind.js\"\n\
                    [[grant]]\ntool = \"notes.note\"\n";
    let manifest = Manifest::parse(manifest).unwrap();
    let source = r#"return await tw.call("notes.note", { text: input.text });"#;
    let review = gateway.draft_review(&manifest, source).await.unwrap();
    gateway.record_review(&review, source).unwrap();

    let refused = completed(
        &gateway,
        r#"
        const writes = [
            () => tw.call("notes.note", { text: "a", more: [{ deep: "x [REDACTED] y" }] }),
            () => tw.call("notes.note", { text: "a", "[REDACTED]#2": 1 }),
            () => tw.fs.write("work", "a.txt", "a [REDACTED]"),
            () => tw.fs.write("work", "[REDACTED].txt", "a"),
            () => tw.run("remind", { text: "[REDACTED]" }),
        ];
        const out = [];
        for (const write of writes) out.push(await write().then(() => "sent", (e) => e.message));
        return out;
        "#,
    )
    .await;
    let sent = notes.fake.calls().len();
    let read = completed(
        &gateway,
        r#"return (await tw.call("notes.whoami", { text: "[REDACTED]" })).content[0].text;"#,
    )
    .await;

    let Value::Array(refused) = refused else {
        panic!("{refused}");
    };
    assert!(
        refused.len() == 5
            && refused
                .iter()
                .all(|said| said.as_str().unwrap().contains(REFUSED)),
        "{refused:#?}"
    );
    assert_eq!(
        (sent, notes.files(), read),
        (0, vec![], json!("[REDACTED] as  None"))
    );
}

#[tokio::test]
async fn a_single_call_with_the_marker_is_denied() {
    let notes = Notes::new();
    let gateway = notes.gateway();
    let run = gateway.start_run(None, &Value::Null).unwrap();
    let request = CallRequest {
        target: Target::Tool {
            server: ServerName::parse("notes").unwrap(),
            tool: ToolName::parse("note").unwrap(),
        },
        args: json!({ "text": "[REDACTED]" }).as_object().unwrap().clone(),
        label: None,
    };

    let denied = gateway.invoke(&run, request).await.unwrap();

    let rule = RuleId::parse("args:redacted").unwrap();
    let call = call("c-1");
    assert_eq!(
        (denied, notes.fake.calls().len()),
        (Delivered::Denied { call, rule }, 0)
    );
}

#[tokio::test]
async fn a_fork_does_not_send_the_marker_either() {
    let notes = Notes::new();
    let gateway = notes.gateway();
    let source = |text: &str| format!(r#"await tw.call("notes.note", {{ text: "{text}" }});"#);
    let parent = sandbox().execute(&gateway, &source("a")).await.unwrap();

    let mut ends = Vec::new();
    for dry_run in [false, true] {
        let request = ForkRequest {
            parent: &parent.run,
            at: "c-1",
            keep: &[],
            rerun: &[],
            rest: None,
            source: Some(&source("[REDACTED]")),
            dry_run,
        };
        ends.push(sandbox().fork(&gateway, &request).await.unwrap().end);
    }

    for end in ends {
        let End::Failed(message) = end else {
            panic!("{end:?}");
        };
        assert!(message.contains(REFUSED), "{message}");
    }
    assert_eq!(notes.fake.calls().len(), 1);
}

/// The marker in a file may be the user's own text. The undo is left to them all the same.
#[tokio::test]
async fn a_rollback_does_not_put_the_marker_back_into_a_file() {
    let notes = Notes::new();
    std::fs::write(notes.dir.path().join("work/a.txt"), "an [REDACTED] log").unwrap();
    let gateway = notes.gateway();
    let write = r#"await tw.fs.write("work", "a.txt", "new");"#;
    let run = sandbox().execute(&gateway, write).await.unwrap().run;

    let request = RollbackRequest {
        run: &run,
        retry: &[],
        skip: &[],
        compensated: &[],
    };
    let refused = gateway.rollback(&request).await.unwrap_err().to_string();

    assert!(
        refused.contains("its compensator would be refused (args:redacted)"),
        "{refused}"
    );
    assert_eq!(notes.files(), [("a.txt".to_owned(), "new".to_owned())]);
}
