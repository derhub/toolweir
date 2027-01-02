//! What `tw.run` starts and what a review lets a script do. A review lifts only the question
//! policy asks, for the exact text the user saw, while it is the current one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use std::time::Duration;

use common::{Fixture, NeverAsked, approve, call, events, sandbox};
use serde_json::{Value, json};
use tw_gateway::{Choice, ForkRequest, Gateway, GatewayError, RollbackRequest};
use tw_model::{
    Body, EffectEvent, ReviewHash, RunId, SchemaHash, ScriptName, SignalName, Undo, Waiting,
};
use tw_policy::Manifest;
use tw_sandbox::End;

/// No undo is known for the tool, so it asks every time unless told otherwise.
const GRANT_WRITE: &str = "[[grant]]\ntool = \"fake.write_once\"\nask = \"once\"\n";
const GRANT_BARE: &str = "[[grant]]\ntool = \"fake.write_once\"\n";
const GRANT_UNDOABLE: &str =
    "[[grant]]\ntool = \"fake.write_once\"\ncompensate = { tool = \"undo_thing\" }\n";
const WRITE: &str = r#"await tw.call("fake.write_once", { n: input.n }); return "wrote";"#;

fn name(name: &str) -> ScriptName {
    ScriptName::parse(name).unwrap()
}

async fn try_review(
    gateway: &Gateway,
    name: &str,
    source: &str,
    more: &str,
) -> Result<ReviewHash, GatewayError> {
    let manifest =
        format!("name = \"{name}\"\ndescription = \"{name}\"\nfile = \"{name}.js\"\n{more}");
    let manifest = Manifest::parse(&manifest).unwrap();
    let review = gateway.draft_review(&manifest, source).await?;
    gateway.record_review(&review, source)
}

/// Records the review `more` asks for, as after the user agreed.
async fn review(gateway: &Gateway, name: &str, source: &str, more: &str) -> ReviewHash {
    try_review(gateway, name, source, more).await.unwrap()
}

async fn execute(gateway: &Gateway, script: &str) -> (RunId, End) {
    let report = sandbox().execute(gateway, script).await.unwrap();
    (report.run, report.end)
}

async fn resume(gateway: &Gateway, run: &RunId) -> End {
    sandbox().resume(gateway, run).await.unwrap().end
}

fn asks(id: &str) -> End {
    End::Suspended(Waiting::Approval(call(id)))
}

fn write(n: u32) -> String {
    format!("write_once {{\"n\": {n}}}")
}

fn go(gateway: &Gateway, run: &RunId) {
    let signal = SignalName::parse("go").unwrap();
    gateway.signal(run, &signal, &json!(null), None).unwrap();
}

#[tokio::test]
async fn only_a_script_started_by_its_name_gets_its_grants() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let fixed = r#"await tw.call("fake.write_once", { n: 1 }); return "wrote";"#;
    review(&gateway, "pay", fixed, GRANT_WRITE).await;

    let (_, same_text) = execute(&gateway, fixed).await;
    let before = fx.call_log();
    let (_, by_name) = execute(&gateway, r#"return await tw.run("pay");"#).await;

    assert_eq!(
        (same_text, before, by_name, fx.call_log()),
        (
            asks("c-1"),
            vec![],
            End::Completed(json!("wrote")),
            vec![write(1)]
        )
    );
}

#[tokio::test]
async fn a_script_gets_neither_the_grants_of_its_caller_nor_gives_it_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    review(&gateway, "plain", WRITE, "").await;
    let outer = r#"return await tw.run("plain", { n: 1 });"#;
    let runs_plain = format!("runs = [\"plain\"]\n{GRANT_WRITE}");
    review(&gateway, "outer", outer, &runs_plain).await;
    review(&gateway, "granted", WRITE, GRANT_WRITE).await;

    let (_, inner) = execute(&gateway, r#"return await tw.run("outer");"#).await;
    let caller = r#"
        await tw.run("granted", { n: 2 });
        await tw.call("fake.write_once", { n: 3 });
    "#;
    let (_, caller) = execute(&gateway, caller).await;

    assert_eq!(
        (inner, caller, fx.call_log()),
        (asks("c-3"), asks("c-3"), vec![write(2)])
    );
}

#[tokio::test]
async fn a_review_lifts_nothing_but_the_question_of_policy_for_the_granted_tool() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let open = fx.gateway(&[("fake", 0.0)], &[]);
    review(&open, "pay", WRITE, GRANT_WRITE).await;
    let other = r#"await tw.call("fake.make_thing", { n: 1 });"#;
    review(&open, "other", other, GRANT_WRITE).await;
    let schema = write_once_schema();
    let deny =
        format!("[server.fake.tool.write_once]\ndecision = \"deny\"\nschema = \"{schema}\"\n");
    let denying = fx.gateway_of(&[("fake", 0.0)], &deny, "", NeverAsked);

    let (_, ungranted) = execute(&open, r#"await tw.run("other");"#).await;
    let (_, denied) = execute(
        &denying,
        r#"try { await tw.run("pay", { n: 1 }); } catch (e) { return [e.name, e.message.split("\n")[0]]; }"#,
    )
    .await;
    let requested = try_review(&denying, "again", WRITE, GRANT_WRITE).await;

    assert_eq!(
        (
            ungranted,
            denied,
            requested.unwrap_err().to_string(),
            fx.call_log()
        ),
        (
            asks("c-2"),
            End::Completed(json!([
                "ScriptError",
                "ToolDenied: nothing was sent: refused by policy:deny"
            ])),
            "again cannot be reviewed: policy denies fake.write_once".to_owned(),
            vec![]
        )
    );
}

#[tokio::test]
async fn a_repeated_write_is_asked_about_although_it_is_granted() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    review(&gateway, "pay", WRITE, GRANT_WRITE).await;
    let script = r#"return await tw.run("pay", { n: 1 });"#;

    let (_, first) = execute(&gateway, script).await;
    let (_, second) = execute(&gateway, script).await;

    assert_eq!(
        (first, second, fx.call_log()),
        (End::Completed(json!("wrote")), asks("c-2"), vec![write(1)])
    );
}

fn write_once_schema() -> SchemaHash {
    SchemaHash::of_tool(
        Some("write_once"),
        &json!({"type": "object", "properties": {}}),
    )
}

#[tokio::test]
async fn a_write_with_no_known_undo_asks_on_every_run() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    review(&gateway, "pay", WRITE, GRANT_BARE).await;
    let mut seen = Vec::new();

    for n in [1, 2] {
        let script = format!(r#"return await tw.run("pay", {{ n: {n} }});"#);
        let (run, end) = execute(&gateway, &script).await;
        let sent = fx.call_log().len();
        approve(&gateway, &run, "c-2");
        seen.push((end, sent, resume(&gateway, &run).await));
    }

    let wrote = End::Completed(json!("wrote"));
    assert_eq!(
        (seen, fx.call_log()),
        (
            vec![(asks("c-2"), 0, wrote.clone()), (asks("c-2"), 1, wrote)],
            vec![write(1), write(2)]
        )
    );
}

#[tokio::test]
async fn policy_and_grant_say_when_a_granted_write_asks() {
    const ONCE: &str = "ask = \"once\"\n";
    const EVERY_TIME: &str = "ask = \"every_time\"\n";
    const UNDO: &str = "compensate = { tool = \"undo_thing\" }\n";
    let old = SchemaHash::of_tool(Some("older"), &json!({}));
    let current = write_once_schema();
    // The lines policy and the grant hold, and whether the write is sent without asking.
    let rows = [
        // Policy wins.
        (
            current,
            EVERY_TIME.to_owned(),
            format!("{ONCE}{UNDO}"),
            false,
        ),
        (current, ONCE.to_owned(), EVERY_TIME.to_owned(), true),
        (current, ONCE.to_owned(), String::new(), true),
        // Then the grant.
        (current, String::new(), format!("{EVERY_TIME}{UNDO}"), false),
        (current, String::new(), ONCE.to_owned(), true),
        // Then whether an undo is known, to the grant or to policy.
        (current, String::new(), UNDO.to_owned(), true),
        (current, UNDO.to_owned(), String::new(), true),
        (current, String::new(), String::new(), false),
        // An entry for another schema says nothing.
        (old, ONCE.to_owned(), String::new(), false),
        (old, UNDO.to_owned(), String::new(), false),
        (old, EVERY_TIME.to_owned(), UNDO.to_owned(), true),
        // `allow` needs no grant, but gives way to `every_time` of its own entry.
        (
            current,
            "decision = \"allow\"\n".to_owned(),
            EVERY_TIME.to_owned(),
            true,
        ),
        (
            current,
            format!("decision = \"allow\"\n{EVERY_TIME}"),
            UNDO.to_owned(),
            false,
        ),
    ];
    for (row, (schema, policy, grant, is_sent)) in rows.into_iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let policy = format!("[server.fake.tool.write_once]\nschema = \"{schema}\"\n{policy}");
        let gateway = fx.gateway_of(&[("fake", 0.0)], &policy, "", NeverAsked);
        review(&gateway, "pay", WRITE, &format!("{GRANT_BARE}{grant}")).await;

        let (_, end) = execute(&gateway, r#"return await tw.run("pay", { n: 1 });"#).await;

        let expected = if is_sent {
            (End::Completed(json!("wrote")), vec![write(1)])
        } else {
            (asks("c-2"), vec![])
        };
        assert_eq!((end, fx.call_log()), expected, "row {row}");
    }
}

#[tokio::test]
async fn a_repeat_is_asked_about_whatever_allowed_the_write_the_first_time() {
    let allowed = ["fake.write_once"];
    let both = format!("{GRANT_UNDOABLE}ask = \"once\"\n");
    // The tools policy allows, and the grant.
    let rows: [(&[&str], &str); 4] = [
        (&allowed, ""),
        (&[], GRANT_WRITE),
        (&[], GRANT_UNDOABLE),
        (&[], &both),
    ];
    let script = r#"return await tw.run("pay", { n: 1 });"#;
    for (row, (allowed, grant)) in rows.into_iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], allowed);
        review(&gateway, "pay", WRITE, grant).await;

        let (_, first) = execute(&gateway, script).await;
        let (_, second) = execute(&gateway, script).await;

        assert_eq!(
            (first, second, fx.call_log()),
            (End::Completed(json!("wrote")), asks("c-2"), vec![write(1)]),
            "row {row}"
        );
    }
}

fn entry(tool: &str, more: &str) -> String {
    let schema = SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
    format!("[server.fake.tool.{tool}]\nschema = \"{schema}\"\n{more}")
}

#[tokio::test]
async fn a_review_needs_the_undo_of_a_grant_to_be_listed() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    // Answers the listing of the granted tool and cannot be started again for that of its undo.
    let lost_server = format!(
        "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\n\
         env = {{ CHANGE_MARKER = {:?}, RESPAWN_FAILS = \"1\" }}\n",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py"),
        fx.path().join("marker")
    );
    let lost = fx.gateway_of(&[], "", &lost_server, NeverAsked);
    let refusal = async |gateway: &Gateway, tool: &str| {
        let text = format!(
            "name = \"pay\"\ndescription = \"d\"\nfile = \"\"\n[[grant]]\n\
             tool = \"fake.write_once\"\ncompensate = {{ tool = \"{tool}\" }}\n"
        );
        let manifest = Manifest::parse(&text).unwrap();
        let refused = gateway.draft_review(&manifest, WRITE).await;
        refused.unwrap_err().to_string()
    };

    let refusals = [
        refusal(&fx.gateway(&[("fake", 0.0)], &[]), "undo_thign").await,
        refusal(&lost, "undo_thing").await,
    ];

    assert_eq!(
        refusals,
        [
            "pay cannot be reviewed: fake.undo_thign, which reverses fake.write_once, is not listed by its server",
            "pay cannot be reviewed: fake did not list its tools, so fake.undo_thing, which reverses fake.write_once, cannot be checked",
        ]
    );
}

#[tokio::test]
async fn an_undo_that_a_rollback_would_refuse_is_none() {
    let by_policy = |tool| {
        entry(
            "write_once",
            &format!("compensate = {{ tool = \"{tool}\" }}\n"),
        )
    };
    let denied = |tool| format!("[server.fake.tool.{tool}]\ndecision = \"deny\"\n");
    let read = entry("undo_thing", "class = \"read\"\n");
    // Policy, whether the grant names `undo_thing`, and whether the write is sent unasked.
    let rows = [
        (String::new(), true, true),
        (denied("undo_thing"), true, false),
        (read.clone(), true, false),
        (by_policy("undo_thing"), false, true),
        (
            by_policy("undo_thing") + &denied("undo_thing"),
            false,
            false,
        ),
        (by_policy("undo_thing") + &read, false, false),
        // A rollback takes the one of policy when both name one.
        (by_policy("make_thing") + &denied("make_thing"), true, false),
        (by_policy("make_thing") + &denied("undo_thing"), true, true),
    ];
    let script = r#"return await tw.run("pay", { n: 1 });"#;
    for (row, (policy, by_grant, is_sent)) in rows.into_iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let grant = if by_grant { GRANT_UNDOABLE } else { GRANT_BARE };
        review(&fx.gateway(&[("fake", 0.0)], &[]), "pay", WRITE, grant).await;
        // Policy changed after the review.
        let gateway = fx.gateway_of(&[("fake", 0.0)], &policy, "", NeverAsked);

        let dry = sandbox().dry_run(&gateway, script).await.unwrap().run;
        let (_, end) = execute(&gateway, script).await;

        let events = gateway.store().read_run(&dry).unwrap();
        let shown = events.iter().find_map(|event| match &event.body {
            Body::Effect(EffectEvent::Completed { held, .. }) => held.as_ref().map(|it| it.undo),
            _ => None,
        });
        let expected = if is_sent {
            (
                Some(Undo::Declared),
                End::Completed(json!("wrote")),
                vec![write(1)],
            )
        } else {
            (Some(Undo::NoneKnown), asks("c-2"), vec![])
        };
        assert_eq!((shown, end, fx.call_log()), expected, "row {row}");
    }
}

#[tokio::test]
async fn a_dry_run_knows_the_undo_a_review_declares() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    review(&gateway, "undoable", WRITE, GRANT_UNDOABLE).await;
    review(&gateway, "bare", WRITE, GRANT_BARE).await;
    let script = r#"await tw.run("undoable", { n: 1 }); await tw.run("bare", { n: 2 });"#;

    let run = sandbox().dry_run(&gateway, script).await.unwrap().run;

    let events = gateway.store().read_run(&run).unwrap();
    let undo = events.iter().filter_map(|event| match &event.body {
        Body::Effect(EffectEvent::Completed { held, .. }) => held.as_ref().map(|held| held.undo),
        _ => None,
    });
    assert_eq!(undo.collect::<Vec<_>>(), [Undo::Declared, Undo::NoneKnown]);
}

/// What happens to the reviews while the script waits between its two writes.
enum Meanwhile {
    Nothing,
    OneByteEdited,
    Withdrawn,
    DependencyEdited,
}

#[tokio::test]
async fn a_running_script_keeps_its_grants_only_while_its_review_stands() {
    let script = r#"
        await tw.call("fake.write_once", { n: 1 });
        await tw.signal("go");
        await tw.call("fake.write_once", { n: 2 });
        return "old";
    "#;
    let mut seen = Vec::new();
    for meanwhile in [
        Meanwhile::Nothing,
        Meanwhile::OneByteEdited,
        Meanwhile::Withdrawn,
        Meanwhile::DependencyEdited,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fixture::at(dir.path());
        let gateway = fx.gateway(&[("fake", 0.0)], &[]);
        let grants = format!("runs = [\"helper\"]\n{GRANT_WRITE}");
        review(&gateway, "helper", "return 1;", "").await;
        review(&gateway, "pay", script, &grants).await;
        let (run, _) = execute(&gateway, r#"return await tw.run("pay");"#).await;
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::OneByteEdited => {
                let edited = script.replace("old", "0ld");
                review(&gateway, "pay", &edited, &grants).await;
            }
            Meanwhile::Withdrawn => assert!(gateway.withdraw_review(&name("pay")).unwrap()),
            Meanwhile::DependencyEdited => {
                review(&gateway, "helper", "return 2;", "").await;
            }
        }
        go(&gateway, &run);
        let resumed = resume(&gateway, &run).await;
        let sent = fx.call_log();
        let approved = if resumed == asks("c-4") {
            approve(&gateway, &run, "c-4");
            Some(resume(&gateway, &run).await)
        } else {
            None
        };
        seen.push((resumed, sent, approved));
    }

    // The text that started goes on, whatever was reviewed since.
    let old = End::Completed(json!("old"));
    let asked = (asks("c-4"), vec![write(1)], Some(old.clone()));
    assert_eq!(
        seen,
        [
            (old, vec![write(1), write(2)], None),
            asked.clone(),
            asked.clone(),
            asked
        ]
    );
}

#[tokio::test]
async fn run_refuses_what_has_no_standing_review() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    review(&gateway, "helper", "return 1;", "").await;
    review(
        &gateway,
        "stale",
        r#"return await tw.run("helper");"#,
        "runs = [\"helper\"]",
    )
    .await;
    review(&gateway, "above", "return 1;", "runs = [\"stale\"]").await;
    review(&gateway, "gone", "return 1;", "").await;
    review(&gateway, "text", "Pay with care.", "kind = \"skill\"").await;
    review(&gateway, "sly", r#"return await tw.run("helper");"#, "").await;
    review(&gateway, "helper", "return 2;", "").await;
    gateway.withdraw_review(&name("gone")).unwrap();

    let script = r#"
        const seen = [];
        for (const name of ["never", "gone", "text", "stale", "above", "sly", "helper"]) {
            seen.push(await tw.run(name).catch((e) => `${e.name}: ${e.message.split("\n")[0]}`));
        }
        return seen;
    "#;
    let (_, end) = execute(&gateway, script).await;

    let refused = |rule| format!("ToolDenied: the script was not run: refused by {rule}");
    assert_eq!(
        end,
        End::Completed(json!([
            refused("run:not_reviewed"),
            refused("run:not_reviewed"),
            refused("run:skill"),
            refused("run:dependency_changed"),
            refused("run:dependency_changed"),
            format!("ScriptError: {}", refused("run:not_declared")),
            2
        ]))
    );
}

#[tokio::test]
async fn scripts_that_wait_go_on_with_what_they_had() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let two = r#"
        const drawn = Math.random();
        await tw.call("fake.write_once", { n: input.n });
        await tw.call("fake.write_once", { n: input.n + 1 });
        return { n: input.n, drawn };
    "#;
    review(&gateway, "two", two, "").await;
    let script = r#"
        const all = await Promise.all([tw.run("two", { n: 1 }), tw.run("two", { n: 11 })]);
        return [all.map((one) => one.n), all[0].drawn !== all[1].drawn];
    "#;

    let (run, mut end) = execute(&gateway, script).await;
    let mut asked = Vec::new();
    while let End::Suspended(Waiting::Approval(id)) = &end {
        asked.push(id.to_string());
        approve(&gateway, &run, id.as_str());
        end = resume(&gateway, &run).await;
    }

    let mut sent = fx.call_log();
    sent.sort();
    asked.sort();
    assert_eq!(
        (end, asked, sent),
        (
            End::Completed(json!([[1, 11], true])),
            ["c-3", "c-4", "c-5", "c-6"].map(str::to_owned).to_vec(),
            vec![write(11), write(12), write(1), write(2)]
        )
    );
}

#[tokio::test]
async fn a_failed_script_throws_in_its_caller_and_sends_nothing_new() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let failing =
        r#"tw.call("fake.write_once", { n: 1 }); throw new RangeError("no " + input.what);"#;
    review(&gateway, "failing", failing, "").await;
    let script = r#"
        const failed = await tw.run("failing", { what: "luck" }).catch((e) => e);
        await tw.call("fake.write_once", { n: 2 });
        return [failed.name, failed.message.split("\n")[0]];
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(
        (end, fx.call_log()),
        (
            End::Completed(json!(["ScriptError", "RangeError: no luck"])),
            vec![write(2)]
        )
    );
}

#[tokio::test]
async fn a_limit_a_script_hits_ends_the_run_and_cannot_be_caught() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let flood = r#"console.log("x".repeat(9 << 20));"#;
    review(&gateway, "flood", flood, "").await;

    let (_, end) = execute(
        &gateway,
        r#"return await tw.run("flood").catch(() => "caught");"#,
    )
    .await;

    assert_eq!(
        end,
        End::Failed(
            "the script handed over more than 8 MiB of requests and log lines at once".to_owned()
        )
    );
}

#[tokio::test]
async fn scripts_share_the_limit_of_calls_and_only_some_exist_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let many = r#"
        for (let i = 0; i < 2500; i++) await tw.run("never").catch(() => {});
        return "all";
    "#;
    review(&gateway, "many", many, "").await;
    // Due at once: a later timer would suspend the run rather than complete it.
    review(&gateway, "waits", r#"await tw.sleep(0); return 1;"#, "").await;

    let twice = r#"await tw.run("many"); return await tw.run("many");"#;
    let (_, twice) = execute(&gateway, twice).await;
    let crowd = r#"
        const all = await Promise.allSettled(Array.from({ length: 9 }, () => tw.run("waits")));
        return all.map((one) => one.value ?? one.reason.message);
    "#;
    let (_, crowd) = execute(&gateway, crowd).await;

    let refused = "the script was not run: refused by limit:scripts";
    assert_eq!(
        (twice, crowd),
        (
            End::Failed("the script issued more than 5000 calls and waits".to_owned()),
            End::Completed(json!([1, 1, 1, 1, 1, 1, 1, refused, refused]))
        )
    );
}

#[tokio::test]
async fn input_arrives_as_it_was_given() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    review(&gateway, "echo", "return JSON.stringify(input);", "").await;
    let script = r#"
        const input = JSON.parse('{"__proto__":{"a":1},"q":"\\"); return 1; //\\n\\u2028"}');
        return JSON.parse(await tw.run("echo", input)).q === input.q
            && (await tw.run("echo", input)).includes("__proto__");
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(end, End::Completed(json!(true)));
}

#[tokio::test]
async fn a_script_that_ended_takes_no_signal_from_its_caller() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    review(&gateway, "leaves", r#"tw.signal("go"); return "left";"#, "").await;
    let script = r#"await tw.run("leaves"); await tw.signal("go"); return "got it";"#;

    let (run, _) = execute(&gateway, script).await;
    go(&gateway, &run);

    assert_eq!(
        resume(&gateway, &run).await,
        End::Completed(json!("got it"))
    );
}

#[tokio::test]
async fn a_run_is_not_due_for_a_wait_its_script_left_behind() {
    let mut seen = Vec::new();
    for left in ["tw.sleep(1);", r#"tw.signal("go");"#] {
        let dir = tempfile::tempdir().unwrap();
        let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
        review(&gateway, "leaves", &format!("{left} return 1;"), "").await;
        let script = r#"await tw.run("leaves"); await tw.signal("never");"#;
        let (run, _) = execute(&gateway, script).await;
        go(&gateway, &run);
        tokio::time::sleep(Duration::from_millis(5)).await;
        seen.push(gateway.due_runs().unwrap());
    }

    assert_eq!(seen, [vec![], vec![]]);
}

#[tokio::test]
async fn a_run_is_not_due_for_a_wait_it_left_behind_itself() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let script = r#"tw.sleep(1); tw.call("fake.write_once", { n: 1 }); return "left";"#;

    let (run, asked) = execute(&gateway, script).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let due = gateway.due_runs().unwrap();
    approve(&gateway, &run, "c-2");
    let resumed = resume(&gateway, &run).await;

    assert_eq!(
        (asked, due, resumed, gateway.due_runs().unwrap()),
        (asks("c-2"), vec![], End::Completed(json!("left")), vec![])
    );
}

/// Rolls `run` back; the calls reversed and what stopped it.
async fn roll_back(gateway: &Gateway, run: &RunId) -> Result<Vec<String>, String> {
    let request = RollbackRequest {
        run,
        retry: &[],
        skip: &[],
        compensated: &[],
    };
    let done = gateway.rollback(&request).await;
    let done = done.map_err(|err| err.to_string())?;
    Ok(done.compensated.iter().map(ToString::to_string).collect())
}

#[tokio::test]
async fn a_rollback_uses_the_compensator_of_the_review_a_write_was_sent_under() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    // The approver panics, so nothing here is asked about: the compensator is allowed.
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.undo_thing"]);
    let make = r#"await tw.call("fake.make_thing", { n: input.n });"#;
    let grant = "[[grant]]\ntool = \"fake.make_thing\"\n";
    let undo = format!(
        "{grant}compensate = {{ tool = \"undo_thing\", args = {{ id = \"$result/id\" }} }}\n"
    );
    review(&gateway, "make", make, &undo).await;
    review(&gateway, "bare", make, &format!("{grant}ask = \"once\"\n")).await;
    let (made, _) = execute(&gateway, r#"await tw.run("make", { n: 1 });"#).await;
    let (bare, _) = execute(&gateway, r#"await tw.run("bare", { n: 2 });"#).await;
    gateway.withdraw_review(&name("make")).unwrap();

    let undone = roll_back(&gateway, &made).await;
    let refused = roll_back(&gateway, &bare).await.unwrap_err();

    assert!(
        refused.contains("neither policy nor the review of its script declares a compensator"),
        "{refused}"
    );
    assert_eq!(
        (undone, fx.call_log()),
        (
            Ok(vec!["c-2".to_owned()]),
            vec![
                r#"make_thing {"n": 1}"#.to_owned(),
                r#"make_thing {"n": 2}"#.to_owned(),
                r#"undo_thing {"id": "thing-1"}"#.to_owned()
            ]
        )
    );
}

/// Forks `parent` at its step `cut`, keeping every later write; how the fork ended and whether
/// what it asks about is a write no run above it sent.
async fn fork(gateway: &Gateway, parent: &RunId, source: Option<&str>) -> (End, Option<bool>) {
    let request = ForkRequest {
        parent,
        at: "cut",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source,
        dry_run: false,
    };
    let fork = sandbox().fork(gateway, &request).await.unwrap();
    let strayed = match &fork.end {
        End::Suspended(Waiting::Approval(id)) => {
            let pending = gateway.pending_approval(&fork.run, id).unwrap();
            Some(pending.request().not_in_parent)
        }
        _ => None,
    };
    (fork.end, strayed)
}

#[tokio::test]
async fn an_unedited_script_of_a_fork_asks_before_a_write_no_run_above_sent() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.make_thing"]);
    // The parent's input makes it send nothing.
    let pay = format!("if (input.n === 1) return \"none\"; {WRITE}");
    review(&gateway, "pay", &pay, GRANT_WRITE).await;
    let script = r#"
        await tw.call("fake.make_thing", {}, { step: "cut" });
        return await tw.run("pay", { n: 1 });
    "#;
    let (parent, _) = execute(&gateway, script).await;

    let same = fork(&gateway, &parent, None).await;
    let other_input = script.replace("n: 1", "n: 2");
    let edited_caller = fork(&gateway, &parent, Some(&other_input)).await;
    // Another byte in the script makes it an edited one, whose own grant then counts.
    review(&gateway, "pay", &format!("{pay} "), GRANT_WRITE).await;
    let other_input = script.replace("n: 1", "n: 3");
    let edited_script = fork(&gateway, &parent, Some(&other_input)).await;

    assert_eq!(
        (same, edited_caller, edited_script, fx.call_log()),
        (
            (End::Completed(json!("none")), None),
            (asks("c-3"), Some(true)),
            (End::Completed(json!("wrote")), None),
            vec!["make_thing {}".to_owned(), write(3)]
        )
    );
}

#[tokio::test]
async fn the_log_holds_which_script_ran() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    review(&gateway, "one", "return 1;", "").await;

    let (run, _) = execute(&gateway, r#"await tw.run("one"); await tw.sleep(0);"#).await;

    assert_eq!(
        events(&gateway, &run),
        [
            "started",
            "script_run c-1",
            "timer_set c-2",
            "timer_fired c-2",
            "finished"
        ]
    );
}

#[tokio::test]
async fn a_review_that_could_not_be_read_back_is_not_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &[]);
    let mut refused = Vec::new();
    for value in ["nan", "inf"] {
        let undo = format!("compensate = {{ tool = \"undo_thing\", args = {{ id = {value} }} }}\n");
        let tried = try_review(&gateway, "pay", WRITE, &format!("{GRANT_WRITE}{undo}")).await;
        let message = tried.map_err(|err| err.to_string()).unwrap_err();
        refused.push(message.starts_with("pay cannot be reviewed: it cannot be stored: "));
    }

    assert_eq!(
        (refused, gateway.reviews().unwrap()),
        (vec![true; 2], vec![])
    );
}

/// Each script runs both of the layer below, so there are 2^40 ways down.
#[tokio::test]
async fn scripts_that_share_what_they_run_are_checked_once_each() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let mut runs = String::new();
    for layer in 0..40 {
        for side in ["a", "b"] {
            review(&gateway, &format!("{side}{layer}"), "return 1;", &runs).await;
        }
        runs = format!("runs = [\"a{layer}\", \"b{layer}\"]");
    }
    let standing = |gateway: &Gateway| {
        let reviews = gateway.reviews().unwrap();
        reviews.iter().filter(|review| review.stands).count()
    };

    let before = standing(&gateway);
    review(&gateway, "a0", "return 2;", "").await;

    // Only the two of the lowest layer run nothing.
    assert_eq!((before, standing(&gateway)), (80, 2));
}

#[tokio::test]
async fn malformed_requests_throw() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let script = r#"
        const seen = [];
        for (const args of [["../x"], ["one", 1], ["one", [1]], ["one", null]]) {
            seen.push(await tw.run(...args).catch((e) => e.name));
        }
        return seen;
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(end, End::Completed(Value::from(vec!["TypeError"; 4])));
}
