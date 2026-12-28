//! A number reaches the upstream and the user as it was given. A script holds no integer beyond
//! 2^53 - 1, so it gets one as a string and is refused when it hands one over: an id that is
//! rounded names another object.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use common::{Fixture, sandbox};
use serde_json::{Value, json};
use tw_gateway::{
    CallRequest, Choice, Delivered, ForkRequest, Gateway, GatewayError, RollbackRequest,
};
use tw_model::{RunId, SchemaHash, ServerName, SignalName, Target, ToolName};
use tw_policy::Manifest;
use tw_sandbox::End;

const ALL: [&str; 3] = ["fake.write_once", "fake.make_thing", "fake.undo_thing"];

async fn execute(gateway: &Gateway, script: &str) -> (RunId, End) {
    let report = sandbox().execute(gateway, script).await.unwrap();
    (report.run, report.end)
}

async fn review(gateway: &Gateway, name: &str, source: &str, more: &str) {
    let manifest =
        format!("name = \"{name}\"\ndescription = \"{name}\"\nfile = \"{name}.js\"\n{more}");
    let manifest = Manifest::parse(&manifest).unwrap();
    let review = gateway.draft_review(&manifest, source).await.unwrap();
    gateway.record_review(&review, source).unwrap();
}

async fn roll_back(gateway: &Gateway, run: &RunId) -> Result<usize, GatewayError> {
    let request = RollbackRequest {
        run,
        retry: &[],
        skip: &[],
        compensated: &[],
    };
    Ok(gateway.rollback(&request).await?.compensated.len())
}

/// A JSON text, because `json!` holds no integer beyond 64 bits.
fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn a_script_gets_large_ids_as_strings_and_passes_them_on_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALL);
    let script = r#"
        const ids = [];
        for (const big of ["9007199254740991", "-9007199254740991", "9007199254740992",
            "9007199254740993", "-9223372036854775808", "18446744073709551615"]) {
            const { id } = (await tw.call("fake.make_thing", { big })).structuredContent;
            const wrote = await tw.call("fake.write_once", { id, json: JSON.stringify({ id }) });
            ids.push(id, JSON.parse(wrote.content[0].text).args.id);
        }
        return ids;
    "#;

    let (_, end) = execute(&gateway, script).await;

    let mut writes = fx.call_log();
    writes.retain(|line| line.starts_with("write_once"));
    let returned = json!([
        9_007_199_254_740_991_i64,
        9_007_199_254_740_991_i64,
        -9_007_199_254_740_991_i64,
        -9_007_199_254_740_991_i64,
        "9007199254740992",
        "9007199254740992",
        "9007199254740993",
        "9007199254740993",
        "-9223372036854775808",
        "-9223372036854775808",
        "18446744073709551615",
        "18446744073709551615",
    ]);
    assert_eq!(
        (end, writes),
        (
            End::Completed(returned),
            [
                r#"write_once {"id": 9007199254740991, "json": "{\"id\":9007199254740991}"}"#,
                r#"write_once {"id": -9007199254740991, "json": "{\"id\":-9007199254740991}"}"#,
                r#"write_once {"id": "9007199254740992", "json": "{\"id\":\"9007199254740992\"}"}"#,
                r#"write_once {"id": "9007199254740993", "json": "{\"id\":\"9007199254740993\"}"}"#,
                r#"write_once {"id": "-9223372036854775808", "json": "{\"id\":\"-9223372036854775808\"}"}"#,
                r#"write_once {"id": "18446744073709551615", "json": "{\"id\":\"18446744073709551615\"}"}"#,
            ]
            .map(ToOwned::to_owned)
            .to_vec()
        )
    );
}

#[tokio::test]
async fn an_error_holds_large_ids_as_strings() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &ALL);
    let script = r#"
        const failed = tw.call("fake.make_thing", { big: "-9007199254740993", fails: true });
        return await failed.catch((e) => [e.name, e.result.structuredContent]);
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(
        end,
        End::Completed(json!(["ToolError", { "id": "-9007199254740993" }]))
    );
}

#[tokio::test]
async fn a_script_cannot_send_a_number_it_may_have_rounded() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALL);
    review(&gateway, "echo", "return input;", "").await;
    let script = r#"
        const held = [2 ** 53, 9007199254740993, -9007199254740993, 1e21, 1e300,
            Number("9007199254740993"), new Number(9007199254740993), Object(9007199254740993),
            JSON.parse(JSON.stringify({ id: 9007199254740993 })), JSON.rawJSON("9007199254740993"),
            { toJSON: () => 9007199254740993 }, [{ deep: 9007199254740993 }]];
        const requests = held.flatMap((id) => [
            () => tw.call("fake.write_once", { id }),
            () => tw.prompt("fake", "p", { id }),
            () => tw.run("echo", { id }),
        ]);
        requests.push(
            () => tw.call("fake.write_once", JSON.parse(JSON.stringify({ id: 9007199254740993 }))),
            () => tw.call("fake.write_once", {}, { step: 9007199254740993 }),
            () => tw.fs.write("root", "file", 9007199254740993),
            () => tw.sleep(9007199254740993),
            () => tw.signal("go", { timeoutMs: 1e21 }),
        );
        const seen = [];
        for (const sent of requests) {
            seen.push(await sent().then(() => "sent", (e) => `${e.name}: ${e.message}`));
        }
        return [seen.length, [...new Set(seen)]];
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(
        (end, fx.call_log()),
        (
            End::Completed(json!([
                41,
                [
                    "RangeError: a number beyond 9007199254740991 may already be rounded; pass it as a string. Nothing was sent"
                ]
            ])),
            vec![]
        )
    );
}

#[tokio::test]
async fn a_bigint_is_no_json_as_in_any_javascript() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALL);
    let script = r#"
        const id = 9007199254740993n;
        const refused = await tw.call("fake.write_once", { id }).catch((e) => e.name);
        await tw.call("fake.write_once", { id: `${id}` });
        return [refused, JSON.parse("[9007199254740993]")[0] === 2 ** 53];
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(
        (end, fx.call_log()),
        (
            End::Completed(json!(["TypeError", true])),
            vec![r#"write_once {"id": "9007199254740993"}"#.to_owned()]
        )
    );
}

#[tokio::test]
async fn a_script_cannot_return_a_number_it_may_have_rounded() {
    const REFUSED: &str = "the script returned a number beyond 9007199254740991, which may already be rounded; return it as a string";
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    review(&gateway, "sums", "return { sum: 2 ** 60 };", "").await;
    let nested = r#"return await tw.run("sums").catch((e) => [e.name, e.message]);"#;

    let mut ends = Vec::new();
    for script in [
        "return 9007199254740993;",
        "return -(2 ** 53);",
        "return [1e21];",
        "return { id: new Number(9007199254740993) };",
        nested,
        "return [9007199254740991, 0.1, -5];",
    ] {
        ends.push(execute(&gateway, script).await.1);
    }

    let refused = End::Failed(REFUSED.to_owned());
    assert_eq!(
        ends,
        [
            refused.clone(),
            refused.clone(),
            refused.clone(),
            refused,
            End::Completed(json!(["ScriptError", REFUSED])),
            End::Completed(json!([9_007_199_254_740_991_u64, 0.1, -5])),
        ]
    );
}

#[tokio::test]
async fn scripts_hand_each_other_large_ids_as_strings() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALL);
    let make = r#"return (await tw.call("fake.make_thing", input)).structuredContent;"#;
    review(&gateway, "make", make, "").await;
    let script = r#"
        const { id } = await tw.run("make", { big: "9007199254740993" });
        await tw.call("fake.write_once", { id });
    "#;

    let (_, end) = execute(&gateway, script).await;

    assert_eq!(
        (end, fx.call_log().pop().unwrap()),
        (
            End::Completed(Value::Null),
            r#"write_once {"id": "9007199254740993"}"#.to_owned()
        )
    );
}

/// The results a script saw before it was suspended are the ones its replay and its fork see.
#[tokio::test]
async fn a_replay_and_a_fork_see_the_same_strings() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &ALL);
    let script = r#"
        const { id } = (await tw.call("fake.make_thing", { big: "9007199254740993" })).structuredContent;
        const signal = await tw.signal("go");
        await tw.call("fake.write_once", { id, signal }, { step: "cut" });
        return [id, signal];
    "#;
    let (run, _) = execute(&gateway, script).await;
    let go = SignalName::parse("go").unwrap();
    let payload = json!({ "id": 9_007_199_254_740_995_u64 });
    gateway.signal(&run, &go, &payload, None).unwrap();

    let resumed = sandbox().resume(&gateway, &run).await.unwrap().end;
    let request = ForkRequest {
        parent: &run,
        at: "cut",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    };
    let forked = sandbox().fork(&gateway, &request).await.unwrap().end;

    let seen = json!(["9007199254740993", { "id": "9007199254740995" }]);
    assert_eq!(
        (resumed, forked, fx.call_log()),
        (
            End::Completed(seen.clone()),
            End::Completed(seen),
            vec![
                r#"make_thing {"big": "9007199254740993"}"#.to_owned(),
                r#"write_once {"id": "9007199254740993", "signal": {"id": "9007199254740995"}}"#
                    .to_owned()
            ]
        )
    );
}

/// `make_thing` allowed, reversed with what `args` names.
fn undone_with(args: &str) -> String {
    let undo = format!("compensate = {{ tool = \"undo_thing\", args = {{ {args} }} }}\n");
    allow("make_thing") + &undo + &allow("undo_thing")
}

fn allow(tool: &str) -> String {
    let schema = SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
    format!(
        "[server.fake.tool.{tool}]\nclass = \"write\"\ndecision = \"allow\"\nschema = \"{schema}\"\n"
    )
}

#[tokio::test]
async fn a_compensator_is_sent_with_the_stored_result_and_arguments_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let policy = undone_with(r#"id = "$result/id", of = "$args/of", whole = "$args/whole""#);
    let gateway = fx.gateway_of(&[("fake", 0.0)], &policy, "", common::NeverAsked);
    // Read without `float_roundtrip`, this fraction becomes the double next to it.
    let args = json_of(
        r#"{"big": "9007199254740993", "of": [9007199254740995, 31.245270191439438], "whole": 1.0}"#,
    );
    let run = gateway.start_run(None, &Value::Null).unwrap();
    let made = gateway.invoke(&run, request("make_thing", &args)).await;
    assert!(matches!(made, Ok(Delivered::Ok { .. })), "{made:?}");
    gateway.finish(&run, Ok(&Value::Null)).unwrap();

    let undone = roll_back(&gateway, &run.run).await.unwrap();

    assert_eq!(
        (undone, fx.call_log().pop().unwrap()),
        (
            1,
            r#"undo_thing {"id": 9007199254740993, "of": [9007199254740995, 31.245270191439438], "whole": 1.0}"#.to_owned()
        )
    );
}

#[tokio::test]
async fn the_compensator_of_a_review_is_sent_as_approved() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.undo_thing"]);
    let grant = "[[grant]]\ntool = \"fake.make_thing\"\ncompensate = { tool = \"undo_thing\", args = { id = 9007199254740993, max = 9223372036854775807, rate = 1.0 } }\n";
    review(
        &gateway,
        "make",
        r#"await tw.call("fake.make_thing");"#,
        grant,
    )
    .await;
    let (made, _) = execute(&gateway, r#"await tw.run("make");"#).await;

    let undone = roll_back(&gateway, &made).await.unwrap();

    assert_eq!(
        (undone, fx.call_log().pop().unwrap()),
        (
            1,
            r#"undo_thing {"id": 9007199254740993, "max": 9223372036854775807, "rate": 1.0}"#
                .to_owned()
        )
    );
}

fn request(tool: &str, args: &Value) -> CallRequest {
    CallRequest {
        target: Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse(tool).unwrap(),
        },
        args: args.as_object().unwrap().clone(),
        label: None,
    }
}

/// An integer that fits no 64 bits is read as the nearest double, so a double that large may
/// stand for another number.
#[tokio::test]
async fn an_integer_that_was_rounded_when_it_was_read_is_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let policy = undone_with(r#"id = "$result/id""#);
    let gateway = fx.gateway_of(&[("fake", 0.0)], &policy, "", common::NeverAsked);
    let make = r#"await tw.call("fake.make_thing", { big: "123456789012345678901234" });"#;
    let (made, _) = execute(&gateway, make).await;
    let before = fx.call_log().len();

    let args = json_of(r#"{"to": [{"id": 123456789012345678901234}]}"#);
    let run = gateway.start_run(None, &Value::Null).unwrap();
    let refused = gateway.invoke(&run, request("make_thing", &args)).await;
    let undone = roll_back(&gateway, &made).await.unwrap_err().to_string();

    assert!(
        matches!(&refused, Ok(Delivered::Denied { rule, .. }) if rule.as_str() == "args:rounded_number"),
        "{refused:?}"
    );
    assert!(
        undone.contains("its compensator would be refused (args:rounded_number)"),
        "{undone}"
    );
    assert_eq!(fx.call_log().len(), before);
}
