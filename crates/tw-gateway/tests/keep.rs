//! Which runs a script is kept from, and that its review holds what the log of the run holds.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../tw-sandbox/tests/common/mod.rs"]
mod common;

use common::{Fixture, NeverAsked, sandbox};
use serde_json::json;
use tw_gateway::{Choice, ForkRequest, Gateway};
use tw_model::{RunId, SchemaHash, ScriptHash};
use tw_policy::{Ask, Manifest};
use tw_sandbox::End;

const WRITE: &str = r#"await tw.call("fake.write_once", { n: 1 }, { step: "w" }); return 1;"#;

fn said(more: &str) -> Manifest {
    let head = "name = \"daily\"\ndescription = \"Daily.\"\nfile = \"\"\n";
    Manifest::parse(&format!("{head}{more}")).unwrap()
}

/// The server `fake`, whose tools are listed otherwise than the ones of [`Fixture::gateway`].
fn changed_server(fx: &Fixture) -> String {
    let marker = fx.path().join("marker");
    std::fs::write(&marker, "").unwrap();
    format!(
        "[servers.fake]\ntransport = \"stdio\"\ncommand = \"python3\"\nargs = [{:?}]\n\
         env = {{ CALL_LOG = {:?}, CHANGE_MARKER = {marker:?} }}\n",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_mcp.py"),
        fx.path().join("call.log")
    )
}

async fn refusal(gateway: &Gateway, run: &RunId, more: &str) -> String {
    let refused = gateway.draft_kept(run, &said(more)).await.unwrap_err();
    refused.to_string().replace(run.as_str(), "R")
}

#[tokio::test]
async fn only_a_finished_run_of_its_own_text_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &["fake.write_once"]);
    let inner = said("");
    let review = gateway.draft_review(&inner, "return 1;").await.unwrap();
    gateway.record_review(&review, "return 1;").unwrap();
    let sandbox = sandbox();
    let run_of = async |text: &str| sandbox.execute(&gateway, text).await.unwrap().run;

    let wrote = run_of(WRITE).await;
    let dry = sandbox.dry_run(&gateway, WRITE).await.unwrap().run;
    let calls_another = run_of(r#"return await tw.run("daily");"#).await;
    let threw = run_of("throw new Error('x');").await;
    let waits = run_of(r#"await tw.signal("go");"#).await;
    let single = gateway.start_run(None, &json!({})).unwrap();
    gateway.finish(&single, Ok(&json!(1))).unwrap();
    let request = ForkRequest {
        parent: &wrote,
        at: "w",
        keep: &[],
        rerun: &[],
        rest: Some(Choice::Keep),
        source: None,
        dry_run: false,
    };
    let forked = sandbox.fork(&gateway, &request).await.unwrap();
    assert_eq!(forked.end, End::Completed(json!(1)));
    let changed = fx.gateway_of(&[], "", &changed_server(&fx), NeverAsked);
    let once = "[[grant]]\ntool = \"fake.make_thing\"\nask = \"once\"\n";
    let undo = "[[grant]]\ntool = \"fake.make_thing\"\ncompensate = { tool = \"undo_thing\" }\n";

    let refusals = [
        refusal(&gateway, &dry, "").await,
        refusal(&gateway, &forked.run, "").await,
        refusal(&gateway, &calls_another, "").await,
        refusal(&gateway, &single.run, "").await,
        refusal(&gateway, &threw, "").await,
        refusal(&gateway, &waits, "").await,
        refusal(&gateway, &RunId::parse("r-0").unwrap(), "").await,
        refusal(&changed, &wrote, "").await,
        refusal(&gateway, &wrote, once).await,
        refusal(&gateway, &wrote, undo).await,
    ];

    assert_eq!(
        refusals,
        [
            "daily cannot be reviewed: run R is a dry run; run the script live and keep that run",
            "daily cannot be reviewed: run R is a fork; run its script once more and keep that run",
            "daily cannot be reviewed: run R called tw.run; only a run of the script's own text can be kept",
            "daily cannot be reviewed: run R is not a script run",
            "daily cannot be reviewed: run R did not complete",
            "daily cannot be reviewed: run R has not ended",
            "run R has not started",
            "daily cannot be reviewed: fake.write_once changed since run R called it; run the script again and keep that run",
            "daily cannot be reviewed: run R did not call fake.make_thing",
            "daily cannot be reviewed: run R did not call fake.make_thing",
        ]
    );
}

#[tokio::test]
async fn the_review_holds_the_text_and_the_called_tools_of_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let allowed = ["fake.write_once", "fake.make_thing"];
    let gateway = fx.gateway(&[("fake", 0.0)], &allowed);
    // The name of a tool it does not come to grants nothing.
    let text = r#"for (const n of [1, 2]) await tw.call("fake.write_once", { n });
        await tw.call("fake.make_thing", { n: 1 });
        if (false) await tw.call("fake.undo_thing", {});"#;
    let run = sandbox().execute(&gateway, text).await.unwrap().run;

    let once = "[[grant]]\ntool = \"fake.write_once\"\nask = \"once\"\n";
    let kept = gateway.draft_kept(&run, &said(once)).await.unwrap();

    let schema =
        |tool: &str| SchemaHash::of_tool(Some(tool), &json!({"type": "object", "properties": {}}));
    let grants = kept.review.grants.iter();
    let grants: Vec<_> = grants
        .map(|grant| (grant.tool.as_str(), grant.schema, grant.ask))
        .collect();
    assert_eq!(
        (kept.source.as_str(), kept.review.script, grants),
        (
            text,
            ScriptHash::of(text.as_bytes()),
            vec![
                ("make_thing", schema("make_thing"), None),
                ("write_once", schema("write_once"), Some(Ask::Once)),
            ]
        )
    );
}
