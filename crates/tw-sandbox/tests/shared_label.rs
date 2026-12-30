//! Two calls in flight under one step label share one ledger row.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::{Fixture, approve, call, sandbox};
use serde_json::json;
use tw_model::{
    Body, ContentKey, DigestKey, EffectEvent, EffectKey, MasterKey, Outcome, RunId, WallMs,
};
use tw_sandbox::End;
use tw_store::{Appended, Store};

/// Appends what a process leaves behind that died after `c-1` was not sent and waited for
/// its retry, while `c-2` took over the ledger row and was sent.
fn die_with_c1_waiting_and_c2_done(db: &std::path::Path, run: &RunId) {
    let key = DigestKey::from_bytes([9; 32]);
    let mut store = Store::open(db, &MasterKey::from_bytes([8; 32]), &key).unwrap();
    let events = store.read_run(run).unwrap();
    let Body::RunStarted { lineage, .. } = &events[0].body else {
        panic!("{:?}", events[0].body);
    };
    let intended = |id: &str| {
        let asked = events.iter().find_map(|event| match &event.body {
            Body::Effect(EffectEvent::ApprovalRequested {
                call: asked,
                step,
                class,
                schema,
                args,
                args_digest,
                ..
            }) if *asked == call(id) => Some(EffectEvent::Intended {
                call: asked.clone(),
                step: step.clone(),
                target: step.target().clone(),
                class: *class,
                schema: *schema,
                args: *args,
                effect: EffectKey::derive(&key, lineage, step, 0),
                content: ContentKey::derive(&key, step.target(), args_digest),
                upstream_key: None,
                replaces: None,
                directory: None,
                review: None,
            }),
            _ => None,
        });
        asked.unwrap()
    };
    let completed = |id: &str, outcome, will_retry| EffectEvent::Completed {
        call: call(id),
        outcome,
        reason: None,
        will_retry,
        issued: None,
        held: None,
    };
    let reply = store
        .put_blob(run, json!("paid").to_string().as_bytes())
        .unwrap();
    let now = WallMs::new(1_000);
    let epoch = store
        .acquire(run, "gone", now, Duration::from_secs(1))
        .unwrap();
    for effect in [
        intended("c-1"),
        completed("c-1", Outcome::NotSent, true),
        intended("c-2"),
        completed("c-2", Outcome::Ok(reply), false),
    ] {
        let appended = store.append(run, epoch, Body::Effect(effect)).unwrap();
        assert!(matches!(appended, Appended::Recorded(_)));
    }
}

#[tokio::test]
async fn retry_whose_label_another_call_used_meanwhile_is_a_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fixture::at(dir.path());
    let gateway = fx.gateway(&[("fake", 0.0)], &[]);
    let script = r#"
        const pay = () => tw.call("fake.write_once", { n: 1 }, { step: "pay" });
        return await Promise.all([pay(), pay()].map((sent) => sent.catch((err) => err.name)));
    "#;
    let run = sandbox().execute(&gateway, script).await.unwrap().run;
    approve(&gateway, &run, "c-1");
    approve(&gateway, &run, "c-2");
    die_with_c1_waiting_and_c2_done(&dir.path().join("tw.db"), &run);

    let resumed = sandbox().resume(&gateway, &run).await;

    assert_eq!(
        (resumed.map(|report| report.end).unwrap(), fx.call_log()),
        (
            End::Completed(json!(["DuplicateBlocked", "paid"])),
            Vec::<String>::new()
        )
    );
}
