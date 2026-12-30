#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;

use serde_json::json;
use tw_model::{
    ArgsDigest, BlobRef, Body, CallId, Class, ContentKey, DigestKey, EffectEvent, EffectKey,
    LineageId, MasterKey, Mode, PolicyHash, RuleId, RunId, SchemaHash, ScriptHash, Seed,
    ServerName, StepKey, StepLabel, Target, ToolName, WallMs,
};
use tw_store::{Appended, Epoch, Store};

pub const TTL: Duration = Duration::from_secs(30);

pub fn run_id(raw: &str) -> RunId {
    RunId::parse(raw).unwrap()
}

pub fn call_id(raw: &str) -> CallId {
    CallId::parse(raw).unwrap()
}

pub fn lineage(raw: &str) -> LineageId {
    LineageId::parse(raw).unwrap()
}

pub fn target() -> Target {
    Target::Tool {
        server: ServerName::parse("github").unwrap(),
        tool: ToolName::parse("create_issue").unwrap(),
    }
}

pub fn master() -> MasterKey {
    MasterKey::from_bytes([4; 32])
}

pub fn key() -> DigestKey {
    DigestKey::from_bytes([3; 32])
}

pub fn step() -> StepKey {
    StepKey::Labeled {
        target: target(),
        label: StepLabel::parse("open:1").unwrap(),
    }
}

pub fn effect_key(lineage: &LineageId, attempt: u32) -> EffectKey {
    EffectKey::derive(&key(), lineage, &step(), attempt)
}

pub fn run_started(lineage: &LineageId) -> Body {
    Body::RunStarted {
        runtime: None,
        source: None,
        script: ScriptHash::of(b"tw.call(t, a)"),
        input: BlobRef::new(0),
        mode: Mode::Live,
        seed: Seed::from_bytes([0; 32]),
        policy: PolicyHash::of(b""),
        lineage: lineage.clone(),
        origin: None,
    }
}

pub fn content_key() -> ContentKey {
    let args = ArgsDigest::compute(&key(), &json!({"title": "t"}));
    ContentKey::derive(&key(), &target(), &args)
}

pub fn unknown(call: &str) -> Body {
    Body::Effect(EffectEvent::Unknown {
        call: call_id(call),
        cause: tw_model::UnknownCause::Timeout,
    })
}

pub fn intended_write(call: &str, effect: EffectKey) -> Body {
    Body::Effect(EffectEvent::Intended {
        review: None,
        call: call_id(call),
        step: step(),
        target: target(),
        class: Class::Write,
        schema: SchemaHash::of_tool(None, &json!({})),
        args: BlobRef::new(0),
        effect,
        content: content_key(),
        upstream_key: None,
        replaces: None,
        directory: None,
    })
}

pub fn denied(call: &str) -> Body {
    Body::Effect(EffectEvent::Denied {
        issued: None,
        call: call_id(call),
        rule: RuleId::parse("policy:deny").unwrap(),
    })
}

/// Opens a store at `path`, leases `run` to `owner`, and appends its `RunStarted`.
pub fn start_run(path: &Path, run: &RunId, owner: &str, lineage: &LineageId) -> (Store, Epoch) {
    let mut store = Store::open(path, &master(), &key()).unwrap();
    let epoch = store.acquire(run, owner, WallMs::new(1_000), TTL).unwrap();
    recorded(store.append(run, epoch, run_started(lineage)).unwrap());
    (store, epoch)
}

pub fn recorded(appended: Appended) -> tw_model::Event {
    match appended {
        Appended::Recorded(event) => event,
        refused => panic!("append was refused: {refused:?}"),
    }
}

pub fn completed_ok(call: &str) -> Body {
    Body::Effect(EffectEvent::Completed {
        reason: None,
        will_retry: false,
        issued: None,
        held: None,
        call: call_id(call),
        outcome: tw_model::Outcome::Ok(BlobRef::new(0)),
    })
}

pub fn completed_not_sent(call: &str) -> Body {
    Body::Effect(EffectEvent::Completed {
        reason: None,
        will_retry: false,
        issued: None,
        held: None,
        call: call_id(call),
        outcome: tw_model::Outcome::NotSent,
    })
}
