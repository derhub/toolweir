#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Fixture, approve, sandbox};
use serde_json::json;
use tw_sandbox::{End, GUEST_MODULE, Sandbox, SandboxError};
use wasmtime::{Engine, Module};

/// A valid module that is no guest: no imports, no exports.
const EMPTY_MODULE: &[u8] = b"\0asm\x01\0\0\0";

#[test]
fn guest_imports_minimal() {
    let module = Module::new(&Engine::default(), GUEST_MODULE).unwrap();
    let mut imports: Vec<_> = module
        .imports()
        .map(|import| format!("{}.{}", import.module(), import.name()))
        .collect();
    imports.sort();

    assert_eq!(
        imports,
        ["env.__rquickjs_host_now_us", "tw.tw_log", "tw.tw_submit"]
    );
}

#[tokio::test]
async fn fs_adds_no_guest_import() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[], &[]);
    let module = Module::new(&Engine::default(), GUEST_MODULE).unwrap();
    let from_wasi = module
        .imports()
        .filter(|import| import.module().starts_with("wasi"))
        .count();

    let report = sandbox()
        .execute(&gateway, "return Object.keys(tw.fs)")
        .await
        .unwrap();

    assert_eq!(
        (report.end, from_wasi, module.imports().count()),
        (End::Completed(json!(["read", "write"])), 0, 3)
    );
}

/// Every run records the module's hash, so the bytes must not depend on the checkout.
#[test]
fn guest_module_holds_no_machine_path() {
    let text = String::from_utf8_lossy(GUEST_MODULE);
    let root = env!("CARGO_MANIFEST_DIR").trim_end_matches("/crates/tw-sandbox");
    let home = std::env::home_dir().unwrap();

    assert_eq!(
        [root, home.to_str().unwrap()].map(|path| text.contains(path)),
        [false, false]
    );
}

#[tokio::test]
async fn resume_uses_recorded_module() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = Fixture::at(dir.path()).gateway(&[("fake", 0.0)], &[]);
    let script = r#"await tw.call("fake.write_once"); return "on module A";"#;
    let run = sandbox().execute(&gateway, script).await.unwrap().run;
    approve(&gateway, &run, "c-1");
    let upgraded = Sandbox::with_module(EMPTY_MODULE.to_vec(), |_| {}).unwrap();

    let new_run = upgraded.execute(&gateway, script).await.unwrap_err();
    let resumed = upgraded.resume(&gateway, &run).await.unwrap();

    let SandboxError::Interrupted { source, .. } = new_run else {
        panic!("the run had started: {new_run}");
    };
    assert_eq!(
        source.to_string(),
        "script engine setup failed: the guest module exports no memory"
    );
    assert_eq!(resumed.end, End::Completed(json!("on module A")));
}
