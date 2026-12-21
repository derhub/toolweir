use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use tempfile::tempdir;
use toolweir::config::{SandboxLimits, SecretScrubber};
use toolweir::promotion::{ApprovalDecision, ApprovalGate, Promoter, PromotionError, Proposal};
use toolweir::sandbox::{ExecutionPolicies, Sandbox};
use toolweir::store::Store;
use toolweir::types::{AppPaths, ServerName};
use toolweir::upstream::{UpstreamCaller, UpstreamError, UpstreamTool};

struct SpyUpstream {
    calls: AtomicUsize,
}

#[async_trait]
impl UpstreamCaller for SpyUpstream {
    async fn list_tools(&self) -> Result<Vec<UpstreamTool>, UpstreamError> {
        Ok(vec![UpstreamTool {
            server: ServerName::parse("stripe").unwrap(),
            name: "charge_card".to_owned(),
            description: "Charge a customer".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }

    async fn call_tool(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, UpstreamError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!({ "charged": true }))
    }
}

struct DeferGate;

#[async_trait]
impl ApprovalGate for DeferGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Deferred)
    }
}

#[tokio::test]
async fn sandbox_kv_persists_across_runs_scrubs_secrets_and_supports_helpers() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let upstream: Arc<dyn UpstreamCaller> = Arc::new(SpyUpstream {
        calls: AtomicUsize::new(0),
    });
    let tools = upstream.list_tools().await.unwrap();
    let scrubber = SecretScrubber::new(["sk_secret_kv_1234"]);
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        scrubber,
        store,
        upstream,
        promoter,
    );

    let r1 = sandbox
        .execute(
            r#"
            toolweir.kv.set("sync:cursor", { page: 3, leaked: "sk_secret_kv_1234" }, 3600);
            toolweir.kv.set("sync:etag", "abc", 3600);
            await toolweir.sleep(10);
            const encoded = btoa("hello toolweir");
            const decoded = atob(encoded);
            return { encoded, decoded, keys: toolweir.kv.list("sync:") };
            "#,
            tools.clone(),
            Arc::new(DeferGate),
        )
        .await
        .expect("run 1");

    assert_eq!(r1.value["encoded"], json!("aGVsbG8gdG9vbHdlaXI="));
    assert_eq!(r1.value["decoded"], json!("hello toolweir"));
    assert_eq!(r1.value["keys"], json!(["sync:cursor", "sync:etag"]));

    let r2 = sandbox
        .execute(
            r#"
            const cur = toolweir.kv.get("sync:cursor");
            const deleted = toolweir.kv.delete("sync:etag");
            const after = toolweir.kv.get("sync:etag");
            return { cur, deleted, after };
            "#,
            tools,
            Arc::new(DeferGate),
        )
        .await
        .expect("run 2");

    assert_eq!(
        r2.value["cur"],
        json!({ "page": 3, "leaked": "[REDACTED]" })
    );
    assert_eq!(r2.value["deleted"], json!(true));
    assert_eq!(r2.value["after"], json!(null));
}

#[tokio::test]
async fn dry_run_mode_intercepts_upstream_calls_without_side_effects() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    paths.ensure_dirs().expect("dirs");

    let store = Arc::new(Store::open(&paths.db_file()).expect("store"));
    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
    let spy = Arc::new(SpyUpstream {
        calls: AtomicUsize::new(0),
    });
    let tools = spy.list_tools().await.unwrap();
    let sandbox = Sandbox::new(
        paths,
        SandboxLimits::default(),
        SecretScrubber::new(Vec::<String>::new()),
        store,
        spy.clone(),
        promoter,
    );

    let out = sandbox
        .execute_with_snapshot(
            "return await mcp.stripe.charge_card({ amount: 500 });",
            SandboxLimits::default(),
            SecretScrubber::new(Vec::<String>::new()),
            spy.clone(),
            ExecutionPolicies {
                dry_run: true,
                ..ExecutionPolicies::default()
            },
            tools,
            Arc::new(DeferGate),
        )
        .await
        .expect("dry run");

    assert_eq!(spy.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        out.value,
        json!({
            "__dry_run": true,
            "server": "stripe",
            "tool": "charge_card",
            "args": { "amount": 500 }
        })
    );
    assert_eq!(out.calls, vec!["mcp.stripe.charge_card".to_owned()]);
}
