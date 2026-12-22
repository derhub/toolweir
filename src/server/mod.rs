pub mod http;
pub mod watcher;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

use async_trait::async_trait;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ElicitRequestParams,
    ElicitationAction, ElicitationSchema, Implementation, InitializeResult, JsonObject,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool,
};
use rmcp::service::{Peer, RequestContext, RoleServer};
use serde::Deserialize;
use serde_json::Value;

use crate::config::{
    SandboxLimits, SecretScrubber, UpstreamServerConfig, VarlockMode, load_resolved_config,
};
use crate::promotion::approval::tool_call_message;
use crate::promotion::{
    ApprovalDecision, ApprovalGate, NativePromptGate, Promoter, PromotionError, Proposal,
};
use crate::sandbox::{ExecutionPolicies, Sandbox};
use crate::store::{Store, load_active_scripts, load_active_skills};
use crate::types::{AppPaths, ServerName};
use crate::upstream::{
    CircuitBreaker, RateLimiter, RmcpUpstreamPool, UpstreamCaller, UpstreamConnector, UpstreamTool,
    filter_tools,
};

fn load_filtered_cached_tools(
    store: &Store,
    servers_cfg: &BTreeMap<ServerName, UpstreamServerConfig>,
) -> anyhow::Result<Vec<UpstreamTool>> {
    let configured: BTreeSet<String> = servers_cfg.keys().map(ToString::to_string).collect();
    let cached: Vec<UpstreamTool> = store
        .load_cached_tools(&configured)?
        .into_iter()
        .filter_map(UpstreamTool::from_cached_record)
        .collect();
    Ok(filter_tools(servers_cfg, cached))
}

/// Builds the tool catalog of `upstream`: live tools of connected servers, plus the
/// cached schemas of lazy and degraded ones. A lazy server with no cached schemas is
/// connected once to list its tools, so it can be called; the live tools are cached.
pub async fn load_tool_catalog(
    store: &Store,
    servers_cfg: &BTreeMap<ServerName, UpstreamServerConfig>,
    upstream: &dyn UpstreamCaller,
) -> anyhow::Result<Vec<UpstreamTool>> {
    let mut live_tools = upstream.list_tools().await?;
    let configured: BTreeSet<String> = servers_cfg.keys().map(ToString::to_string).collect();
    let cached_servers: BTreeSet<String> = store
        .load_cached_tools(&configured)?
        .into_iter()
        .map(|rec| rec.server)
        .collect();
    let undiscovered: Vec<&ServerName> = servers_cfg
        .iter()
        .filter(|(name, cfg)| cfg.lazy && !cached_servers.contains(name.as_str()))
        .map(|(name, _)| name)
        .filter(|name| !live_tools.iter().any(|t| &t.server == *name))
        .collect();
    for name in undiscovered {
        match upstream.list_server_tools(name).await {
            Ok(tools) => live_tools.extend(tools),
            Err(err) => tracing::warn!(
                server = %name,
                error = %err,
                "lazy server has no cached tools and listing them failed; it stays out of the catalog until a refresh succeeds"
            ),
        }
    }
    merge_and_cache_tools(store, servers_cfg, live_tools)
}

fn merge_and_cache_tools(
    store: &Store,
    servers_cfg: &BTreeMap<ServerName, UpstreamServerConfig>,
    live_tools: Vec<UpstreamTool>,
) -> anyhow::Result<Vec<UpstreamTool>> {
    let refreshed_servers: BTreeSet<String> =
        live_tools.iter().map(|t| t.server.to_string()).collect();
    if !refreshed_servers.is_empty() {
        let records: Vec<_> = live_tools
            .iter()
            .map(UpstreamTool::to_cached_record)
            .collect();
        store.upsert_cached_tools(&refreshed_servers, &records)?;
    }

    let configured: BTreeSet<String> = servers_cfg.keys().map(ToString::to_string).collect();
    let mut merged = live_tools;
    for rec in store.load_cached_tools(&configured)? {
        if refreshed_servers.contains(&rec.server) {
            continue;
        }
        if let Some(tool) = UpstreamTool::from_cached_record(rec) {
            merged.push(tool);
        }
    }
    Ok(filter_tools(servers_cfg, merged))
}

#[derive(Debug, Deserialize)]
struct SearchArgs {
    query: String,
    #[serde(default = "default_search_limit")]
    limit: usize,
}

fn default_search_limit() -> usize {
    10
}

#[derive(Debug, Deserialize)]
struct ExecuteArgs {
    code: String,
}

/// Approval gate that prefers MCP `elicitation/create` on the active client session
/// and falls back to `NativePromptGate` when the client does not advertise elicitation.
pub struct McpElicitationGate {
    peer: Peer<RoleServer>,
    fallback: NativePromptGate,
}

impl McpElicitationGate {
    pub fn new(peer: Peer<RoleServer>) -> Self {
        Self {
            peer,
            fallback: NativePromptGate::new(),
        }
    }
}

impl McpElicitationGate {
    async fn elicit_approval(
        &self,
        message: String,
    ) -> Option<Result<ApprovalDecision, PromotionError>> {
        let supports_elicitation = self
            .peer
            .peer_info()
            .map(|info| info.capabilities.elicitation.is_some())
            .unwrap_or(false);

        if !supports_elicitation {
            return None;
        }

        let schema = match ElicitationSchema::builder()
            .required_bool("approve")
            .optional_string("reason")
            .build()
        {
            Ok(s) => s,
            Err(e) => return Some(Err(PromotionError::GateFailed(e.to_string()))),
        };

        let params = ElicitRequestParams::FormElicitationParams {
            meta: None,
            message,
            requested_schema: schema,
        };

        match self.peer.create_elicitation(params).await {
            Ok(result) => Some(Ok(elicited_decision(
                result.action,
                result.content.as_ref(),
            ))),
            Err(err) => {
                tracing::warn!(error = %err, "MCP elicitation failed; falling back to native gate");
                None
            }
        }
    }
}

/// An accepted form approves only with an explicit `approve: true`.
fn elicited_decision(action: ElicitationAction, content: Option<&Value>) -> ApprovalDecision {
    match action {
        ElicitationAction::Accept => {}
        ElicitationAction::Decline => {
            return ApprovalDecision::Declined {
                reason: Some("declined in MCP client".to_owned()),
            };
        }
        ElicitationAction::Cancel | _ => return ApprovalDecision::Deferred,
    }
    let field = |name| content.and_then(|c| c.get(name));
    if field("approve").and_then(Value::as_bool) == Some(true) {
        return ApprovalDecision::Approved;
    }
    let reason = field("reason")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    ApprovalDecision::Declined { reason }
}

#[async_trait]
impl ApprovalGate for McpElicitationGate {
    async fn request(&self, proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        let message = proposal.approval_message();
        match self.elicit_approval(message).await {
            Some(res) => res,
            None => self.fallback.request(proposal).await,
        }
    }

    async fn confirm_tool_call(
        &self,
        server: &ServerName,
        tool: &str,
        args: &Value,
    ) -> Result<ApprovalDecision, PromotionError> {
        let message = tool_call_message(server, tool, args);
        match self.elicit_approval(message).await {
            Some(res) => res,
            None => self.fallback.confirm_tool_call(server, tool, args).await,
        }
    }
}

/// Hot-reloadable runtime snapshot cloned per `execute` call so no lock is held across `.await`.
#[derive(Clone)]
pub struct RuntimeSnapshot {
    pub limits: SandboxLimits,
    pub scrubber: SecretScrubber,
    pub upstream: Arc<dyn UpstreamCaller>,
    pub tools: Vec<UpstreamTool>,
    pub servers_cfg: BTreeMap<ServerName, UpstreamServerConfig>,
    pub proxy_url: Option<String>,
}

impl RuntimeSnapshot {
    pub fn execution_policies(
        &self,
        circuit_breaker: Arc<CircuitBreaker>,
        rate_limiter: Arc<RateLimiter>,
    ) -> ExecutionPolicies {
        ExecutionPolicies::from_servers(&self.servers_cfg, circuit_breaker, rate_limiter, false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReloadSummary {
    pub scripts_count: usize,
    pub skills_count: usize,
    pub upstreams_reloaded: bool,
    pub tools_count: usize,
}

/// MCP ServerHandler exposing strictly two tools: `search` and `execute`.
#[derive(Clone)]
pub struct ToolweirServer {
    paths: AppPaths,
    store: Arc<Store>,
    sandbox: Arc<Sandbox>,
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    circuit_breaker: Arc<CircuitBreaker>,
    rate_limiter: Arc<RateLimiter>,
    connector: Option<Arc<dyn UpstreamConnector>>,
    gate_override: Option<Arc<dyn ApprovalGate>>,
}

impl ToolweirServer {
    pub async fn initialize(
        paths: AppPaths,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        store: Arc<Store>,
        upstream: Arc<dyn UpstreamCaller>,
        gate_override: Option<Arc<dyn ApprovalGate>>,
    ) -> anyhow::Result<Self> {
        Self::initialize_with_connector(
            paths,
            limits,
            scrubber,
            store,
            upstream,
            BTreeMap::new(),
            None,
            None,
            gate_override,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn initialize_with_connector(
        paths: AppPaths,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        store: Arc<Store>,
        upstream: Arc<dyn UpstreamCaller>,
        servers_cfg: BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<String>,
        connector: Option<Arc<dyn UpstreamConnector>>,
        gate_override: Option<Arc<dyn ApprovalGate>>,
    ) -> anyhow::Result<Self> {
        let scripts = load_active_scripts(&paths)?;
        store.replace_scripts(&scripts)?;

        let skills = load_active_skills(&paths)?;
        store.replace_skills(&skills)?;

        let upstream_tools = load_tool_catalog(&store, &servers_cfg, upstream.as_ref()).await?;
        let index_entries: Vec<_> = upstream_tools
            .iter()
            .map(UpstreamTool::to_index_entry)
            .collect();
        store.replace_tools(&index_entries)?;

        let promotion = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
        let sandbox = Arc::new(Sandbox::new(
            paths.clone(),
            limits.clone(),
            scrubber.clone(),
            Arc::clone(&store),
            Arc::clone(&upstream),
            promotion,
        ));
        let snapshot = Arc::new(RwLock::new(RuntimeSnapshot {
            limits,
            scrubber,
            upstream,
            tools: upstream_tools,
            servers_cfg,
            proxy_url,
        }));

        Ok(Self {
            paths,
            store,
            sandbox,
            snapshot,
            circuit_breaker: Arc::new(CircuitBreaker::new()),
            rate_limiter: Arc::new(RateLimiter::new()),
            connector,
            gate_override,
        })
    }

    /// Starts the server immediately from SQLite-cached tool schemas without blocking on
    /// upstream connections. Call `refresh_upstreams_once` in the background to connect live.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_deferred(
        paths: AppPaths,
        limits: SandboxLimits,
        scrubber: SecretScrubber,
        store: Arc<Store>,
        servers_cfg: BTreeMap<ServerName, UpstreamServerConfig>,
        proxy_url: Option<String>,
        connector: Arc<dyn UpstreamConnector>,
        gate_override: Option<Arc<dyn ApprovalGate>>,
    ) -> anyhow::Result<Self> {
        let scripts = load_active_scripts(&paths)?;
        store.replace_scripts(&scripts)?;

        let skills = load_active_skills(&paths)?;
        store.replace_skills(&skills)?;

        let cached_tools = load_filtered_cached_tools(&store, &servers_cfg)?;
        let index_entries: Vec<_> = cached_tools
            .iter()
            .map(UpstreamTool::to_index_entry)
            .collect();
        store.replace_tools(&index_entries)?;

        let lazy_upstream: Arc<dyn UpstreamCaller> = Arc::new(
            RmcpUpstreamPool::new_lazy(&servers_cfg, proxy_url.as_deref())
                .with_scrubber(scrubber.clone()),
        );
        let promotion = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));
        let sandbox = Arc::new(Sandbox::new(
            paths.clone(),
            limits.clone(),
            scrubber.clone(),
            Arc::clone(&store),
            Arc::clone(&lazy_upstream),
            promotion,
        ));
        let snapshot = Arc::new(RwLock::new(RuntimeSnapshot {
            limits,
            scrubber,
            upstream: lazy_upstream,
            tools: cached_tools,
            servers_cfg,
            proxy_url,
        }));

        Ok(Self {
            paths,
            store,
            sandbox,
            snapshot,
            circuit_breaker: Arc::new(CircuitBreaker::new()),
            rate_limiter: Arc::new(RateLimiter::new()),
            connector: Some(connector),
            gate_override,
        })
    }

    /// Connects configured upstreams using the server's connector, merges live tools with
    /// cached schemas for lazy/degraded servers, updates SQLite FTS5, and swaps the snapshot.
    pub async fn refresh_upstreams_once(&self) -> anyhow::Result<usize> {
        let Some(connector) = &self.connector else {
            return Ok(self.current_tools().len());
        };
        let (servers_cfg, proxy_url, scrubber) = {
            let guard = self
                .snapshot
                .read()
                .map_err(|_| anyhow::anyhow!("runtime snapshot poisoned"))?;
            (
                guard.servers_cfg.clone(),
                guard.proxy_url.clone(),
                guard.scrubber.clone(),
            )
        };

        let new_upstream = connector
            .connect_scrubbed(&servers_cfg, proxy_url.as_deref(), &scrubber)
            .await?;
        let merged = load_tool_catalog(&self.store, &servers_cfg, new_upstream.as_ref()).await?;
        let entries: Vec<_> = merged.iter().map(UpstreamTool::to_index_entry).collect();
        let count = merged.len();

        {
            let mut guard = self
                .snapshot
                .write()
                .map_err(|_| anyhow::anyhow!("runtime snapshot poisoned"))?;
            // A reload during the connect makes this pool stale.
            if guard.servers_cfg == servers_cfg && guard.proxy_url == proxy_url {
                self.store.replace_tools(&entries)?;
                guard.upstream = new_upstream;
                guard.tools = merged;
                return Ok(count);
            }
        }
        new_upstream.shutdown().await;
        Ok(self.current_tools().len())
    }

    pub fn current_limits(&self) -> SandboxLimits {
        self.read_snapshot().limits.clone()
    }

    pub fn current_tools(&self) -> Vec<UpstreamTool> {
        self.read_snapshot().tools.clone()
    }

    /// The snapshot is only ever assigned field by field, so it stays readable after a
    /// writer panicked.
    fn read_snapshot(&self) -> RwLockReadGuard<'_, RuntimeSnapshot> {
        self.snapshot.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gracefully shuts down all connected upstream MCP clients.
    pub async fn shutdown(&self) {
        let upstream = Arc::clone(&self.read_snapshot().upstream);
        upstream.shutdown().await;
    }

    /// Reloads active `scripts/`, `skills/`, and `config.toml` (limits, scrubber, and
    /// upstream MCP servers when `[servers.*]` or proxy settings change) atomically.
    /// Never reads `staging/`. On any error, preserves the previous valid snapshot.
    pub async fn reload_from_disk_async(&self) -> anyhow::Result<ReloadSummary> {
        let scripts = load_active_scripts(&self.paths)?;
        let skills = load_active_skills(&self.paths)?;
        self.store.replace_scripts(&scripts)?;
        self.store.replace_skills(&skills)?;

        let prev = self
            .snapshot
            .read()
            .map_err(|_| anyhow::anyhow!("runtime snapshot poisoned"))?
            .clone();

        let mut upstreams_reloaded = false;
        let mut tools_count = prev.tools.len();

        // Loaded even with no config file: a deleted one or a deleted overlay must
        // take its servers and limits with it.
        let (cfg, scrubber) = load_resolved_config(&self.paths, None)?;
        let new_proxy = (cfg.varlock.mode == VarlockMode::Proxy)
            .then_some(cfg.varlock.proxy_url.clone())
            .flatten();

        let upstreams_changed = cfg.servers != prev.servers_cfg || new_proxy != prev.proxy_url;

        if upstreams_changed && let Some(connector) = &self.connector {
            // Two-phase atomic swap: connect and list_tools before mutating live state.
            let new_upstream = connector
                .connect_scrubbed(&cfg.servers, new_proxy.as_deref(), &scrubber)
                .await?;
            let new_tools =
                load_tool_catalog(&self.store, &cfg.servers, new_upstream.as_ref()).await?;
            let entries: Vec<_> = new_tools.iter().map(UpstreamTool::to_index_entry).collect();
            tools_count = new_tools.len();

            let mut guard = self
                .snapshot
                .write()
                .map_err(|_| anyhow::anyhow!("runtime snapshot poisoned"))?;
            // Under the lock, so a concurrent refresh cannot index over these tools.
            self.store.replace_tools(&entries)?;
            guard.limits = cfg.sandbox;
            guard.scrubber = scrubber;
            guard.upstream = new_upstream;
            guard.tools = new_tools;
            guard.servers_cfg = cfg.servers;
            guard.proxy_url = new_proxy;
            upstreams_reloaded = true;
        } else {
            let mut guard = self
                .snapshot
                .write()
                .map_err(|_| anyhow::anyhow!("runtime snapshot poisoned"))?;
            guard.limits = cfg.sandbox;
            guard.scrubber = scrubber;
            guard.servers_cfg = cfg.servers;
        }

        Ok(ReloadSummary {
            scripts_count: scripts.len(),
            skills_count: skills.len(),
            upstreams_reloaded,
            tools_count,
        })
    }

    fn exposed_tools() -> Vec<Tool> {
        let search_schema: JsonObject = rmcp::object!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query matching saved scripts, skills, or upstream MCP tools"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum number of results to return (default 10)"
                }
            },
            "required": ["query"]
        });

        let execute_schema: JsonObject = rmcp::object!({
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "JavaScript body executed inside an isolated sandbox with async mcp.*, scripts.*, toolweir.propose(...), toolweir.workflow(runId, body) for durable runs (wrap every side effect in ctx.run), and console.log"
                }
            },
            "required": ["code"]
        });

        vec![
            Tool::new(
                "search",
                "Search saved scripts, skills, and upstream MCP tool signatures",
                search_schema,
            ),
            Tool::new(
                "execute",
                "Execute JavaScript inside an isolated sandbox with mcp.*, scripts.*, toolweir.propose(...), toolweir.workflow(runId, body), and console.log",
                execute_schema,
            ),
        ]
    }
}

impl ServerHandler for ToolweirServer {
    fn get_info(&self) -> InitializeResult {
        let mut info = InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(
                "Use `search` to discover scripts, skills, and upstream MCP tool signatures, then run JS workflows via `execute`. For a run that must survive suspension and replay, use `toolweir.workflow(runId, async (ctx) => ...)` and put every side effect in `ctx.run(name, fn)`.",
            );
        info.server_info = Implementation::new("toolweir", env!("CARGO_PKG_VERSION"));
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(Self::exposed_tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args_val = Value::Object(request.arguments.unwrap_or_default());

        match request.name.as_ref() {
            "search" => self.handle_search(args_val),
            "execute" => self.handle_execute(args_val, &context).await,
            other => Err(McpError::invalid_params(
                format!("unknown tool {other:?}; only 'search' and 'execute' are exposed"),
                None,
            )),
        }
    }
}

impl ToolweirServer {
    fn handle_search(&self, args_val: Value) -> Result<CallToolResponse, McpError> {
        let args: SearchArgs = serde_json::from_value(args_val).map_err(|e| {
            McpError::invalid_params(format!("invalid search arguments: {e}"), None)
        })?;
        let hits = self
            .store
            .search(&args.query, args.limit)
            .map_err(|e| McpError::internal_error(format!("search failed: {e}"), None))?;
        let encode_error = |e: serde_json::Error| {
            McpError::internal_error(format!("failed to encode search results: {e}"), None)
        };
        let payload = serde_json::to_string_pretty(&hits).map_err(encode_error)?;
        let raw_bytes = serde_json::to_vec(&self.read_snapshot().tools)
            .map_err(encode_error)?
            .len();
        // Telemetry only: the search itself succeeded.
        if let Err(err) = self
            .store
            .record_context_saving("search", raw_bytes, payload.len())
        {
            tracing::warn!(error = %err, "failed to record the context saving");
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(payload)]).into())
    }

    async fn handle_execute(
        &self,
        args_val: Value,
        context: &RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args: ExecuteArgs = serde_json::from_value(args_val).map_err(|e| {
            McpError::invalid_params(format!("invalid execute arguments: {e}"), None)
        })?;
        let gate: Arc<dyn ApprovalGate> = match &self.gate_override {
            Some(g) => Arc::clone(g),
            None => Arc::new(McpElicitationGate::new(context.peer.clone())),
        };
        let snap = self
            .snapshot
            .read()
            .map_err(|_| McpError::internal_error("runtime snapshot poisoned", None))?
            .clone();

        let policies = snap.execution_policies(
            Arc::clone(&self.circuit_breaker),
            Arc::clone(&self.rate_limiter),
        );
        match self
            .sandbox
            .execute_with_snapshot(
                &args.code,
                snap.limits,
                snap.scrubber,
                snap.upstream,
                policies,
                snap.tools,
                gate,
            )
            .await
        {
            Ok(output) => {
                let payload = serde_json::to_string_pretty(&output).map_err(|e| {
                    McpError::internal_error(format!("failed to encode the result: {e}"), None)
                })?;
                Ok(CallToolResult::success(vec![ContentBlock::text(payload)]).into())
            }
            Err(err) => Ok(CallToolResult::error(vec![ContentBlock::text(err.to_string())]).into()),
        }
    }
}
