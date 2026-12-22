//! The one per-server policy every `mcp.*` upstream call passes through.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::config::{
    CircuitBreakerConfig, RetryPolicy, SecretScrubber, ToolFilter, UpstreamServerConfig,
};
use crate::promotion::{ApprovalDecision, ApprovalGate};
use crate::types::ServerName;
use crate::upstream::{CircuitBreaker, RateLimiter, UpstreamCaller, UpstreamError};

/// Call policy for one upstream server.
#[derive(Debug, Clone, Default)]
pub struct ServerCallPolicy {
    pub retry: RetryPolicy,
    pub circuit_breaker: CircuitBreakerConfig,
    pub max_calls_per_minute: u32,
    /// Only `confirm_tools` is read when calling upstream.
    pub tool_filter: ToolFilter,
}

/// Per-server policies plus the breaker and limiter state shared across runs.
#[derive(Clone, Default)]
pub struct ExecutionPolicies {
    /// A server absent from the map gets the default policy.
    pub servers: BTreeMap<ServerName, ServerCallPolicy>,
    pub circuit_breaker: Arc<CircuitBreaker>,
    pub rate_limiter: Arc<RateLimiter>,
    pub dry_run: bool,
}

impl ExecutionPolicies {
    /// Builds the per-server map from the configured upstream servers.
    pub fn from_servers(
        servers: &BTreeMap<ServerName, UpstreamServerConfig>,
        circuit_breaker: Arc<CircuitBreaker>,
        rate_limiter: Arc<RateLimiter>,
        dry_run: bool,
    ) -> Self {
        let servers = servers
            .iter()
            .map(|(name, cfg)| {
                let policy = ServerCallPolicy {
                    retry: cfg.retry,
                    circuit_breaker: cfg.circuit_breaker,
                    max_calls_per_minute: cfg.max_calls_per_minute,
                    tool_filter: cfg.tool_filter.clone(),
                };
                (name.clone(), policy)
            })
            .collect();
        Self {
            servers,
            circuit_breaker,
            rate_limiter,
            dry_run,
        }
    }
}

/// One upstream request; re-dispatched on every retry attempt.
pub(crate) enum UpstreamOp {
    CallTool { tool: String, args: Value },
    ListResources,
    ReadResource { uri: String },
    ListPrompts,
    GetPrompt { name: String, args: Value },
}

impl UpstreamOp {
    /// Name of the operation under `mcp.<server>.`.
    pub(crate) fn label(&self) -> &str {
        match self {
            Self::CallTool { tool, .. } => tool,
            Self::ListResources => "$resources.list",
            Self::ReadResource { .. } => "$resources.read",
            Self::ListPrompts => "$prompts.list",
            Self::GetPrompt { .. } => "$prompts.get",
        }
    }

    /// Reads have no side effects, so sending one twice is safe. Every tool call counts as a
    /// write: upstream tool annotations are not trusted.
    fn is_read(&self) -> bool {
        !matches!(self, Self::CallTool { .. })
    }

    fn args(&self) -> Value {
        match self {
            Self::CallTool { args, .. } => args.clone(),
            Self::ListResources | Self::ListPrompts => json!({}),
            Self::ReadResource { uri } => json!({ "uri": uri }),
            Self::GetPrompt { name, args } => json!({ "name": name, "args": args }),
        }
    }
}

/// Applies dry-run, circuit breaker, rate limit, confirmation, retry, timeout,
/// concurrency and scrubbing, in that order, to upstream calls of one sandbox run.
/// A tool call that may have reached the server is never resent; only reads and requests
/// that failed before being sent are retried.
/// Every attempt, retries included, takes a rate-limit slot; tool-level errors are
/// neither retried nor counted as breaker failures.
pub(crate) struct CallGuard {
    pub(crate) policies: Arc<ExecutionPolicies>,
    pub(crate) caller: Arc<dyn UpstreamCaller>,
    pub(crate) gate: Arc<dyn ApprovalGate>,
    pub(crate) scrubber: SecretScrubber,
    pub(crate) semaphore: Arc<Semaphore>,
    pub(crate) timeout_ms: u64,
}

impl CallGuard {
    pub(crate) async fn call(&self, server: &ServerName, op: UpstreamOp) -> Result<Value, String> {
        let label = op.label();
        if self.policies.dry_run {
            return Ok(json!({
                "__dry_run": true,
                "server": server.to_string(),
                "tool": label,
                "args": self.scrubber().scrub_json(&op.args()),
            }));
        }

        let policy = self
            .policies
            .servers
            .get(server)
            .cloned()
            .unwrap_or_default();

        if let Err(remaining_ms) = self
            .policies
            .circuit_breaker
            .check_allowed(server, policy.circuit_breaker)
        {
            return Err(format!(
                "circuit breaker open for server '{server}'; retry after {remaining_ms}ms"
            ));
        }
        // The first attempt takes its rate-limit slot before the approval prompt, so an
        // exhausted limit fails without asking the operator.
        self.take_rate_slot(server, &policy)?;

        if let UpstreamOp::CallTool { tool, args } = &op
            && policy.tool_filter.requires_confirmation(tool)
        {
            self.confirm(server, tool, args).await?;
        }

        let total_attempts = policy.retry.max_retries.saturating_add(1);

        for attempt in 0..total_attempts {
            if attempt > 0
                && let Err(refused) = self.take_rate_slot(server, &policy)
            {
                // The retryable failure that led here is this call's outcome.
                self.policies
                    .circuit_breaker
                    .record_failure(server, policy.circuit_breaker);
                return Err(refused);
            }
            let permit = Arc::clone(&self.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| "upstream concurrency limiter closed".to_owned())?;
            let timed = tokio::time::timeout(
                Duration::from_millis(self.timeout_ms),
                self.dispatch(server, &op),
            )
            .await;
            drop(permit);

            let (err_msg, retryable) = match timed {
                Ok(Ok(val)) => {
                    self.policies
                        .circuit_breaker
                        .record_success(server, policy.circuit_breaker);
                    return Ok(self.scrubber().scrub_json(&val));
                }
                // The server answered, so it counts as healthy and the call is not repeated.
                Ok(Err(err @ UpstreamError::ToolError { .. })) => {
                    self.policies
                        .circuit_breaker
                        .record_success(server, policy.circuit_breaker);
                    return Err(self.scrubber().scrub_str(&err.to_string()));
                }
                Ok(Err(err @ UpstreamError::UnknownServer(_))) => {
                    return Err(self.scrubber().scrub_str(&err.to_string()));
                }
                // Connect and HTTP transport setup errors are raised before the request is sent.
                Ok(Err(
                    err @ (UpstreamError::Connect { .. } | UpstreamError::HttpFailed { .. }),
                )) => (self.scrubber().scrub_str(&err.to_string()), true),
                Ok(Err(err @ UpstreamError::CallFailed { .. })) => {
                    (self.scrubber().scrub_str(&err.to_string()), op.is_read())
                }
                Err(_) => (
                    format!(
                        "upstream call mcp.{server}.{label} timed out after {}ms",
                        self.timeout_ms
                    ),
                    op.is_read(),
                ),
            };

            if !retryable || attempt + 1 == total_attempts {
                self.policies
                    .circuit_breaker
                    .record_failure(server, policy.circuit_breaker);
                return Err(err_msg);
            }

            let backoff_ms = policy
                .retry
                .retry_backoff_ms
                .saturating_mul(1u64 << attempt.min(10))
                .min(30_000);
            if backoff_ms > 0 {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
        }

        Err(format!("upstream call mcp.{server}.{label} failed"))
    }

    /// Records one upstream request against the server's per-minute limit.
    fn take_rate_slot(&self, server: &ServerName, policy: &ServerCallPolicy) -> Result<(), String> {
        self.policies
            .rate_limiter
            .check_and_record(server, policy.max_calls_per_minute)
            .map_err(|limit| {
                format!("rate limit exceeded for server '{server}' (max {limit} calls/min)")
            })
    }

    /// The run's scrubber plus credentials the upstream obtained since the run started.
    fn scrubber(&self) -> SecretScrubber {
        let live = self.caller.secrets();
        if live.is_empty() {
            return self.scrubber.clone();
        }
        self.scrubber.clone().with_extra(live)
    }

    async fn confirm(&self, server: &ServerName, tool: &str, args: &Value) -> Result<(), String> {
        let decision = self
            .gate
            .confirm_tool_call(server, tool, &self.scrubber().scrub_json(args))
            .await
            .map_err(|e| format!("approval gate failed for mcp.{server}.{tool}: {e}"))?;
        match decision {
            ApprovalDecision::Approved => Ok(()),
            ApprovalDecision::Declined { reason } => {
                let detail = reason.unwrap_or_else(|| "declined by operator".to_owned());
                Err(format!(
                    "upstream call mcp.{server}.{tool} rejected: {detail}"
                ))
            }
            ApprovalDecision::Deferred => Err(format!(
                "upstream call mcp.{server}.{tool} requires operator approval (deferred)"
            )),
        }
    }

    async fn dispatch(&self, server: &ServerName, op: &UpstreamOp) -> Result<Value, UpstreamError> {
        match op {
            UpstreamOp::CallTool { tool, args } => {
                self.caller.call_tool(server, tool, args.clone()).await
            }
            UpstreamOp::ListResources => self.caller.list_resources(server).await,
            UpstreamOp::ReadResource { uri } => self.caller.read_resource(server, uri).await,
            UpstreamOp::ListPrompts => self.caller.list_prompts(server).await,
            UpstreamOp::GetPrompt { name, args } => {
                self.caller.get_prompt(server, name, args.clone()).await
            }
        }
    }
}
