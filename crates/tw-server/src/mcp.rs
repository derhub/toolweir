//! The MCP server an agent talks to: `search` finds tools, `execute` runs a script. The
//! agent gets no way to approve, resolve, or change policy; those are CLI commands.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, ServiceExt};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tw_model::HTTP_TOKEN_ENV;
use tw_sandbox::Sandbox;

use crate::cli::{
    Paths, escape_control, note, open_gateway, read_optional, refuse_plaintext_secrets,
};
use crate::search::{Hit, Index};
use crate::{http, script};

/// How long a listing of the upstream servers is reused.
const CATALOG_TTL: Duration = Duration::from_secs(60);
/// Scripts one server runs at once; more wait.
const MAX_RUNS: u32 = 8;
/// How long shutdown waits for running scripts. Killing one mid-call would leave the
/// call's outcome unknown; whatever is cut off can be resumed.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Answers for work whose thread panicked. The sandbox catches a panic of a started run and
/// names it; what is left here is a panic outside of that.
const SEARCH_LOST: &str = "the search ended unexpectedly";
const RUN_LOST: &str = "the run ended unexpectedly. Do not execute the script again: that would repeat the writes it sent. Ask the user to find the run with tw runs list and continue it with: tw resume <run>";

const INSTRUCTIONS: &str = "Use `search` to find upstream tools and their call signatures, then `execute` one JavaScript program that calls them with tw.call.";
const EXECUTE: &str = "Run JavaScript as the body of an async function; `return` a JSON value. \
Available: await tw.call(\"server.tool\", args, { step? }), tw.read(server, uri), \
tw.prompt(server, name, args), tw.fs.read(root, path) and tw.fs.write(root, path, text, { step? }) for \
text files in the roots the user's policy names, tw.secret(name) as an argument value, console.log. There is no \
other I/O and no timer. Failed calls throw: ToolError (.result holds the reply), ToolDenied, \
NotSent, DuplicateBlocked. The answer has the run id and a status. For awaiting_approval ask the \
user to run `tw approve <run> <call>`, for needs_resolution `tw resolve <run> <call> done|not-done`; \
the script then continues where it stopped, so do not execute it again. For interrupted ask the \
user to run the `tw resume <run>` it names; executing again would repeat the writes. \
With dryRun: true reads are sent and writes are not: `writes` lists each write that would have been \
sent, and the script gets a stand-in result for it.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    #[serde(default)]
    query: String,
    #[serde(default = "default_limit")]
    limit: u32,
}

const fn default_limit() -> u32 {
    10
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecuteArgs {
    code: String,
    #[serde(default, rename = "dryRun")]
    dry_run: bool,
}

/// The search index of one catalog, valid while the configuration it was built from is.
struct Indexed {
    index: Index,
    unavailable: Vec<String>,
    config: [String; 2],
    built: Instant,
}

impl Indexed {
    fn is_current(&self, config: &[String; 2]) -> bool {
        self.config == *config && self.built.elapsed() < CATALOG_TTL
    }

    fn answer(&self, args: &SearchArgs) -> Result<Value> {
        let tools: Vec<Hit> = self.index.search(&args.query, args.limit)?;
        Ok(json!({ "tools": tools, "unavailableServers": self.unavailable }))
    }
}

#[derive(Clone)]
pub(crate) struct Server {
    paths: Paths,
    sandbox: Arc<Sandbox>,
    indexed: Arc<Mutex<Option<Indexed>>>,
    runs: Arc<Semaphore>,
}

/// Serves until the client disconnects (stdio) or a shutdown signal arrives (HTTP).
pub(crate) async fn serve(
    paths: Paths,
    http: Option<SocketAddr>,
    allow_non_loopback: bool,
) -> Result<()> {
    let server = Server {
        paths,
        sandbox: Arc::new(script::sandbox()?),
        indexed: Arc::default(),
        runs: Arc::new(Semaphore::new(MAX_RUNS as usize)),
    };
    let served = match http {
        Some(addr) => {
            let token = std::env::var(HTTP_TOKEN_ENV).ok();
            http::serve(addr, allow_non_loopback, token, server.clone()).await
        }
        None => serve_stdio(server.clone()).await,
    };
    let idle = server.runs.acquire_many(MAX_RUNS);
    if tokio::time::timeout(SHUTDOWN_GRACE, idle).await.is_err() {
        note("tw: stopping while scripts still run; continue them with tw resume <run>");
    }
    served
}

async fn serve_stdio(server: Server) -> Result<()> {
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .context("failed to start the MCP server on stdio")?;
    service.waiting().await?;
    Ok(())
}

impl Server {
    async fn search(&self, args: SearchArgs) -> Result<Value> {
        let read = |file| read_optional(&self.paths.config.join(file));
        let config = [read("servers.toml")?, read("policy.toml")?];
        if let Some(indexed) = &*self.indexed.lock().unwrap_or_else(PoisonError::into_inner)
            && indexed.is_current(&config)
        {
            return indexed.answer(&args);
        }
        let paths = self.paths.clone();
        let catalog = on_own_thread(None, SEARCH_LOST, move || async move {
            Ok(open_gateway(&paths, false)?.catalog().await)
        })
        .await?;
        for (server, reason) in &catalog.unavailable {
            note(&format!(
                "tw: cannot list {server}: {}",
                escape_control(reason)
            ));
        }
        let indexed = Indexed {
            index: Index::build(&catalog)?,
            unavailable: catalog
                .unavailable
                .iter()
                .map(|(server, _)| server.to_string())
                .collect(),
            config,
            built: Instant::now(),
        };
        let answer = indexed.answer(&args);
        *self.indexed.lock().unwrap_or_else(PoisonError::into_inner) = Some(indexed);
        answer
    }

    /// Runs the script to its end or suspension, even when the client stops waiting.
    async fn execute(&self, args: ExecuteArgs) -> Result<script::ExecuteResult> {
        let permit = Arc::clone(&self.runs).acquire_owned().await?;
        let (paths, sandbox) = (self.paths.clone(), Arc::clone(&self.sandbox));
        on_own_thread(Some(permit), RUN_LOST, move || async move {
            let gateway = open_gateway(&paths, false)?;
            refuse_plaintext_secrets(&gateway, "script lines", &Value::from(args.code.as_str()))?;
            script::execute(&sandbox, &gateway, &args.code, args.dry_run).await
        })
        .await
    }
}

/// Runs `work` on a thread with its own runtime: a gateway belongs to one thread.
/// `permit` is held until the work ends; `lost` is the error when it panics.
async fn on_own_thread<T, F>(
    permit: Option<OwnedSemaphorePermit>,
    lost: &'static str,
    work: impl FnOnce() -> F + Send + 'static,
) -> Result<T>
where
    T: Send + 'static,
    F: Future<Output = Result<T>>,
{
    let (done, finished) = oneshot::channel();
    std::thread::Builder::new()
        .name("tw-run".to_owned())
        .spawn(move || {
            let _permit = permit;
            let ran = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|runtime| runtime.block_on(work()));
            // Fails only when the client is gone; the outcome is in the log.
            let _ = done.send(ran);
        })?;
    finished.await.map_err(|_| anyhow!(lost))?
}

impl ServerHandler for Server {
    fn get_info(&self) -> InitializeResult {
        let mut info = InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(INSTRUCTIONS);
        info.server_info = Implementation::new("tw", env!("CARGO_PKG_VERSION"));
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(vec![
            Tool::new(
                "search",
                "Find upstream tools by words in their name or description. `server:<name>` narrows to one server; an empty query lists tools.",
                object(json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 10 },
                    },
                    "additionalProperties": false,
                })),
            ),
            Tool::new(
                "execute",
                EXECUTE,
                object(json!({
                    "type": "object",
                    "properties": {
                        "code": { "type": "string" },
                        "dryRun": { "type": "boolean", "default": false },
                    },
                    "required": ["code"],
                    "additionalProperties": false,
                })),
            ),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = Value::Object(request.arguments.unwrap_or_default());
        let answered = match request.name.as_ref() {
            "search" => self
                .search(parse(args)?)
                .await
                .map(|answer| (format!("{answer:#}"), true)),
            "execute" => self.execute(parse(args)?).await.and_then(|result| {
                let ok = !matches!(result.status, "failed" | "diverged" | "interrupted");
                Ok((serde_json::to_string_pretty(&result)?, ok))
            }),
            other => {
                let message = format!("unknown tool {other:?}; there are search and execute");
                return Err(McpError::invalid_params(message, None));
            }
        };
        let (text, ok) = answered.unwrap_or_else(|err| (format!("{err:#}"), false));
        let content = vec![ContentBlock::text(text)];
        Ok(if ok {
            CallToolResult::success(content).into()
        } else {
            CallToolResult::error(content).into()
        })
    }
}

fn parse<T: DeserializeOwned>(args: Value) -> Result<T, McpError> {
    serde_json::from_value(args)
        .map_err(|err| McpError::invalid_params(format!("invalid arguments: {err}"), None))
}

fn object(schema: Value) -> serde_json::Map<String, Value> {
    match schema {
        Value::Object(schema) => schema,
        _ => serde_json::Map::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lost_run_is_not_to_be_executed_again_and_frees_its_slot() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&slots).acquire_owned().await.unwrap();

        let lost = on_own_thread::<(), _>(Some(permit), RUN_LOST, || async { panic!("lost") });
        let answer = lost.await.unwrap_err().to_string();
        let _slot = slots.acquire().await.unwrap();

        assert_eq!(
            answer,
            "the run ended unexpectedly. Do not execute the script again: that would repeat the writes it sent. Ask the user to find the run with tw runs list and continue it with: tw resume <run>"
        );
    }
}
