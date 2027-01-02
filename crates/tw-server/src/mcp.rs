//! The MCP server an agent talks to: `search` finds tools and reviewed scripts, `execute` runs
//! a script. The agent gets no way to approve, resolve, review, or change policy; those are
//! CLI commands.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tw_gateway::{Catalog, Gateway, GatewayError};
use tw_model::{HTTP_TOKEN_ENV, RunId, ScriptName, large_integers_as_strings, rounded_number};
use tw_policy::ReviewKind;
use tw_sandbox::{Sandbox, SandboxError};
use tw_secrets::hint;

use crate::cli::{
    self, Paths, escape_control, note, open_gateway, read_optional, refuse_plaintext_secrets,
};
use crate::home;
use crate::http::Front;
use crate::script;
use crate::search::{Hit, Index, ReviewHit, search_reviews};
use crate::wake::{Scheduler, Wakes};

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
const RECOVERY_LOST: &str = "settling the calls an earlier process left ended unexpectedly";
const RUN_LOST: &str = "the run ended unexpectedly. Do not execute the script again: that would repeat the writes it sent. Ask the user to find the run with toolweir runs list and continue it with: toolweir resume <run>";

const INSTRUCTIONS: &str = "Use `search` to find upstream tools and their call signatures, then `execute` one JavaScript program that calls them with tw.call. `search` also lists scripts and skills the user reviewed: prefer a reviewed script that does the job, since its granted calls need no approval. When the user wants to keep a script (\"keep this\"), do what the description of `code` in `execute` says.";
/// `{toolweir}`, here and in [`KEEP`], stands for how the user starts a command in the home of the server.
const EXECUTE: &str = "Run JavaScript as the body of an async function; `return` a JSON value. \
Available: await tw.call(\"server.tool\", args, { step? }), tw.read(server, uri), \
tw.prompt(server, name, args), tw.fs.read(root, path) and tw.fs.write(root, path, text, { step? }) for \
text files in the roots the user's policy names, tw.secret(name) as an argument value, console.log, \
tw.sleep(ms), and tw.signal(name, { timeoutMs? }), which gives the JSON payload the user sends with \
`{toolweir} signal <run> <name> <json>`, or undefined after the timeout. await tw.run(name, input) runs a \
script the user reviewed, which sees `input`, and gives what it returns; step labels are shared by the \
whole run, so running a script twice repeats its labels. There is no other I/O. An integer beyond \
2^53 - 1 in a result, a signal or `input` is a string of its digits: pass it on as it is. One over 64 bits \
in a server's answer arrives as an already rounded number: do not use it as an id. A number beyond \
that range is refused in arguments and in what you return, so write such an id as a string. JSON.parse of a \
text rounds it as in any JavaScript. Failed calls throw: \
ToolError (.result holds the reply), ToolDenied, NotSent, DuplicateBlocked, and ScriptError when a \
reviewed script threw. The answer has the run id and a status. For awaiting_approval ask the \
user to run `{toolweir} approve <run> <call>`, for needs_resolution `{toolweir} resolve <run> <call> done|not-done`; \
the script then continues where it stopped, so do not execute it again. For needs_auth ask the user to \
run `{toolweir} oauth login <waitingFor.login>`, then pass { run }. For interrupted ask the \
user to run the `{toolweir} resume <run>` it names; executing again would repeat the writes. \
sleeping and awaiting_signal are not errors: the run goes on by itself at waitingFor.wakeAt or once the \
signal is sent. Pass { script, input? } instead of { code } to run one reviewed script, or { run } to get what became of a run, or to continue one that can go on. \
With dryRun: true reads are sent and writes are not: `writes` lists each write that would have been \
sent, with its args (argsCut when they are long) and undo, what is known to reverse it, and the script gets \
a stand-in result for it. `reads` lists what was sent as a read and on what basis; for \
server_says_not_checked the user was asked once and only the server says that it reads.";
/// On `code` and not in [`EXECUTE`]: Claude Code cuts the description of a tool after 2048
/// characters.
const KEEP: &str = "The body of an async function. \
When the user wants to keep what a script did (\"keep this\"), give them this command to paste into a \
terminal, where they review the script: `{toolweir} scripts keep <run> --name <name>`. It asks them \
what the script does and the input it takes: suggest a text for that outside of the command. Do not \
give the command if <name> or a tool name in it has a character outside [A-Za-z0-9_.-]. <run> is a completed live run of `code`, not of a script \
that calls tw.run, a dry run or a fork. For each write that another tool of its server reverses, add \
`--undo '<server.tool>={ tool = \"<undo tool>\", args = { id = \"$result/id\" } }'`; an arg is a literal, or \
`$args/...` or `$result/...`, which point into the arguments and the structuredContent of the write. Inside \
the quotes of `--undo` write each `'` as `'\\''`. Other \
writes ask the user on every run; add `--once '<server.tool>'` only if the user wants one sent unasked. \
After their yes run it with { script: name, input }. Only then is there an `input`, so a script worth \
keeping takes what differs between runs like this: \
`const { day = \"2027-01-31\" } = typeof input === \"undefined\" ? {} : input;`.";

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
struct RawExecuteArgs {
    code: Option<String>,
    script: Option<ScriptName>,
    input: Option<Map<String, Value>>,
    run: Option<RunId>,
    #[serde(default, rename = "dryRun")]
    dry_run: bool,
}

#[derive(Deserialize)]
#[serde(try_from = "RawExecuteArgs")]
enum ExecuteArgs {
    New {
        code: String,
        dry_run: bool,
    },
    /// Go on with this run.
    Run(RunId),
}

impl TryFrom<RawExecuteArgs> for ExecuteArgs {
    type Error = &'static str;

    fn try_from(raw: RawExecuteArgs) -> Result<Self, Self::Error> {
        let RawExecuteArgs {
            code,
            script,
            input,
            run,
            dry_run,
        } = raw;
        if input.is_some() && script.is_none() {
            return Err("input goes with script");
        }
        let mut given = input.iter().flat_map(Map::values);
        if given.any(|value| rounded_number(value).is_some()) {
            return Err("input holds a number too large to pass on exactly; pass it as a string");
        }
        match (code, script, run) {
            (Some(code), None, None) => Ok(Self::New { code, dry_run }),
            (None, Some(script), None) => Ok(Self::New {
                code: call_of(&script, input.unwrap_or_default()),
                dry_run,
            }),
            (None, None, Some(_)) if dry_run => {
                Err("dryRun goes with code or script, not with run")
            }
            (None, None, Some(run)) => Ok(Self::Run(run)),
            _ => Err("give one of code, script and run"),
        }
    }
}

/// The program that runs one reviewed script, so it starts the same way as from any other.
fn call_of(script: &ScriptName, input: Map<String, Value>) -> String {
    let input = large_integers_as_strings(Value::Object(input));
    // As text, because a member `__proto__` of an object literal is no member.
    let input = Value::from(input.to_string());
    format!("return await tw.run(\"{script}\", JSON.parse({input}));")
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

    fn new(catalog: &Catalog, config: [String; 2]) -> Result<Self> {
        for (server, reason) in &catalog.unavailable {
            let reason = escape_control(reason);
            note(&format!("toolweir: cannot list {server}: {reason}"));
        }
        let unavailable = catalog.unavailable.iter();
        Ok(Self {
            index: Index::build(catalog)?,
            unavailable: unavailable.map(|(server, _)| server.to_string()).collect(),
            config,
            built: Instant::now(),
        })
    }
}

/// The scripts and skills a search finds.
struct FoundReviews {
    scripts: Vec<ReviewHit>,
    skills: Vec<ReviewHit>,
}

/// Read from the store on every search: a withdrawn review is gone at once.
fn find_reviews(gateway: &Gateway, args: &SearchArgs) -> Result<FoundReviews> {
    let found = search_reviews(&gateway.reviews()?, &args.query, args.limit)?;
    let (scripts, skills) = found
        .into_iter()
        .partition(|hit| hit.kind == ReviewKind::Script);
    Ok(FoundReviews { scripts, skills })
}

/// The answer to `skill:<name>`: that skill with its text.
fn read_skill(gateway: &Gateway, name: &str) -> Result<Value> {
    let is_named = |review: &tw_policy::Review| {
        review.kind == ReviewKind::Skill && review.name.as_str() == name
    };
    let mut reviews = gateway.reviews()?.into_iter().map(|found| found.review);
    let Some(skill) = reviews.find(is_named) else {
        return Err(anyhow!("there is no reviewed skill {name:?}"));
    };
    let text = gateway.store().script(&skill.script)?;
    Ok(json!({ "skills": [{
        "name": skill.name,
        "description": skill.description,
        "text": text.context("the store does not hold the text of the skill")?,
    }]}))
}

#[derive(Clone)]
pub(crate) struct Server {
    paths: Paths,
    sandbox: Arc<Sandbox>,
    indexed: Arc<Mutex<Option<Indexed>>>,
    runs: Arc<Semaphore>,
    wakes: Wakes,
    /// Set when the server stops; no run is woken and no lost call settled from then on.
    stopping: Arc<AtomicBool>,
}

/// Serves until the client disconnects (stdio) or a shutdown signal arrives (HTTP), once the
/// calls an earlier process left are settled. Over HTTP it says so meanwhile, and a shutdown
/// signal then waits for the call being settled: one that is cut off may stay unknown for good.
pub(crate) async fn serve(
    paths: Paths,
    http: Option<SocketAddr>,
    allow_non_loopback: bool,
    daemon_id: Option<String>,
) -> Result<()> {
    let server = Server {
        paths,
        sandbox: Arc::new(script::sandbox()?),
        indexed: Arc::default(),
        runs: Arc::new(Semaphore::new(MAX_RUNS as usize)),
        wakes: Wakes::default(),
        stopping: Arc::default(),
    };
    let front = match http {
        Some(addr) => {
            let token = std::env::var(HTTP_TOKEN_ENV).ok();
            let mut front = Front::bind(addr, allow_non_loopback, token, daemon_id).await?;
            if front.wait_for(server.recover(), &server.stopping).await? {
                return Ok(());
            }
            Some(front)
        }
        None => {
            server.recover().await?;
            None
        }
    };
    let scheduler = {
        let server = server.clone();
        let (server_paths, wakes) = (server.paths.clone(), server.wakes.clone());
        let wake = move |run| server.clone().wake(run);
        Scheduler::start(server_paths, wakes, wake)?
    };
    let served = match front {
        Some(front) => front.serve(server.clone()).await,
        None => serve_stdio(server.clone()).await,
    };
    server.stopping.store(true, Ordering::Relaxed);
    scheduler.stop();
    let idle = server.runs.acquire_many(MAX_RUNS);
    if tokio::time::timeout(SHUTDOWN_GRACE, idle).await.is_err() {
        note(
            "toolweir: stopping while scripts still run; continue them with toolweir resume <run>",
        );
    }
    served
}

pub(crate) async fn serve_stdio(server: impl ServerHandler) -> Result<()> {
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .context("failed to start the MCP server on stdio")?;
    service.waiting().await?;
    Ok(())
}

impl Server {
    /// Settles what can be of the calls an earlier process left.
    async fn recover(&self) -> Result<()> {
        let (paths, stopping) = (self.paths.clone(), Arc::clone(&self.stopping));
        on_own_thread(None, RECOVERY_LOST, move || async move {
            let gateway = open_gateway(&paths, false)?.stopping_on(stopping);
            cli::recover(&gateway).await?;
            cli::settle_unknowns(&gateway, None).await
        })
        .await
    }

    async fn search(&self, args: SearchArgs) -> Result<Value> {
        let paths = self.paths.clone();
        if let Some(name) = args.query.trim().strip_prefix("skill:") {
            let name = name.to_owned();
            return on_own_thread(None, SEARCH_LOST, move || async move {
                read_skill(&open_gateway(&paths, false)?, &name)
            })
            .await;
        }
        let read = |file| read_optional(&self.paths.config.join(file));
        let config = [read("servers.toml")?, read("policy.toml")?];
        let is_indexed = self
            .indexed()
            .as_ref()
            .is_some_and(|indexed| indexed.is_current(&config));
        let (args, catalog, found) = on_own_thread(None, SEARCH_LOST, move || async move {
            let gateway = open_gateway(&paths, false)?;
            let found = find_reviews(&gateway, &args)?;
            let catalog = match is_indexed {
                true => None,
                false => Some(gateway.catalog().await),
            };
            Ok((args, catalog, found))
        })
        .await?;
        let fresh = match catalog {
            Some(catalog) => Some(Indexed::new(&catalog, config)?),
            None => None,
        };
        let mut indexed = self.indexed();
        if fresh.is_some() {
            *indexed = fresh;
        }
        let indexed = indexed.as_ref().context(SEARCH_LOST)?;
        let tools: Vec<Hit> = indexed.index.search(&args.query, args.limit)?;
        Ok(json!({
            "tools": tools,
            "scripts": found.scripts,
            "skills": found.skills,
            "unavailableServers": indexed.unavailable,
        }))
    }

    fn indexed(&self) -> MutexGuard<'_, Option<Indexed>> {
        self.indexed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs the script to its end or suspension, even when the client stops waiting.
    async fn execute(&self, args: ExecuteArgs) -> Result<script::ExecuteResult> {
        let permit = Arc::clone(&self.runs).acquire_owned().await?;
        let (paths, sandbox) = (self.paths.clone(), Arc::clone(&self.sandbox));
        on_own_thread(Some(permit), RUN_LOST, move || async move {
            let gateway = open_gateway(&paths, false)?;
            match args {
                ExecuteArgs::New { code, dry_run } => {
                    let lines = Value::from(code.as_str());
                    refuse_plaintext_secrets(&gateway, "script lines", &lines)?;
                    script::execute(&sandbox, &gateway, &code, dry_run).await
                }
                ExecuteArgs::Run(run) => script::go_on(&sandbox, &gateway, &run).await,
            }
        })
        .await
    }

    /// Resumes a run that is due.
    async fn wake(self, run: RunId) {
        // The semaphore is never closed.
        let Ok(permit) = Arc::clone(&self.runs).acquire_owned().await else {
            return;
        };
        if self.stopping.load(Ordering::Relaxed) {
            return;
        }
        let (paths, sandbox, woken) = (self.paths.clone(), Arc::clone(&self.sandbox), run.clone());
        let resumed = on_own_thread(Some(permit), RUN_LOST, move || async move {
            let gateway = open_gateway(&paths, false)?;
            match sandbox.resume(&gateway, &woken).await {
                Ok(report) => Ok(Some(script::status(&report.end))),
                // Someone else was faster.
                Err(SandboxError::Gateway(
                    GatewayError::RunBusy(_) | GatewayError::Finished(_),
                )) => Ok(None),
                Err(err) => Err(err.into()),
            }
        })
        .await;
        match resumed {
            Ok(status) => {
                self.wakes.succeeded(&run);
                if let Some(status) = status {
                    note(&format!("toolweir: woke run {run}: {status}"));
                }
            }
            Err(err) => {
                self.wakes.failed(&run, Instant::now());
                let err = escape_control(&format!("{err:#}"));
                note(&format!(
                    "toolweir: cannot wake run {run}, will try again: {err}"
                ));
            }
        }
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

/// What the server says of itself.
pub(crate) fn info() -> InitializeResult {
    let mut info = InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
        .with_instructions(INSTRUCTIONS);
    info.server_info = Implementation::new("toolweir", env!("CARGO_PKG_VERSION"));
    info
}

pub(crate) fn tools(paths: &Paths) -> Result<ListToolsResult, McpError> {
    let home = home::name(paths.home.as_deref())
        .map_err(|err| McpError::internal_error(format!("{err:#}"), None))?;
    let toolweir = hint::command(home.as_deref(), "");
    let for_home = |text: &str| text.replace("{toolweir}", toolweir.trim_end());
    Ok(ListToolsResult::with_all_items(vec![
        Tool::new(
            "search",
            "Find upstream tools, reviewed scripts and skills by words in their name or description. `server:<name>` narrows to the tools of one server, `skill:<name>` gives the text of a skill; an empty query lists all.",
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
            for_home(EXECUTE),
            object(json!({
                "type": "object",
                "properties": {
                    "code": { "type": "string", "description": for_home(KEEP) },
                    "script": { "type": "string", "description": "name of a reviewed script to run, instead of code" },
                    "input": { "type": "object", "description": "what the reviewed script gets as input" },
                    "run": { "type": "string", "description": "id of an earlier run to go on with, instead of code" },
                    "dryRun": { "type": "boolean", "default": false },
                },
                "additionalProperties": false,
            })),
        ),
    ]))
}

impl ServerHandler for Server {
    fn get_info(&self) -> InitializeResult {
        info()
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        tools(&self.paths)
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
            "the run ended unexpectedly. Do not execute the script again: that would repeat the writes it sent. Ask the user to find the run with toolweir runs list and continue it with: toolweir resume <run>"
        );
    }
}
