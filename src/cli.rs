use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use rmcp::ServiceExt;
use tracing_subscriber::EnvFilter;

use crate::auth::{auth_statuses, delete_token, run_pkce_login};
use crate::config::{
    HTTP_TOKEN_ENV, ToolweirConfig, UpstreamTransport, VarlockMode, load_raw_config,
    load_resolved_config, parse_overlay, trust,
};
use crate::daemon::{
    DaemonProxyHandler, daemon_status, load_daemon_record, start_daemon, stop_daemon,
};
use crate::doctor::run_doctor;
use crate::migrate::{apply_migration, parse_mcp_client_config};
use crate::promotion::{NativePromptGate, Promoter, ProposalKind};
use crate::sandbox::workflow::refuse_secret_name;
use crate::sandbox::{ExecutionPolicies, Sandbox};
use crate::server::http::{HttpBindConfig, serve_http, validate_bind_addr};
use crate::server::watcher::start_watcher;
use crate::server::{ToolweirServer, load_tool_catalog};
use crate::store::{
    AssetKind, RunStatus, StepOutcome, Store, atomic_write, detect_versioned_kind, diff_asset,
    escape_control, escape_keeping_layout, list_versions, load_active_scripts, load_active_skills,
    parse_skill_markdown, record_script_hash, rollback_asset, snapshot_script, snapshot_skill,
};
use crate::types::{AppPaths, AssetName, ServerName};
use crate::upstream::{
    CircuitBreaker, RateLimiter, ResilientUpstreamConnector, RmcpUpstreamConnector,
    RmcpUpstreamPool, UpstreamCaller,
};
use crate::validate::{run_entry_body, validate_workspace};

#[derive(Debug, Parser)]
#[command(
    name = "toolweir",
    version,
    about = "Single-binary local MCP runtime and sandboxed JS execution layer"
)]
pub struct Cli {
    /// Override config directory (defaults to ~/.config/toolweir)
    #[arg(long, global = true)]
    pub config_dir: Option<PathBuf>,

    /// Override data directory (defaults to ~/.local/share/toolweir)
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// Activate a named profile from `[profiles.<name>]` in config.toml
    #[arg(long, global = true, env = "TOOLWEIR_PROFILE")]
    pub profile: Option<String>,

    /// Project directory containing `.toolweir.toml` and `.toolweir/{scripts,skills}` (auto-discovered from cwd)
    #[arg(long, global = true)]
    pub project_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the MCP server (stdio by default, or Streamable HTTP/SSE with --http)
    Serve {
        /// Serve MCP over Streamable HTTP/SSE at this socket address (e.g. 127.0.0.1:8787)
        #[arg(long)]
        http: Option<SocketAddr>,
        /// Require `Authorization: Bearer <token>` on HTTP requests
        #[arg(long, env = HTTP_TOKEN_ENV)]
        bearer_token: Option<String>,
        /// Explicitly allow binding --http to a non-loopback interface
        #[arg(long)]
        allow_non_loopback: bool,
        /// Disable filesystem hot-reload for config.toml, scripts/, and skills/
        #[arg(long)]
        no_watch: bool,
        /// Attach over stdio to a running shared `toolweir daemon` instead of spawning upstreams
        #[arg(long, conflicts_with = "http")]
        attach: bool,
    },
    /// Review, promote, or discard quarantined proposals in staging/
    Review {
        /// Proposal name to inspect, approve, or discard
        name: Option<String>,
        /// Approve and commit the named staged proposal to active scripts/skills
        #[arg(long, conflicts_with = "discard")]
        approve: bool,
        /// Discard and delete the named staged proposal
        #[arg(long, conflicts_with = "approve")]
        discard: bool,
    },
    /// List active scripts, active skills, and quarantined staging proposals
    List,
    /// Import an existing script (.toml + .js) or skill (.md) into active storage
    Import {
        /// Path to a .toml script manifest or .md skill playbook
        path: PathBuf,
    },
    /// Run health checks on config, secrets, SQLite FTS5, and upstream MCP servers
    Doctor {
        /// Output machine-readable JSON instead of a human checklist
        #[arg(long)]
        json: bool,
    },
    /// Scaffold starter config.toml and .env.schema and print MCP client snippets
    Init {
        /// Overwrite existing config.toml and .env.schema files
        #[arg(long)]
        force: bool,
    },
    /// Show the project `.toolweir.toml`, scripts, and skills and approve their current contents
    Allow,
    /// Run an active (or --staged) script directly from the terminal
    Run {
        /// Script name (without extension)
        name: String,
        /// JSON object passed as `args` to the script (defaults to `{}`)
        #[arg(long)]
        args: Option<String>,
        /// Run a quarantined draft from staging/ without promoting it
        #[arg(long)]
        staged: bool,
        /// Intercept `mcp.*` calls and return planned call stubs without contacting upstream servers
        #[arg(long)]
        dry_run: bool,
    },
    /// Show call telemetry, top tools, and workflow promotion candidates
    Stats {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Maximum number of top calls and sequences to display
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Import upstream MCP servers from a Claude Code, Cursor, or OpenCode JSON config
    ImportMcp {
        /// Path to a JSON config file containing `mcpServers` or `mcp`
        path: PathBuf,
        /// Write merged servers into config.toml and secret keys into .env.schema (dry-run by default)
        #[arg(long)]
        apply: bool,
    },
    /// Search local scripts, skills, and cached upstream tool signatures via FTS5
    Search {
        /// Full-text search query
        query: String,
        /// Maximum number of results to return
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show recent sandbox execution history (status, duration, calls, scrubbed errors)
    History {
        /// Maximum number of recent runs to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Export scrubbed execution records as JSONL to a file path
        #[arg(long)]
        export: Option<PathBuf>,
    },
    /// Statically validate config.toml, active scripts (including JS syntax), skills, and staging
    Validate {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage OAuth 2.1 PKCE authentication for remote HTTP MCP servers
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    /// List saved versions or roll back an active script/skill to a previous snapshot
    Rollback {
        /// Asset name (without extension)
        name: String,
        /// Asset kind (`script` or `skill`); auto-detected if unambiguous
        #[arg(long)]
        kind: Option<String>,
        /// Specific version ID to restore (e.g. `v0001`; defaults to latest snapshot)
        #[arg(long)]
        version: Option<String>,
        /// List available snapshot versions without rolling back
        #[arg(long)]
        list: bool,
    },
    /// Show line diff between a saved snapshot and the current active script or skill
    Diff {
        /// Asset name (without extension)
        name: String,
        /// Asset kind (`script` or `skill`); auto-detected if unambiguous
        #[arg(long)]
        kind: Option<String>,
        /// Specific version ID to compare against (defaults to latest snapshot)
        #[arg(long)]
        version: Option<String>,
    },
    /// Manage the shared background toolweir daemon (for zero-duplicate upstream pools)
    Daemon {
        #[command(subcommand)]
        command: DaemonCommands,
    },
    /// Inspect and drive durable `toolweir.workflow` runs
    Workflow {
        #[command(subcommand)]
        command: WorkflowCommands,
    },
}

#[derive(Debug, Subcommand)]
pub enum WorkflowCommands {
    /// List runs with their status and waiting step, newest first
    List,
    /// Print a run and its step journal as JSON
    Inspect {
        /// Workflow run id
        run_id: String,
    },
    /// Settle a pending step without running the script
    Resolve {
        /// Workflow run id
        run_id: String,
        /// Name of the pending step
        step: String,
        /// JSON result of the step (defaults to `null`)
        #[arg(long)]
        value: Option<String>,
        /// Fail the step with this message instead
        #[arg(long, conflicts_with = "value")]
        error: Option<String>,
    },
    /// Run the stored script of a suspended run again
    Resume {
        /// Workflow run id
        run_id: String,
    },
    /// Cancel a running or suspended run
    Cancel {
        /// Workflow run id
        run_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DaemonCommands {
    /// Start the background daemon listening on loopback HTTP
    Start {
        /// Loopback socket address to bind
        #[arg(long, default_value = "127.0.0.1:8787")]
        addr: SocketAddr,
    },
    /// Check whether the background daemon is running
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop the running background daemon
    Stop,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommands {
    /// Run OAuth 2.1 PKCE browser login for a configured server
    Login {
        /// Server name from config.toml with `[servers.<name>.oauth]`
        server: String,
        /// Print the authorization URL without attempting to open a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Show authentication status for configured OAuth servers
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove stored OAuth token for a server
    Logout {
        /// Server name from config.toml
        server: String,
    },
}

pub async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Logs go strictly to stderr so stdio MCP JSON-RPC frames on stdout stay clean.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let paths = resolve_paths(cli.config_dir, cli.data_dir, cli.project_dir, cli.profile)?;
    paths.ensure_dirs()?;

    match cli.command {
        Commands::Serve {
            http,
            bearer_token,
            allow_non_loopback,
            no_watch,
            attach,
        } => {
            cmd_serve(
                paths,
                http,
                bearer_token,
                allow_non_loopback,
                no_watch,
                attach,
            )
            .await
        }
        Commands::Review {
            name,
            approve,
            discard,
        } => cmd_review(&paths, name.as_deref(), approve, discard),
        Commands::List => cmd_list(&paths),
        Commands::Import { path } => cmd_import(&paths, &path),
        Commands::Doctor { json } => cmd_doctor(&paths, json).await,
        Commands::Init { force } => cmd_init(&paths, force),
        Commands::Allow => cmd_allow(&paths),
        Commands::Run {
            name,
            args,
            staged,
            dry_run,
        } => cmd_run(&paths, &name, args.as_deref(), staged, dry_run).await,
        Commands::Stats { json, limit } => cmd_stats(&paths, json, limit),
        Commands::ImportMcp { path, apply } => cmd_import_mcp(&paths, &path, apply),
        Commands::Search { query, limit, json } => cmd_search(&paths, &query, limit, json),
        Commands::History {
            limit,
            json,
            export,
        } => cmd_history(&paths, limit, json, export.as_deref()),
        Commands::Validate { json } => cmd_validate(&paths, json),
        Commands::Auth { command } => cmd_auth(&paths, command).await,
        Commands::Rollback {
            name,
            kind,
            version,
            list,
        } => cmd_rollback(&paths, &name, kind.as_deref(), version.as_deref(), list),
        Commands::Diff {
            name,
            kind,
            version,
        } => cmd_diff(&paths, &name, kind.as_deref(), version.as_deref()),
        Commands::Daemon { command } => cmd_daemon(&paths, command).await,
        Commands::Workflow { command } => cmd_workflow(&paths, command).await,
    }
}

fn resolve_paths(
    config_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    project_dir: Option<PathBuf>,
    profile: Option<String>,
) -> anyhow::Result<AppPaths> {
    let defaults = AppPaths::default_system()?;
    let discovered_project = match project_dir {
        Some(dir) => Some(dir),
        None => {
            let cwd = std::env::current_dir()
                .context("failed to read the current directory; pass --project-dir")?;
            AppPaths::discover_project_dir(&cwd)
        }
    };
    Ok(AppPaths {
        config_dir: config_dir.unwrap_or(defaults.config_dir),
        data_dir: data_dir.unwrap_or(defaults.data_dir),
        project_dir: discovered_project,
        profile,
    })
}

async fn cmd_serve(
    paths: AppPaths,
    http_addr: Option<SocketAddr>,
    bearer_token: Option<String>,
    allow_non_loopback: bool,
    no_watch: bool,
    attach: bool,
) -> anyhow::Result<()> {
    if attach {
        let rec = load_daemon_record(&paths)?.ok_or_else(|| {
            anyhow::anyhow!(
                "no running toolweir daemon found; start one first with `toolweir daemon start`"
            )
        })?;
        let proxy = DaemonProxyHandler::connect(rec.addr, &rec.bearer_token).await?;
        let service = proxy
            .serve(rmcp::transport::stdio())
            .await
            .context("failed to start stdio attach proxy")?;
        service.waiting().await?;
        return Ok(());
    }
    let (cfg, scrubber) = load_resolved_config(&paths, None)?;
    let store = Arc::new(Store::open(&paths.db_file())?);
    let proxy_url = (cfg.varlock.mode == crate::config::VarlockMode::Proxy)
        .then_some(cfg.varlock.proxy_url.clone())
        .flatten();
    let has_required_server = cfg.servers.values().any(|s| s.required);
    let has_eager_server = cfg.servers.values().any(|s| !s.lazy);
    let lazy_servers: Vec<ServerName> = cfg
        .servers
        .iter()
        .filter(|(_, s)| s.lazy)
        .map(|(name, _)| name.clone())
        .collect();

    let server = ToolweirServer::initialize_deferred(
        paths.clone(),
        cfg.sandbox,
        scrubber,
        store,
        cfg.servers,
        proxy_url,
        Arc::new(ResilientUpstreamConnector::with_paths(paths.clone())),
        None,
    )?;

    let cached_servers: BTreeSet<ServerName> = server
        .current_tools()
        .into_iter()
        .map(|t| t.server)
        .collect();
    let warm_cache = !cached_servers.is_empty();
    // A lazy server with no cached tools has to be listed once before it can be called.
    let needs_refresh =
        has_eager_server || lazy_servers.iter().any(|s| !cached_servers.contains(s));
    if has_required_server || (needs_refresh && !warm_cache) {
        server.refresh_upstreams_once().await?;
    } else if needs_refresh {
        let bg_server = server.clone();
        tokio::spawn(async move {
            if let Err(err) = bg_server.refresh_upstreams_once().await {
                tracing::warn!(error = %err, "background upstream refresh failed");
            }
        });
    }

    let _watch_guard = if no_watch {
        None
    } else {
        Some(start_watcher(paths, server.clone())?)
    };

    if let Some(addr) = http_addr {
        let bind_cfg = HttpBindConfig {
            addr,
            allow_non_loopback,
            bearer_token: bearer_token.clone(),
        };
        validate_bind_addr(&bind_cfg)?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind HTTP server on {addr}"))?;
        tracing::info!(addr = %addr, "toolweir Streamable HTTP MCP server listening on /mcp");
        return serve_http(listener, server, bearer_token).await;
    }

    let shutdown_server = server.clone();
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .context("failed to start MCP stdio server")?;
    let wait_res = service.waiting().await;
    shutdown_server.shutdown().await;
    wait_res?;
    Ok(())
}

fn cmd_review(
    paths: &AppPaths,
    name: Option<&str>,
    approve: bool,
    discard: bool,
) -> anyhow::Result<()> {
    let store = Arc::new(Store::open(&paths.db_file())?);
    let svc = Promoter::new(paths.clone(), store);

    if let Some(raw_name) = name {
        let asset_name = AssetName::parse(raw_name)?;
        if approve {
            let files = svc.promote_staged(&asset_name)?;
            println!("Promoted '{asset_name}':");
            for f in files {
                println!("  {}", f.display());
            }
            return Ok(());
        }
        if discard {
            svc.discard_staged(&asset_name)?;
            println!("Discarded staged proposal '{asset_name}'.");
            return Ok(());
        }
        let staged = svc.list_staged()?;
        let Some(item) = staged.into_iter().find(|s| s.proposal.name == asset_name) else {
            bail!("staged proposal '{asset_name}' not found");
        };
        println!(
            "{}",
            escape_keeping_layout(&serde_json::to_string_pretty(&item)?)
        );
        return Ok(());
    }

    let staged = svc.list_staged()?;
    if staged.is_empty() {
        println!("No staged proposals.");
        return Ok(());
    }
    for item in staged {
        println!(
            "{} [{}] - {}",
            item.proposal.name,
            item.proposal.kind.label(),
            escape_control(&item.proposal.description)
        );
    }
    Ok(())
}

fn cmd_list(paths: &AppPaths) -> anyhow::Result<()> {
    let scripts = load_active_scripts(paths)?;
    let skills = load_active_skills(paths)?;
    let store = Arc::new(Store::open(&paths.db_file())?);
    let svc = Promoter::new(paths.clone(), store);
    let staged = svc.list_staged()?;

    println!("Scripts ({}):", scripts.len());
    for s in &scripts {
        println!(
            "  {} - {}",
            escape_control(&s.compact_signature()),
            escape_control(&s.manifest.description)
        );
    }

    println!("Skills ({}):", skills.len());
    for sk in &skills {
        println!("  {} - {}", sk.name, escape_control(&sk.description));
    }

    println!("Staging ({}):", staged.len());
    for st in &staged {
        println!(
            "  {} [{}] - {}",
            st.proposal.name,
            st.proposal.kind.label(),
            escape_control(&st.proposal.description)
        );
    }
    Ok(())
}

fn cmd_import(paths: &AppPaths, src: &Path) -> anyhow::Result<()> {
    let ext = src.extension().and_then(|e| e.to_str()).unwrap_or_default();
    let store = Store::open(&paths.db_file())?;

    match ext {
        "toml" => {
            let toml_text = fs::read_to_string(src)
                .with_context(|| format!("failed to read {}", src.display()))?;
            let manifest: crate::store::ScriptManifest = toml::from_str(&toml_text)?;
            let js_src = src.with_extension("js");
            let js_code = fs::read_to_string(&js_src)
                .with_context(|| format!("missing paired JS file {}", js_src.display()))?;

            let dst_toml = paths.scripts_dir().join(format!("{}.toml", manifest.name));
            let dst_js = paths.scripts_dir().join(format!("{}.js", manifest.name));
            snapshot_script(paths, &manifest.name)?;
            atomic_write(&dst_toml, toml_text.as_bytes())?;
            atomic_write(&dst_js, js_code.as_bytes())?;
            record_script_hash(paths, &manifest.name, &js_code)?;

            let scripts = load_active_scripts(paths)?;
            store.replace_scripts(&scripts)?;
            println!(
                "Imported script '{}' into {}",
                manifest.name,
                dst_js.display()
            );
        }
        "md" => {
            let raw = fs::read_to_string(src)
                .with_context(|| format!("failed to read {}", src.display()))?;
            let skill = parse_skill_markdown(src, &raw)?;
            let dst_md = paths.skills_dir().join(format!("{}.md", skill.name));
            snapshot_skill(paths, &skill.name)?;
            atomic_write(&dst_md, raw.as_bytes())?;

            let skills = load_active_skills(paths)?;
            store.replace_skills(&skills)?;
            println!("Imported skill '{}' into {}", skill.name, dst_md.display());
        }
        other => bail!("unsupported import extension '.{other}' (expected .toml or .md)"),
    }
    Ok(())
}

async fn cmd_doctor(paths: &AppPaths, json_mode: bool) -> anyhow::Result<()> {
    let report = run_doctor(paths, &RmcpUpstreamConnector, None).await;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", report.format_human());
    }
    if !report.ok {
        bail!("doctor reported one or more failed checks");
    }
    Ok(())
}

const EXAMPLE_CONFIG_TOML: &str = include_str!("../examples/config.toml");
const EXAMPLE_ENV_SCHEMA: &str = include_str!("../examples/env.schema.example");

/// Prints every project file an approval covers with control characters escaped,
/// then approves exactly the bytes printed.
fn cmd_allow(paths: &AppPaths) -> anyhow::Result<()> {
    let Some(project_dir) = &paths.project_dir else {
        bail!(
            "no project: no .toolweir.toml or .toolweir/ in the current directory or its parents"
        );
    };
    let Some(project) = trust::read_project(project_dir)? else {
        bail!(
            "nothing to approve: {project_dir:?} has no .toolweir.toml, .toolweir/scripts, or .toolweir/skills files"
        );
    };
    if let Some(overlay) = &project.overlay {
        // The TOML error quotes the offending line verbatim.
        parse_overlay(overlay).map_err(|err| anyhow::anyhow!(escape_lines(&err.to_string())))?;
    }

    println!("Project {:?}", project.dir);
    println!("sha256 {}", project.sha256);
    for file in project.files() {
        println!();
        println!(
            "== {} (sha256 {})",
            escape_control(&file.rel_path),
            file.sha256
        );
        println!("{}", escape_lines(&file.text));
    }
    println!();
    trust::approve_project(paths, &project)?;
    println!("Approved. Run `toolweir allow` again after any of these files change.");
    Ok(())
}

/// Escapes control characters line by line, keeping the line breaks.
fn escape_lines(text: &str) -> String {
    let text = text.strip_suffix('\n').unwrap_or(text);
    text.split('\n')
        .map(escape_control)
        .collect::<Vec<_>>()
        .join("\n")
}

fn cmd_init(paths: &AppPaths, force: bool) -> anyhow::Result<()> {
    let targets = [
        (paths.config_file(), EXAMPLE_CONFIG_TOML),
        (paths.env_schema_file(), EXAMPLE_ENV_SCHEMA),
    ];

    for (path, content) in targets {
        if path.exists() && !force {
            println!("Skipped (exists): {}", path.display());
            continue;
        }
        atomic_write(&path, content.as_bytes())?;
        println!("Wrote: {}", path.display());
    }

    println!(
        "\nNext: edit {} and run `toolweir doctor`.",
        paths.config_file().display()
    );
    println!("\n--- Claude Code / Cursor (.mcp.json or mcp.json) ---");
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "toolweir": {
                    "command": "toolweir",
                    "args": ["serve"]
                }
            }
        }))?
    );
    println!("\n--- OpenCode (opencode.json) ---");
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "mcp": {
                "toolweir": {
                    "type": "local",
                    "command": ["toolweir", "serve"]
                }
            }
        }))?
    );
    Ok(())
}

async fn cmd_run(
    paths: &AppPaths,
    raw_name: &str,
    raw_args: Option<&str>,
    staged: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    let name = AssetName::parse(raw_name)?;
    let args_json: serde_json::Value = match raw_args {
        Some(text) => {
            serde_json::from_str(text).with_context(|| format!("invalid --args JSON: {text}"))?
        }
        None => serde_json::json!({}),
    };
    let arg_literal = serde_json::to_string(&args_json)?;

    let store = Arc::new(Store::open(&paths.db_file())?);
    let promoter = Promoter::new(paths.clone(), Arc::clone(&store));
    let code = load_runnable_script_code(paths, &promoter, &name, &arg_literal, staged)?;
    execute_code(paths, store, &code, dry_run).await
}

/// Connects the configured upstreams, runs `code` in the sandbox, and prints the output.
async fn execute_code(
    paths: &AppPaths,
    store: Arc<Store>,
    code: &str,
    dry_run: bool,
) -> anyhow::Result<()> {
    let (cfg, scrubber) = load_resolved_config(paths, None)?;
    let proxy_url = (cfg.varlock.mode == VarlockMode::Proxy)
        .then_some(cfg.varlock.proxy_url.as_deref())
        .flatten();
    let upstream: Arc<dyn UpstreamCaller> = Arc::new(
        RmcpUpstreamPool::connect_resilient_scrubbed(
            &cfg.servers,
            proxy_url,
            Some(paths.clone()),
            scrubber.clone(),
        )
        .await?,
    );
    let tools = load_tool_catalog(&store, &cfg.servers, upstream.as_ref()).await?;

    let promoter = Arc::new(Promoter::new(paths.clone(), Arc::clone(&store)));

    let sandbox = Sandbox::new(
        paths.clone(),
        cfg.sandbox.clone(),
        scrubber.clone(),
        store,
        Arc::clone(&upstream),
        promoter,
    );
    let policies = ExecutionPolicies::from_servers(
        &cfg.servers,
        Arc::new(CircuitBreaker::new()),
        Arc::new(RateLimiter::new()),
        dry_run,
    );
    let output = sandbox
        .execute_with_snapshot(
            code,
            cfg.sandbox.clone(),
            scrubber,
            Arc::clone(&upstream),
            policies,
            tools,
            Arc::new(NativePromptGate::new()),
        )
        .await;
    upstream.shutdown().await;
    let output = output?;

    println!("{}", terminal_safe_json(&output)?);
    Ok(())
}

/// Pretty JSON with every control character escaped. `serde_json` leaves DEL and
/// C1 raw, so the only raw control character kept is its own newline.
fn terminal_safe_json(value: &impl serde::Serialize) -> serde_json::Result<String> {
    let json = serde_json::to_string_pretty(value)?;
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_control() && c != '\n' {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

async fn cmd_workflow(paths: &AppPaths, command: WorkflowCommands) -> anyhow::Result<()> {
    let store = Arc::new(Store::open(&paths.db_file())?);
    match command {
        WorkflowCommands::List => print_workflows(&store)?,
        WorkflowCommands::Inspect { run_id } => {
            let detail = store.inspect_workflow(&run_id)?;
            println!("{}", terminal_safe_json(&detail)?);
        }
        WorkflowCommands::Resolve {
            run_id,
            step,
            value,
            error,
        } => {
            let (_, scrubber) = load_resolved_config(paths, None)?;
            refuse_secret_name(&scrubber, "run id", &run_id)
                .and_then(|()| refuse_secret_name(&scrubber, "step name", &step))
                .map_err(anyhow::Error::msg)?;
            let outcome = match (value, error) {
                (_, Some(message)) => StepOutcome::Failed(scrubber.scrub_str(&message)),
                (Some(text), None) => {
                    // The parse error omits `text`, which may hold a secret.
                    let value = serde_json::from_str(&text).context("invalid --value JSON")?;
                    StepOutcome::Done(scrubber.scrub_json(&value))
                }
                (None, None) => StepOutcome::Done(serde_json::Value::Null),
            };
            store.resolve_step(&run_id, &step, &outcome)?;
            println!(
                "Resolved step \"{}\" of workflow run \"{}\"",
                escape_control(&step),
                escape_control(&run_id)
            );
        }
        WorkflowCommands::Resume { run_id } => {
            let run = store.inspect_workflow(&run_id)?.run;
            if matches!(
                run.status,
                RunStatus::Completed | RunStatus::Failed | RunStatus::Cancelled
            ) {
                bail!(
                    "workflow run \"{}\" is {}; nothing to resume",
                    escape_control(&run_id),
                    run.status.as_str()
                );
            }
            execute_code(paths, store, &run.script, false).await?;
        }
        WorkflowCommands::Cancel { run_id } => {
            store.cancel_workflow(&run_id)?;
            println!("Cancelled workflow run \"{}\"", escape_control(&run_id));
        }
    }
    Ok(())
}

/// Prints one tab-separated line per run: id, status, waiting `kind:name` or `-`,
/// and `updated_at_ms`.
fn print_workflows(store: &Store) -> anyhow::Result<()> {
    let runs = store.list_workflows()?;
    if runs.is_empty() {
        println!("No workflow runs recorded yet.");
        return Ok(());
    }
    for run in runs {
        let waiting = run.waiting.map_or_else(
            || "-".to_owned(),
            |step| format!("{}:{}", step.kind.as_str(), escape_control(&step.name)),
        );
        println!(
            "{}\t{}\t{waiting}\t{}",
            escape_control(&run.run_id),
            run.status.as_str(),
            run.updated_at_ms
        );
    }
    Ok(())
}

fn load_runnable_script_code(
    paths: &AppPaths,
    promoter: &Promoter,
    name: &AssetName,
    arg_literal: &str,
    staged: bool,
) -> anyhow::Result<String> {
    if !staged {
        let scripts = load_active_scripts(paths)?;
        if !scripts.iter().any(|s| &s.manifest.name == name) {
            bail!(
                "active script '{name}' not found in {} (pass --staged to run a draft from staging/)",
                paths.scripts_dir().display()
            );
        }
        return Ok(format!("return await scripts.{name}({arg_literal});"));
    }

    let staged_record = promoter.load_staged(name)?;
    let script_code = match staged_record.proposal.kind {
        ProposalKind::Script { code } | ProposalKind::Both { code, .. } => code,
        ProposalKind::Skill { .. } => {
            bail!(
                "staged proposal '{name}' is a skill (markdown playbook), not an executable script"
            )
        }
    };
    Ok(format!(
        "return await (async (args) => {{\n{}\n}})({arg_literal});",
        run_entry_body(&script_code)
    ))
}

fn cmd_stats(paths: &AppPaths, json_mode: bool, limit: usize) -> anyhow::Result<()> {
    let store = Arc::new(Store::open(&paths.db_file())?);
    let telemetry = store.telemetry_stats(limit)?;
    let scripts_count = load_active_scripts(paths)?.len();
    let skills_count = load_active_skills(paths)?.len();
    let staged_count = Promoter::new(paths.clone(), Arc::clone(&store))
        .list_staged()?
        .len();

    if json_mode {
        let report = serde_json::json!({
            "active_scripts": scripts_count,
            "active_skills": skills_count,
            "staged_proposals": staged_count,
            "telemetry": telemetry,
        });
        println!("{}", terminal_safe_json(&report)?);
        return Ok(());
    }

    println!(
        "Assets: {} script(s), {} skill(s), {} staged",
        scripts_count, skills_count, staged_count
    );
    println!(
        "Runs: {} total ({} succeeded, {} failed)",
        telemetry.total_runs, telemetry.succeeded_runs, telemetry.failed_runs
    );
    if telemetry.context_savings.events > 0 {
        println!(
            "Context saved: ~{} tokens ({:.1}% across {} search call(s))",
            telemetry.context_savings.estimated_tokens_saved,
            telemetry.context_savings.savings_percent,
            telemetry.context_savings.events
        );
    }

    println!("\nTop calls:");
    if telemetry.top_calls.is_empty() {
        println!("  (none)");
    } else {
        for item in &telemetry.top_calls {
            println!("  {:>4}  {}", item.count, escape_control(&item.call));
        }
    }

    println!("\nTop sequences:");
    if telemetry.top_sequences.is_empty() {
        println!("  (none)");
    } else {
        for seq in &telemetry.top_sequences {
            let tag = if seq.promotion_candidate {
                " [candidate]"
            } else {
                ""
            };
            println!(
                "  {:>4}x  {}{}",
                seq.run_count,
                escape_control(&seq.steps.join(" -> ")),
                tag
            );
        }
    }
    Ok(())
}

fn cmd_import_mcp(paths: &AppPaths, src_path: &Path, apply: bool) -> anyhow::Result<()> {
    let raw = fs::read_to_string(src_path)
        .with_context(|| format!("failed to read {}", src_path.display()))?;
    let plan = parse_mcp_client_config(&raw)?;

    if !apply {
        let preview_cfg = ToolweirConfig {
            servers: plan.servers.clone(),
            ..ToolweirConfig::default()
        };
        println!("# Preview (pass --apply to write to config.toml and .env.schema)");
        println!("{}", toml::to_string_pretty(&preview_cfg)?);
        if !plan.env_schema_keys.is_empty() {
            println!("# Secret keys to add to .env.schema:");
            for key in &plan.env_schema_keys {
                println!("{key}=");
            }
        }
        for note in &plan.skipped {
            eprintln!("Skipped: {note}");
        }
        return Ok(());
    }

    let summary = apply_migration(paths, &plan)?;
    println!(
        "Added {} server(s) to {} (skipped {} existing).",
        summary.added_servers.len(),
        paths.config_file().display(),
        summary.skipped_existing.len()
    );
    if !summary.added_env_keys.is_empty() {
        println!(
            "Added {} secret key(s) to {}: {}",
            summary.added_env_keys.len(),
            paths.env_schema_file().display(),
            summary.added_env_keys.join(", ")
        );
    }
    for note in &plan.skipped {
        eprintln!("Skipped: {note}");
    }
    Ok(())
}

fn cmd_search(paths: &AppPaths, query: &str, limit: usize, json_mode: bool) -> anyhow::Result<()> {
    let store = Store::open(&paths.db_file())?;
    store.replace_scripts(&load_active_scripts(paths)?)?;
    store.replace_skills(&load_active_skills(paths)?)?;

    let hits = store.search(query, limit)?;
    if json_mode {
        println!("{}", terminal_safe_json(&hits)?);
        return Ok(());
    }
    if hits.is_empty() {
        println!("No matches for {query:?}.");
        return Ok(());
    }
    for hit in &hits {
        let origin = hit
            .server
            .as_deref()
            .map(|s| format!(" ({})", escape_control(s)))
            .unwrap_or_default();
        println!(
            "[{}] {}{} - {}",
            hit.kind.as_str(),
            escape_control(&hit.name),
            origin,
            escape_control(&hit.summary)
        );
        let first_line = hit.body.lines().next().unwrap_or_default();
        if !first_line.is_empty() {
            println!("  {}", escape_control(first_line));
        }
    }
    Ok(())
}

/// Nearest-rank percentile: the value at 1-based rank `ceil(percent / 100 * len)`.
/// `sorted` is non-empty and `percent` is in `1..=100`.
fn nearest_rank(sorted: &[u64], percent: usize) -> u64 {
    sorted[(sorted.len() * percent).div_ceil(100) - 1]
}

fn cmd_history(
    paths: &AppPaths,
    limit: usize,
    json_mode: bool,
    export_path: Option<&Path>,
) -> anyhow::Result<()> {
    let store = Store::open(&paths.db_file())?;
    let records = store.recent_executions(limit)?;

    if let Some(dst) = export_path {
        let mut lines = Vec::with_capacity(records.len());
        for rec in &records {
            lines.push(serde_json::to_string(rec)?);
        }
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        atomic_write(dst, body.as_bytes())?;
        println!(
            "Exported {} execution record(s) to {}",
            records.len(),
            dst.display()
        );
        return Ok(());
    }

    if json_mode {
        println!("{}", terminal_safe_json(&records)?);
        return Ok(());
    }
    if records.is_empty() {
        println!("No executions recorded yet.");
        return Ok(());
    }

    let mut durations: Vec<u64> = records.iter().map(|r| r.duration_ms).collect();
    durations.sort_unstable();
    let p50 = nearest_rank(&durations, 50);
    let p95 = nearest_rank(&durations, 95);
    println!(
        "Latency (last {} runs): p50={}ms, p95={}ms",
        records.len(),
        p50,
        p95
    );

    for rec in &records {
        let status = if rec.succeeded { "OK " } else { "ERR" };
        let calls = if rec.calls.is_empty() {
            "(no upstream calls)".to_owned()
        } else {
            escape_control(&rec.calls.join(" -> "))
        };
        println!("#{} [{}] {}ms  {}", rec.id, status, rec.duration_ms, calls);
        if let Some(err) = &rec.error_summary {
            println!("  error: {}", escape_control(err));
        }
    }
    Ok(())
}

fn cmd_validate(paths: &AppPaths, json_mode: bool) -> anyhow::Result<()> {
    let report = validate_workspace(paths);
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", report.format_human());
    }
    if !report.ok {
        bail!("validation found {} issue(s)", report.issues.len());
    }
    Ok(())
}

async fn cmd_auth(paths: &AppPaths, command: AuthCommands) -> anyhow::Result<()> {
    let cfg = load_raw_config(paths)?;
    match command {
        AuthCommands::Login { server, no_browser } => {
            let name = ServerName::parse(&server)?;
            let server_cfg = cfg
                .servers
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("server '{name}' not found in config.toml"))?;
            let mcp_url = match &server_cfg.transport {
                UpstreamTransport::Http { url, .. } => Some(url.as_str()),
                UpstreamTransport::Stdio { .. } => None,
            };
            let token = run_pkce_login(
                paths,
                &name,
                server_cfg.oauth.as_ref(),
                mcp_url,
                !no_browser,
            )
            .await?;
            println!(
                "Authenticated '{name}' (refresh_token: {}).",
                if token.refresh_token.is_some() {
                    "yes"
                } else {
                    "no"
                }
            );
            Ok(())
        }
        AuthCommands::Status { json } => {
            let statuses = auth_statuses(paths, &cfg.servers);
            if json {
                println!("{}", serde_json::to_string_pretty(&statuses)?);
                return Ok(());
            }
            if statuses.is_empty() {
                println!("No servers configured with [servers.<name>.oauth].");
                return Ok(());
            }
            for item in &statuses {
                println!("{}: {}", item.server, item.status);
            }
            Ok(())
        }
        AuthCommands::Logout { server } => {
            let name = ServerName::parse(&server)?;
            if delete_token(paths, &name)? {
                println!("Removed stored OAuth token for '{name}'.");
            } else {
                println!("No stored OAuth token found for '{name}'.");
            }
            Ok(())
        }
    }
}

fn resolve_asset_kind(
    paths: &AppPaths,
    name: &AssetName,
    raw_kind: Option<&str>,
) -> anyhow::Result<AssetKind> {
    if let Some(k) = raw_kind {
        return AssetKind::parse(k)
            .ok_or_else(|| anyhow::anyhow!("invalid --kind {k:?}; expected 'script' or 'skill'"));
    }
    detect_versioned_kind(paths, name)?
        .ok_or_else(|| anyhow::anyhow!("no saved versions found for '{name}'"))
}

fn cmd_rollback(
    paths: &AppPaths,
    raw_name: &str,
    raw_kind: Option<&str>,
    version: Option<&str>,
    list_only: bool,
) -> anyhow::Result<()> {
    let name = AssetName::parse(raw_name)?;
    let kind = resolve_asset_kind(paths, &name, raw_kind)?;

    if list_only {
        let versions = list_versions(paths, kind, &name)?;
        if versions.is_empty() {
            println!("No saved versions for '{}' ({}).", name, kind.dir_name());
        } else {
            for v in versions {
                println!("{v}");
            }
        }
        return Ok(());
    }

    let result = rollback_asset(paths, kind, &name, version)?;
    let store = Store::open(&paths.db_file())?;
    match kind {
        AssetKind::Script => {
            let scripts = load_active_scripts(paths)?;
            if let Some(restored) = scripts.iter().find(|s| s.manifest.name == name) {
                record_script_hash(paths, &name, &restored.code)?;
            }
            store.replace_scripts(&scripts)?;
        }
        AssetKind::Skill => store.replace_skills(&load_active_skills(paths)?)?,
    }
    let backup = result.backup_version.as_deref().unwrap_or("none");
    println!(
        "Rolled back {} '{}' to {} (previous active saved as {}).",
        kind.dir_name(),
        name,
        result.restored_version,
        backup
    );
    Ok(())
}

fn cmd_diff(
    paths: &AppPaths,
    raw_name: &str,
    raw_kind: Option<&str>,
    version: Option<&str>,
) -> anyhow::Result<()> {
    let name = AssetName::parse(raw_name)?;
    let kind = resolve_asset_kind(paths, &name, raw_kind)?;
    let diff = diff_asset(paths, kind, &name, version)?;
    println!("{diff}");
    Ok(())
}

async fn cmd_daemon(paths: &AppPaths, command: DaemonCommands) -> anyhow::Result<()> {
    match command {
        DaemonCommands::Start { addr } => {
            // Refuse an unapproved overlay here: the spawned server would only log it.
            load_raw_config(paths)?;
            let rec = start_daemon(paths, addr).await?;
            println!(
                "toolweir daemon running (pid {}, http://{}/mcp)",
                rec.pid, rec.addr
            );
            Ok(())
        }
        DaemonCommands::Status { json } => {
            let st = daemon_status(paths).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else if st.running {
                println!(
                    "running (pid {}, addr {}, tools {})",
                    st.pid.unwrap_or(0),
                    st.addr.as_deref().unwrap_or("?"),
                    st.tools.unwrap_or(0)
                );
            } else {
                println!("stopped");
            }
            Ok(())
        }
        DaemonCommands::Stop => {
            if stop_daemon(paths)? {
                println!("toolweir daemon stopped.");
            } else {
                println!("toolweir daemon is not running.");
            }
            Ok(())
        }
    }
}
