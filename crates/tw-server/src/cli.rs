//! The `toolweir` commands. Every [`GatewayCommand`] first recovers calls a crashed process
//! left `Intended`, and so does a server before it serves. Those that neither send a call the user asked for, carry out the user's
//! decision about a write, nor belong to a dry run then settle unknown writes as far as
//! policy allows. Shown text has control and hidden characters escaped.

use std::fs;
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use tw_gateway::{
    CallRequest, Choice, Delivered, ForkRequest, Gateway, GatewayError, NEEDS_AUTH_RULE, Queued,
    REDACTED_RULE, REDACTED_WHY, Recovered, RollbackRequest, ServersFile, Unchecked, Verdict,
};
use tw_model::{
    Body, CallId, DigestKey, LineageId, Mode, RunId, ScriptName, SecretName, ServerName, SignalId,
    SignalName, StepLabel, Target, ToolName, rounded_number,
};
use tw_policy::Policy;
use tw_sandbox::SandboxError;
use tw_secrets::{Scrubber, SecretsFile, Vault};
use tw_store::{EffectState, Store};

use crate::approve::{self, TerminalApprover};
use crate::daemon::DaemonCommand;
use crate::own::own_paths;
use crate::runs::cause_name;
use crate::{
    daemon, doctor, home, import, mcp, oauth, purge, runs, script, scripts, secret, validate,
};

/// Exit code when the outcome of a call is unknown and needs `toolweir resolve`.
pub(crate) const EXIT_UNKNOWN: u8 = 3;
/// Lineage of every `toolweir call --step`: one label names one effect across CLI runs, so
/// repeating a labeled call is blocked as a duplicate. Unlabeled calls get a fresh
/// lineage per run.
const CLI_LINEAGE: &str = "cli";

#[derive(Parser)]
#[command(
    name = "toolweir",
    about = "Guarded upstream MCP calls of the toolweir event core"
)]
pub(crate) struct Cli {
    /// Directory holding servers.toml, policy.toml, and the store; defaults to the
    /// platform config and data directories. Secrets and logins are kept per home.
    #[arg(long, env = "TW_HOME", global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Gateway(GatewayCommand),
    /// Serve `search` and `execute` to an agent over MCP, on stdio by default.
    Mcp {
        /// Serve Streamable HTTP at `http://<addr>/mcp` instead. Clients authenticate
        /// with the bearer token in TW_HTTP_TOKEN when it is set.
        #[arg(long, value_name = "ADDR")]
        http: Option<SocketAddr>,
        /// Allow --http on an address other hosts can reach; needs TW_HTTP_TOKEN.
        #[arg(long, requires = "http")]
        allow_non_loopback: bool,
        /// What `toolweir daemon` tells its own server from others by.
        #[arg(long, hide = true, requires = "http")]
        daemon_id: Option<String>,
    },
    /// Manage vault secrets. Arguments refer to one as `{"$secret": "<name>"}`.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// Manage logins to upstream servers.
    Oauth {
        #[command(subcommand)]
        command: OauthCommand,
    },
    /// Run the MCP server in the background, shared by the agents that attach to it.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    /// Check the configuration, the secrets it names, the store, and every server. Sends no
    /// tool call.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Check the configuration files and the given manifests, without opening anything else.
    Validate {
        #[arg(long)]
        json: bool,
        /// Manifests as `toolweir scripts review` takes them.
        manifests: Vec<PathBuf>,
    },
    /// Append the servers of another MCP client's configuration to servers.toml. Shows what
    /// it would write unless --apply is given.
    ImportMcp {
        /// A JSON file with "mcpServers" (Claude, Cursor) or "mcp" (OpenCode).
        path: PathBuf,
        /// Write servers.toml, and keep the credentials found in the OS keychain.
        #[arg(long)]
        apply: bool,
    },
}

/// Commands that open the store and recover first.
#[derive(Subcommand)]
enum GatewayCommand {
    /// Call one upstream tool through the gateway.
    Call {
        /// `<server>.<tool>`
        target: String,
        /// Tool arguments as a JSON object.
        args: String,
        /// Step label; a labeled call that was already sent is blocked as a duplicate.
        #[arg(long)]
        step: Option<String>,
        /// Approve this call's arguments without a prompt. A policy deny still holds.
        #[arg(long)]
        approve: bool,
    },
    /// List runs or show one run's calls.
    Runs {
        #[command(subcommand)]
        command: RunsCommand,
    },
    /// Settle a call whose outcome is unknown, then resume its script.
    Resolve {
        run: String,
        call: String,
        outcome: ResolveOutcome,
        /// With `done`: the tool's result as JSON, which the script receives; null when
        /// not given.
        #[arg(long, value_name = "JSON")]
        result: Option<String>,
    },
    /// Show the call a suspended script waits for, approve it, and resume the script.
    /// Answering no leaves it waiting; `deny` refuses it.
    Approve {
        run: String,
        call: String,
        /// Approve the shown call without a prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Refuse the call a suspended script waits for and resume the script, which gets a
    /// `ToolDenied` error.
    Deny { run: String, call: String },
    /// Send a script the signal it waits for with `tw.signal(name)`, or will wait for.
    Signal {
        run: String,
        name: String,
        /// What `tw.signal` gives the script.
        #[arg(value_name = "JSON", allow_hyphen_values = true)]
        payload: String,
        /// Names this signal, so sending it again changes nothing; random when not given.
        #[arg(long)]
        id: Option<String>,
    },
    /// Continue a script run whose process died, whose unknown call is settled, or that can
    /// go on after a sleep or signal.
    Resume { run: String },
    /// Run a script run again from a step, reusing what it did up to there. A step is a
    /// label, or a call id from `runs show`. Every write sent after it needs a decision:
    /// keep its result, or send it again. An unfinished run ends and the fork replaces it.
    Fork {
        run: String,
        /// The last step to keep.
        #[arg(long, value_name = "STEP")]
        at: String,
        /// Reuse the results of these later writes; nothing is sent for them.
        #[arg(long, value_name = "STEP", num_args = 1..)]
        keep: Vec<String>,
        /// Send these later writes again when the script issues them.
        #[arg(long, value_name = "STEP", num_args = 1..)]
        rerun: Vec<String>,
        /// Decide every later write that --keep and --rerun do not name.
        #[arg(long, value_name = "DECISION")]
        all: Option<ForkChoice>,
        /// Run this script instead of the one the run recorded.
        #[arg(long, value_name = "FILE")]
        script: Option<PathBuf>,
        /// Send no write and leave the run as it is; prints the writes a fork would send.
        #[arg(long)]
        dry_run: bool,
    },
    /// Reverse the writes a run sent, last completed first, with the compensators policy
    /// declares. Halts at the first one that does not succeed. Nothing is sent before every
    /// write has a compensator or a decision; an unfinished run ends.
    Rollback {
        run: String,
        /// Call the compensator of these writes again after a try that did not succeed.
        #[arg(long, value_name = "CALL", num_args = 1..)]
        retry: Vec<String>,
        /// Leave these writes as they are.
        #[arg(long, value_name = "CALL", num_args = 1..)]
        skip: Vec<String>,
        /// These writes were reversed by other means.
        #[arg(long, value_name = "CALL", num_args = 1..)]
        compensated: Vec<String>,
        /// Approve every compensator without a prompt. A policy deny still holds.
        #[arg(long)]
        approve: bool,
    },
    /// Delete payloads 30 days after a run ended, its events after 180, and what blocks a
    /// repeated write after 365. A run that is not over or holds an unsettled write is kept
    /// whole. A serving `toolweir mcp` does this every day.
    Purge,
    /// Review the scripts agents may run by name with `tw.run`, and skills.
    Scripts {
        #[command(subcommand)]
        command: ScriptsCommand,
    },
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Store a secret in the OS keychain. The value is read from stdin (not echoed on
    /// a terminal), never from the command line.
    Set { name: String },
}

#[derive(Subcommand)]
enum OauthCommand {
    /// Log in to a server with transport "http" in the browser, and keep the login in the
    /// OS keychain. It replaces an earlier one.
    Login { server: String },
}

#[derive(Subcommand)]
enum RunsCommand {
    List,
    Show { run: String },
}

#[derive(Subcommand)]
enum ScriptsCommand {
    /// Show a script or skill with what it would be granted, and record the review once you
    /// agree on the terminal. It replaces the review the name had.
    Review {
        /// TOML file with `name`, `description`, `file` (relative to it) and optionally
        /// `kind = "skill"`, `runs = ["<script>"]` and `[[grant]]` tables with
        /// `tool = "<server>.<tool>"`, `ask = "once"` or `"every_time"`, and `compensate`,
        /// written as in policy.toml. A granted write asks every time unless it can be undone or
        /// `ask` says otherwise; `ask` in policy.toml wins.
        manifest: PathBuf,
    },
    /// Review the script of a completed run, with the tools that run called, so agents can run it
    /// by name. Shows it and asks as `review` does.
    Keep(scripts::KeepArgs),
    /// List the current reviews.
    List,
    /// Show one review and the reviewed text.
    Show { name: String },
    /// Take back a review: `tw.run` refuses the name, and a run that uses it is asked about
    /// its writes again.
    Withdraw { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum ResolveOutcome {
    Done,
    NotDone,
}

#[derive(Clone, Copy, ValueEnum)]
enum ForkChoice {
    Keep,
    Rerun,
}

impl From<ForkChoice> for Choice {
    fn from(choice: ForkChoice) -> Self {
        match choice {
            ForkChoice::Keep => Self::Keep,
            ForkChoice::Rerun => Self::Rerun,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Paths {
    /// The `--home` both come from, if any.
    pub(crate) home: Option<PathBuf>,
    pub(crate) config: PathBuf,
    pub(crate) data: PathBuf,
}

impl Paths {
    fn resolve(home: Option<PathBuf>) -> anyhow::Result<Self> {
        if let Some(home) = home {
            return Ok(Self {
                config: home.clone(),
                data: home.clone(),
                home: Some(home),
            });
        }
        let config = dirs::config_dir().context("no config directory")?;
        let data = home::default_data().context("no data directory")?;
        Ok(Self {
            home: None,
            config: config.join("toolweir").join("tw"),
            data,
        })
    }
}

pub(crate) async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let paths = Paths::resolve(cli.home)?;
    let command = match cli.command {
        Command::Secret {
            command: SecretCommand::Set { name },
        } => return secret::set(&open_vault(&paths)?, &SecretName::parse(&name)?),
        Command::Oauth {
            command: OauthCommand::Login { server },
        } => {
            let servers = read_servers(&paths)?;
            let server = ServerName::parse(server)?;
            return oauth::login(servers, &server, &open_vault(&paths)?).await;
        }
        Command::Daemon { command } => return daemon::run(&paths, command).await,
        Command::Doctor { json } => return doctor::doctor(&paths, json).await,
        Command::Validate { json, manifests } => {
            return validate::validate(&paths, &manifests, json).await;
        }
        Command::ImportMcp { path, apply } => {
            let servers = paths.config.join("servers.toml");
            return import::import(&path, &servers, &open_vault(&paths)?, apply);
        }
        Command::Mcp {
            http,
            allow_non_loopback,
            daemon_id,
        } => {
            mcp::serve(paths, http, allow_non_loopback, daemon_id).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Gateway(command) => command,
    };
    let preapproved = matches!(
        command,
        GatewayCommand::Call { approve: true, .. } | GatewayCommand::Rollback { approve: true, .. }
    );
    let gateway = open_gateway(&paths, preapproved)?;
    recover(&gateway).await?;
    // Parsed first: the call the user is about to settle is theirs to decide.
    let deciding = match &command {
        GatewayCommand::Resolve { run, call, .. } => {
            Some((RunId::parse(run)?, CallId::parse(call)?))
        }
        _ => None,
    };
    let deciding = deciding.as_ref().map(|(run, call)| (run, call));
    if settles_unknowns(&gateway, &command)? {
        settle_unknowns(&gateway, deciding).await?;
    }
    match command {
        GatewayCommand::Call {
            target, args, step, ..
        } => call(&gateway, &target, &args, step.as_deref()).await,
        GatewayCommand::Runs {
            command: RunsCommand::List,
        } => runs::list(&gateway.store()),
        GatewayCommand::Runs {
            command: RunsCommand::Show { run },
        } => runs::show(&gateway, &RunId::parse(&run)?),
        GatewayCommand::Resolve {
            run,
            call,
            outcome,
            result,
        } => {
            let (run, call) = (RunId::parse(&run)?, CallId::parse(&call)?);
            let result = given_result(&gateway, outcome, result.as_deref())?;
            let verdict = match outcome {
                ResolveOutcome::Done => Verdict::Done(&result),
                ResolveOutcome::NotDone => Verdict::NotDone,
            };
            let unchecked = gateway.resolve(&run, &call, verdict)?;
            println!("resolved run={run} call={call}");
            if let Some(Unchecked { target, rule }) = unchecked {
                note(&escape_control(&format!(
                    "Warning: {target} cannot be looked at now ({rule}), so nothing checked that the write was not done. If it was, doing it again makes its undo restore the wrong contents."
                )));
            }
            match script::resume(&gateway, &run).await {
                // A `toolweir call` run has no script to continue.
                Err(SandboxError::Gateway(GatewayError::NotReplayable { .. })) => {
                    Ok(ExitCode::SUCCESS)
                }
                report => Ok(script::print(&gateway, &report?)),
            }
        }
        GatewayCommand::Approve { run, call, yes } => {
            let (run, call) = (RunId::parse(&run)?, CallId::parse(&call)?);
            let pending = gateway.pending_approval(&run, &call)?;
            if !approve::confirm(&gateway, &pending.request(), yes)? {
                println!("still_waiting run={run} call={call}");
                return Ok(ExitCode::FAILURE);
            }
            gateway.decide(&pending, true)?;
            Ok(script::print(
                &gateway,
                &script::resume(&gateway, &run).await?,
            ))
        }
        GatewayCommand::Deny { run, call } => {
            let (run, call) = (RunId::parse(&run)?, CallId::parse(&call)?);
            gateway.decide(&gateway.pending_approval(&run, &call)?, false)?;
            Ok(script::print(
                &gateway,
                &script::resume(&gateway, &run).await?,
            ))
        }
        GatewayCommand::Signal {
            run,
            name,
            payload,
            id,
        } => {
            let id = id.map(SignalId::parse).transpose()?;
            let (run, name) = (RunId::parse(&run)?, SignalName::parse(&name)?);
            signal(&gateway, &run, &name, &payload, id)
        }
        GatewayCommand::Resume { run } => {
            let report = script::resume(&gateway, &RunId::parse(&run)?).await?;
            Ok(script::print(&gateway, &report))
        }
        GatewayCommand::Fork {
            run,
            at,
            keep,
            rerun,
            all,
            script,
            dry_run,
        } => {
            let source = match &script {
                Some(path) => Some(read_script(&gateway, path)?),
                None => None,
            };
            let request = ForkRequest {
                parent: &RunId::parse(&run)?,
                at: &at,
                keep: &keep,
                rerun: &rerun,
                rest: all.map(Choice::from),
                source: source.as_deref(),
                dry_run,
            };
            let forked = script::sandbox()?.fork(&gateway, &request).await;
            if let Err(SandboxError::Interrupted { run, .. }) = &forked {
                script::note_signals_left(&gateway, request.parent, run);
            }
            Ok(script::print_fork(&gateway, request.parent, &forked?))
        }
        GatewayCommand::Rollback {
            run,
            retry,
            skip,
            compensated,
            ..
        } => {
            let request = RollbackRequest {
                run: &RunId::parse(&run)?,
                retry: &call_ids(&retry)?,
                skip: &call_ids(&skip)?,
                compensated: &call_ids(&compensated)?,
            };
            rollback(&gateway, &request).await
        }
        GatewayCommand::Purge => purge::run(&gateway),
        GatewayCommand::Scripts { command } => match command {
            ScriptsCommand::Review { manifest } => scripts::review(&gateway, &manifest).await,
            ScriptsCommand::Keep(args) => scripts::keep(&gateway, args).await,
            ScriptsCommand::List => scripts::list(&gateway),
            ScriptsCommand::Show { name } => scripts::show(&gateway, &ScriptName::parse(name)?),
            ScriptsCommand::Withdraw { name } => {
                scripts::withdraw(&gateway, &ScriptName::parse(name)?)
            }
        },
    }
}

pub(crate) async fn recover(gateway: &Gateway) -> anyhow::Result<()> {
    for recovered in gateway.recover().await? {
        note(&format!("recovered {}", recovered_line(&recovered)));
    }
    Ok(())
}

pub(crate) async fn settle_unknowns(
    gateway: &Gateway,
    deciding: Option<(&RunId, &CallId)>,
) -> anyhow::Result<()> {
    let tell = |settled| note(&settled_line(&settled));
    Ok(gateway.settle_unknowns(deciding, tell).await?)
}

/// Whether `command` first settles unknown writes, which can send one again. Not when the
/// user is deciding about a sent write: the decision is made on what they were shown, and a
/// resend could apply, or reverse, the write a second time. `resolve` names its write, so
/// only that one is left alone. Not before `call` either: it may be the same write as a lost
/// one, which its approval prompt then names. A dry run sends no write.
fn settles_unknowns(gateway: &Gateway, command: &GatewayCommand) -> anyhow::Result<bool> {
    let run = match command {
        GatewayCommand::Approve { .. }
        | GatewayCommand::Call { .. }
        | GatewayCommand::Deny { .. }
        | GatewayCommand::Fork { .. }
        | GatewayCommand::Purge
        | GatewayCommand::Rollback { .. }
        | GatewayCommand::Scripts { .. }
        | GatewayCommand::Signal { .. } => return Ok(false),
        GatewayCommand::Runs { .. } => return Ok(true),
        GatewayCommand::Resolve { run, .. } | GatewayCommand::Resume { run } => RunId::parse(run)?,
    };
    let events = gateway.store().read_run(&run)?;
    let is_dry_run = matches!(
        events.first().map(|event| &event.body),
        Some(Body::RunStarted {
            mode: Mode::DryRun,
            ..
        })
    );
    Ok(!is_dry_run)
}

fn read_servers(paths: &Paths) -> anyhow::Result<ServersFile> {
    let text = read_optional(&paths.config.join("servers.toml"))?;
    Ok(ServersFile::parse(&text)?)
}

fn open_vault(paths: &Paths) -> anyhow::Result<Vault> {
    let sources = SecretsFile::parse(&read_optional(&paths.config.join("secrets.toml"))?)?;
    vault_of(paths, sources)
}

pub(crate) fn vault_of(paths: &Paths, sources: SecretsFile) -> anyhow::Result<Vault> {
    let keystore = tw_secrets::default_keystore()?;
    let vault = Vault::new(keystore, paths.data.join("keys.lock"), sources);
    Ok(vault.in_home(home::name(paths.home.as_deref())?))
}

pub(crate) fn open_gateway(paths: &Paths, preapproved: bool) -> anyhow::Result<Gateway> {
    let servers = read_servers(paths)?;
    let policy = Policy::parse(&read_optional(&paths.config.join("policy.toml"))?)?;
    policy.check_tool_names(servers.servers.keys())?;
    let vault = open_vault(paths)?;
    let (store, key) = open_store(paths, &vault)?;
    let own = own_paths(paths, &servers, vault.varlock())?;
    Ok(Gateway::new(
        store,
        servers,
        policy,
        key,
        vault,
        Box::new(TerminalApprover { preapproved }),
        own,
    )?)
}

/// Keys come from the vault; the digest key of the first release's `digest.key` file is
/// imported once and the file removed.
pub(crate) fn open_store(paths: &Paths, vault: &Vault) -> anyhow::Result<(Store, DigestKey)> {
    // The store names its key entries and says whether new keys may be made; the
    // unlock then refuses keys whose check value it does not hold.
    let unkeyed = Store::prepare(&store_path(paths))?;
    let master = vault.master_key(unkeyed.store_id(), unkeyed.may_create_master())?;
    let key = vault.digest_key(
        unkeyed.store_id(),
        &paths.data.join("digest.key"),
        unkeyed.digest_check(),
        unkeyed.may_create_digest(),
    )?;
    Ok((unkeyed.unlock(&master, &key)?, key))
}

pub(crate) fn store_path(paths: &Paths) -> PathBuf {
    paths.data.join("tw.db")
}

pub(crate) fn read_optional(path: &Path) -> anyhow::Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub(crate) fn tool_target(target: &str) -> anyhow::Result<(ServerName, ToolName)> {
    let Some((server, tool)) = target.split_once('.') else {
        bail!(
            "target {:?} must be <server>.<tool>",
            escape_control(target)
        );
    };
    Ok((ServerName::parse(server)?, ToolName::parse(tool)?))
}

async fn call(
    gateway: &Gateway,
    target: &str,
    args: &str,
    step: Option<&str>,
) -> anyhow::Result<ExitCode> {
    let (server, tool) = tool_target(target)?;
    let args: Map<String, Value> = match serde_json::from_str(args) {
        Ok(Value::Object(map)) => map,
        Ok(_) => bail!("arguments must be a JSON object"),
        Err(err) => bail!("arguments are not valid JSON: {err}"),
    };
    let given = Value::Object(args.clone());
    refuse_plaintext_secrets(gateway, "arguments", &given)?;
    refuse_rounded("arguments hold", &given)?;
    let label = step.map(StepLabel::parse).transpose()?;
    let lineage = label
        .as_ref()
        .map(|_| LineageId::parse(CLI_LINEAGE))
        .transpose()?;
    let input = json!({ "t": format!("{server}.{tool}"), "a": args, "step": step });
    let run = gateway.start_run(lineage, &input)?;
    let request = CallRequest {
        target: Target::Tool {
            server: server.clone(),
            tool,
        },
        args,
        label,
    };
    let delivered = match gateway.invoke(&run, request).await {
        Ok(delivered) => delivered,
        Err(err) => {
            // A failure after `Intended` leaves the call open; finishing may fail too,
            // and the invoke error is the one to report.
            if let Err(finish) = gateway.finish(&run, Err(&err.to_string())) {
                eprintln!(
                    "unknown run={} call=unknown: finishing the run also failed ({}); check toolweir runs show {}",
                    run.run,
                    escape_control(&finish.to_string()),
                    run.run
                );
                eprintln!("toolweir: {}", escape_control(&err.to_string()));
                return Ok(ExitCode::from(EXIT_UNKNOWN));
            }
            return Err(err.into());
        }
    };
    let run_id = run.run.clone();
    let (line, body, exit) = match &delivered {
        Delivered::Ok { call, result } => {
            gateway.finish(&run, Ok(result))?;
            (
                format!("ok run={run_id} call={call}"),
                Some(result),
                ExitCode::SUCCESS,
            )
        }
        Delivered::ToolError { call, result } => {
            gateway.finish(&run, Err("the tool reported an error"))?;
            (
                format!("tool_error run={run_id} call={call}"),
                Some(result),
                ExitCode::FAILURE,
            )
        }
        Delivered::NotSent { call, reason } => {
            gateway.finish(&run, Err(reason))?;
            eprintln!("{}", escape_control(reason));
            (
                format!("not_sent run={run_id} call={call}"),
                None,
                ExitCode::FAILURE,
            )
        }
        Delivered::Unknown { call, cause } => {
            // The run stays open: it needs `toolweir resolve`, not a guess.
            eprintln!(
                "The upstream may have applied this call. Check it, then run: toolweir resolve {run_id} {call} done|not-done"
            );
            let cause = cause_name(*cause);
            let line = format!("unknown run={run_id} call={call} cause={cause}");
            (line, None, ExitCode::from(EXIT_UNKNOWN))
        }
        Delivered::Denied { call, rule } => {
            gateway.finish(&run, Err(&format!("denied by {rule}")))?;
            if rule.as_str() == NEEDS_AUTH_RULE {
                let login = gateway.vault().command(&format!("oauth login {server}"));
                eprintln!("The server needs a login. Run: {}", escape_control(&login));
            }
            if rule.as_str() == REDACTED_RULE {
                eprintln!("Nothing was sent: {REDACTED_WHY}.");
            }
            (
                format!("denied run={run_id} call={call} rule={rule}"),
                None,
                ExitCode::FAILURE,
            )
        }
        // Only a script run suspends; `toolweir call` asks the terminal.
        Delivered::AwaitingApproval { call } => {
            let line = format!("awaiting_approval run={run_id} call={call}");
            (line, None, ExitCode::FAILURE)
        }
        Delivered::NeedsAuth { call, .. } => {
            let line = format!("needs_auth run={run_id} call={call}");
            (line, None, ExitCode::FAILURE)
        }
        Delivered::LabelArgsChanged { holder } => {
            gateway.finish(&run, Err("step label reused with other arguments"))?;
            eprintln!(
                "Step label already used with different arguments; choose a new --step label."
            );
            let line = format!(
                "label_args_changed run={run_id} holder_run={} holder_call={}",
                holder.run, holder.call
            );
            (line, None, ExitCode::FAILURE)
        }
        Delivered::DuplicateBlocked { holder } => {
            gateway.finish(&run, Err("duplicate of an earlier effect"))?;
            let held = holder.as_ref().map_or_else(String::new, |row| {
                format!(" holder_run={} holder_call={}", row.run, row.call)
            });
            if let Some(row) = holder
                .as_ref()
                .filter(|row| row.state == EffectState::Unknown)
            {
                note(&format!(
                    "That call may have been applied. Check it, then run: toolweir resolve {} {} done|not-done",
                    row.run, row.call
                ));
            }
            (
                format!("duplicate_blocked run={run_id}{held}"),
                None,
                ExitCode::FAILURE,
            )
        }
    };
    println!("{}", escape_control(&line));
    if let Some(result) = body {
        println!("{}", escape_keeping_layout(&format!("{result:#}")));
    }
    Ok(exit)
}

/// Stores the signal; whoever drives or wakes the run delivers it.
fn signal(
    gateway: &Gateway,
    run: &RunId,
    name: &SignalName,
    payload: &str,
    id: Option<SignalId>,
) -> anyhow::Result<ExitCode> {
    let payload: Value = serde_json::from_str(payload)
        .map_err(|err| anyhow::anyhow!("the payload is not valid JSON: {err}"))?;
    refuse_plaintext_secrets(gateway, "contents of the payload", &payload)?;
    refuse_rounded("the payload holds", &payload)?;
    // Both are logged as they are, and no handle can stand in for them.
    let words = [
        ("signal name", Some(name.as_str())),
        ("signal id", id.as_ref().map(SignalId::as_str)),
    ];
    for (what, word) in words {
        let Some(word) = word else { continue };
        if let Some(secret) = held_secret(gateway, what, &Value::from(word))? {
            bail!("the {what} holds the value of secret {secret}; use another");
        }
    }
    let (id, queued) = gateway.signal(run, name, &payload, id)?;
    let sent = match queued {
        Queued::New => "signaled",
        Queued::Duplicate => "duplicate_signal",
    };
    println!("{sent} run={run} signal={name} id={id}");
    if !gateway.scheduler_runs()? {
        note(&format!(
            "No toolweir mcp runs that would wake the run. It goes on when one starts, or now with: toolweir resume {run}"
        ));
    }
    Ok(ExitCode::SUCCESS)
}

async fn rollback(gateway: &Gateway, request: &RollbackRequest<'_>) -> anyhow::Result<ExitCode> {
    let run = request.run;
    let done = gateway.rollback(request).await?;
    for left in &done.left {
        note(&format!("not reversed: call={} {}", left.call, left.reason));
    }
    let by = done
        .run
        .as_ref()
        .map_or_else(String::new, |by| format!(" rollback={by}"));
    for call in &done.compensated {
        println!("compensated run={run} call={call}");
    }
    let Some(stuck) = done.stuck else {
        println!("rolled_back run={run}{by}");
        return Ok(ExitCode::SUCCESS);
    };
    let call = &stuck.call;
    let outcome = outcome_text(&stuck.outcome);
    println!("compensation_stuck run={run} call={call}{by} outcome={outcome}");
    if let Delivered::Unknown { call: sent_as, .. } = &stuck.outcome {
        // Only a compensator of this rollback can be stuck, so there is a run to name.
        let sent_in = done.run.as_ref().unwrap_or(run);
        note(&format!(
            "The upstream may have applied the compensator. Check it, run: toolweir resolve {sent_in} {sent_as} done|not-done, then roll back again."
        ));
        return Ok(ExitCode::from(EXIT_UNKNOWN));
    }
    match &stuck.outcome {
        Delivered::ToolError { result, .. } => {
            println!("{}", escape_keeping_layout(&format!("{result:#}")));
        }
        Delivered::NotSent { reason, .. } => note(&escape_control(reason)),
        _ => {}
    }
    note(&format!(
        "Nothing was sent for the writes before it. To go on, run: toolweir rollback {run} --retry {call}, or --skip or --compensated instead of --retry."
    ));
    Ok(ExitCode::FAILURE)
}

fn call_ids(raw: &[String]) -> anyhow::Result<Vec<CallId>> {
    Ok(raw.iter().map(CallId::parse).collect::<Result<_, _>>()?)
}

/// The edited script of a fork; like one an agent executes, it may not hold a secret.
fn read_script(gateway: &Gateway, path: &Path) -> anyhow::Result<String> {
    let source =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    refuse_plaintext_secrets(gateway, "script lines", &Value::from(source.as_str()))?;
    Ok(source)
}

/// The result `toolweir resolve` settles a call with.
fn given_result(
    gateway: &Gateway,
    outcome: ResolveOutcome,
    result: Option<&str>,
) -> anyhow::Result<Value> {
    let Some(result) = result else {
        return Ok(Value::Null);
    };
    if matches!(outcome, ResolveOutcome::NotDone) {
        bail!("--result goes with done; a call that was not done has no result");
    }
    let result = serde_json::from_str(result)
        .map_err(|err| anyhow::anyhow!("--result is not valid JSON: {err}"))?;
    refuse_plaintext_secrets(gateway, "contents of --result", &result)?;
    refuse_rounded("--result holds", &result)?;
    Ok(result)
}

/// Refuses input that holds the value of any of [`Gateway::secret_names`], in any scrubbed form: a secret is passed as `{"$secret": name}`, so its value never
/// reaches the log or a tool the policy did not allow it for.
pub(crate) fn refuse_plaintext_secrets(
    gateway: &Gateway,
    what: &str,
    input: &Value,
) -> anyhow::Result<()> {
    if let Some(name) = held_secret(gateway, what, input)? {
        bail!(
            "the {what} hold the value of secret {name}; pass {{\"$secret\": \"{name}\"}} instead"
        );
    }
    Ok(())
}

/// Refuses a number that may have been rounded when `input` was read, because it would be sent
/// or given to a script as another one.
fn refuse_rounded(holds: &str, input: &Value) -> anyhow::Result<()> {
    if let Some(number) = rounded_number(input) {
        bail!(
            "{holds} a number too large to pass on exactly (read as {number}); pass it as a string"
        );
    }
    Ok(())
}

/// The first known secret whose value `input` holds.
fn held_secret(gateway: &Gateway, what: &str, input: &Value) -> anyhow::Result<Option<SecretName>> {
    let known = gateway
        .vault()
        .known_values(&gateway.secret_names())
        .map_err(|(name, err)| {
            anyhow::anyhow!("cannot check the {what} against secret {name}: {err}")
        })?;
    let mut known = known.into_iter();
    let held = known.find(|(_, value)| Scrubber::new([value.expose()]).found_in_json(input));
    Ok(held.map(|(name, _)| name))
}

/// A write that comes back unknown from settling was sent a second time, which the user
/// has to know to check it.
fn settled_line(settled: &Recovered) -> String {
    let (run, call, line) = (&settled.run, &settled.call, recovered_line(settled));
    match settled.outcome {
        Delivered::Unknown { .. } => format!(
            "resent {line}\nThe call was sent once more under its upstream key and is still unknown; it will not be sent again. Check it, then run: toolweir resolve {run} {call} done|not-done"
        ),
        _ => format!("settled {line}"),
    }
}

fn recovered_line(recovered: &Recovered) -> String {
    let outcome = outcome_text(&recovered.outcome);
    escape_control(&format!(
        "run={} call={} {outcome}",
        recovered.run, recovered.call
    ))
}

fn outcome_text(outcome: &Delivered) -> String {
    match outcome {
        Delivered::Unknown { cause, .. } => format!("unknown cause={}", cause_name(*cause)),
        Delivered::Ok { .. } => "ok".to_owned(),
        Delivered::ToolError { .. } => "tool_error".to_owned(),
        Delivered::NotSent { .. } => "not_sent".to_owned(),
        Delivered::Denied { rule, .. } => format!("denied rule={rule}"),
        Delivered::AwaitingApproval { .. } => "awaiting_approval".to_owned(),
        Delivered::NeedsAuth { .. } => "needs_auth".to_owned(),
        Delivered::DuplicateBlocked { .. } => "duplicate_blocked".to_owned(),
        Delivered::LabelArgsChanged { .. } => "label_args_changed".to_owned(),
    }
}

/// Prints a line for whoever reads stderr. That reader may be gone, for a server when its
/// client closed its end, and `eprintln!` would then panic in the middle of a run.
pub(crate) fn note(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Renders control, format and default-ignorable characters as Rust escapes, so shown
/// text cannot hide content or drive or reorder the terminal it appears in.
pub(crate) fn escape_control(text: &str) -> String {
    escape_where(text, is_hidden)
}

/// [`escape_control`] for multi-line text: newlines and tabs keep their layout.
pub(crate) fn escape_keeping_layout(text: &str) -> String {
    escape_where(text, |c| c != '\n' && c != '\t' && is_hidden(c))
}

fn escape_where(text: &str, escape: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if escape(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Control characters, plus Unicode format (Cf), line and paragraph separator, and
/// default-ignorable characters.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::escape_control;

    #[test]
    fn escape_control_escapes_terminal_and_bidi_controls() {
        assert_eq!(
            escape_control("ok\u{1b}[2J\u{202e}x\ny"),
            "ok\\u{1b}[2J\\u{202e}x\\ny"
        );
    }
}
