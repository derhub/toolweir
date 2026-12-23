//! `tw call`, `tw runs list|show`, `tw resolve`, `tw secret set`. Every command but
//! `secret set` first recovers calls a crashed process left `Intended`. Shown text has
//! control and hidden characters escaped (behaviour of the legacy
//! `src/store/workflows.rs` `escape_control`).

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};
use tw_gateway::{CallRequest, Delivered, Gateway, Recovered, ServersFile};
use tw_model::{
    Body, CallId, Class, EffectEvent, Event, LineageId, Outcome, Resolution, RunEnd, RunId,
    SecretName, ServerName, StepLabel, Target, ToolName, UnknownCause,
};
use tw_policy::Policy;
use tw_secrets::{Resolved, Scrubber, SecretsFile, Vault, VaultError};
use tw_store::Store;
use zeroize::Zeroizing;

use crate::approve::TerminalApprover;

/// `tw call` exits with this when the outcome is unknown and needs `tw resolve`.
const EXIT_UNKNOWN: u8 = 3;
/// Lineage of every `tw call --step`: one label names one effect across CLI runs, so
/// repeating a labeled call is blocked as a duplicate. Unlabeled calls get a fresh
/// lineage per run.
const CLI_LINEAGE: &str = "cli";

#[derive(Parser)]
#[command(
    name = "tw",
    about = "Guarded upstream MCP calls of the toolweir event core"
)]
pub(crate) struct Cli {
    /// Directory holding servers.toml, policy.toml, and the store; defaults to the
    /// platform config and data directories.
    #[arg(long, env = "TW_HOME", global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Gateway(GatewayCommand),
    /// Manage vault secrets. Arguments refer to one as `{"$secret": "<name>"}`.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
}

/// Commands that open the store and recover first.
#[derive(Subcommand)]
enum GatewayCommand {
    /// Call one upstream tool through the gateway. Breaker and rate limits count only
    /// within one tw process, so they do not span separate `tw call` runs.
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
    /// Settle a call whose outcome is unknown.
    Resolve {
        run: String,
        call: String,
        outcome: ResolveOutcome,
    },
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Store a secret in the OS keychain. The value is read from stdin (not echoed on
    /// a terminal), never from the command line.
    Set { name: String },
}

#[derive(Subcommand)]
enum RunsCommand {
    List,
    Show { run: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum ResolveOutcome {
    Done,
    NotDone,
}

struct Paths {
    config: PathBuf,
    data: PathBuf,
}

impl Paths {
    fn resolve(home: Option<PathBuf>) -> anyhow::Result<Self> {
        if let Some(home) = home {
            return Ok(Self {
                config: home.clone(),
                data: home,
            });
        }
        let config = dirs::config_dir().context("no config directory")?;
        let data = dirs::data_local_dir().context("no data directory")?;
        Ok(Self {
            config: config.join("toolweir").join("tw"),
            data: data.join("toolweir").join("tw"),
        })
    }
}

pub(crate) async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let paths = Paths::resolve(cli.home)?;
    let command = match cli.command {
        Command::Secret {
            command: SecretCommand::Set { name },
        } => return secret_set(&open_vault(&paths)?, &SecretName::parse(&name)?),
        Command::Gateway(command) => command,
    };
    let preapproved = matches!(command, GatewayCommand::Call { approve: true, .. });
    let mut gateway = open_gateway(&paths, preapproved)?;
    for recovered in gateway.recover().await? {
        eprintln!("recovered {}", recovered_line(&recovered));
    }
    match command {
        GatewayCommand::Call {
            target, args, step, ..
        } => call(&mut gateway, &target, &args, step.as_deref()).await,
        GatewayCommand::Runs {
            command: RunsCommand::List,
        } => runs_list(gateway.store()),
        GatewayCommand::Runs {
            command: RunsCommand::Show { run },
        } => runs_show(gateway.store(), &RunId::parse(&run)?),
        GatewayCommand::Resolve { run, call, outcome } => {
            let (run, call) = (RunId::parse(&run)?, CallId::parse(&call)?);
            gateway.resolve(&run, &call, matches!(outcome, ResolveOutcome::Done))?;
            println!("resolved run={run} call={call}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn open_vault(paths: &Paths) -> anyhow::Result<Vault> {
    let sources = SecretsFile::parse(&read_optional(&paths.config.join("secrets.toml"))?)?;
    Ok(Vault::new(
        tw_secrets::default_keystore()?,
        paths.data.join("keys.lock"),
        sources,
    ))
}

/// Keys come from the vault; the digest key of the first release's `digest.key` file is
/// imported once and the file removed.
fn open_gateway(paths: &Paths, preapproved: bool) -> anyhow::Result<Gateway> {
    let servers = ServersFile::parse(&read_optional(&paths.config.join("servers.toml"))?)?;
    let policy = Policy::parse(&read_optional(&paths.config.join("policy.toml"))?)?;
    let vault = open_vault(paths)?;
    // The store names its key entries and says whether new keys may be made; the
    // unlock then refuses keys whose check value it does not hold.
    let unkeyed = Store::prepare(&paths.data.join("tw.db"))?;
    let master = vault.master_key(unkeyed.store_id(), unkeyed.may_create_master())?;
    let key = vault.digest_key(
        unkeyed.store_id(),
        &paths.data.join("digest.key"),
        unkeyed.digest_check(),
        unkeyed.may_create_digest(),
    )?;
    let store = unkeyed.unlock(&master, &key)?;
    Ok(Gateway::new(
        store,
        servers,
        policy,
        key,
        vault,
        Box::new(TerminalApprover { preapproved }),
    )?)
}

fn read_optional(path: &Path) -> anyhow::Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

async fn call(
    gateway: &mut Gateway,
    target: &str,
    args: &str,
    step: Option<&str>,
) -> anyhow::Result<ExitCode> {
    let Some((server, tool)) = target.split_once('.') else {
        bail!(
            "target {:?} must be <server>.<tool>",
            escape_control(target)
        );
    };
    let (server, tool) = (ServerName::parse(server)?, ToolName::parse(tool)?);
    let args: Map<String, Value> = match serde_json::from_str(args) {
        Ok(Value::Object(map)) => map,
        Ok(_) => bail!("arguments must be a JSON object"),
        Err(err) => bail!("arguments are not valid JSON: {err}"),
    };
    refuse_plaintext_secrets(gateway, &args)?;
    let label = step.map(StepLabel::parse).transpose()?;
    let lineage = label
        .as_ref()
        .map(|_| LineageId::parse(CLI_LINEAGE))
        .transpose()?;
    let input = json!({ "t": format!("{server}.{tool}"), "a": args, "step": step });
    let mut run = gateway.start_run(lineage, &input)?;
    let request = CallRequest {
        server,
        tool,
        args,
        label,
    };
    let delivered = match gateway.invoke(&mut run, request).await {
        Ok(delivered) => delivered,
        Err(err) => {
            // A failure after `Intended` leaves the call open; finishing may fail too,
            // and the invoke error is the one to report.
            if let Err(finish) = gateway.finish(&run, Err(&err.to_string())) {
                eprintln!(
                    "unknown run={} call=unknown: finishing the run also failed ({}); check tw runs show {}",
                    run.run,
                    escape_control(&finish.to_string()),
                    run.run
                );
                eprintln!("tw: {}", escape_control(&err.to_string()));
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
            // The run stays open: it needs `tw resolve`, not a guess.
            eprintln!(
                "The upstream may have applied this call. Check it, then run: tw resolve {run_id} {call} done|not-done"
            );
            let cause = cause_name(*cause);
            let line = format!("unknown run={run_id} call={call} cause={cause}");
            (line, None, ExitCode::from(EXIT_UNKNOWN))
        }
        Delivered::Denied { call, rule } => {
            gateway.finish(&run, Err(&format!("denied by {rule}")))?;
            (
                format!("denied run={run_id} call={call} rule={rule}"),
                None,
                ExitCode::FAILURE,
            )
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

/// Refuses arguments that hold the value of any secret the policy or `secrets.toml`
/// names, in any scrubbed form: a secret is passed as `{"$secret": name}`, so its value
/// never reaches the log or a tool the policy did not allow it for.
fn refuse_plaintext_secrets(gateway: &Gateway, args: &Map<String, Value>) -> anyhow::Result<()> {
    let mut names = gateway.policy().secret_names();
    names.extend(gateway.vault().configured_names());
    let args = Value::Object(args.clone());
    for name in names {
        let value = match gateway.vault().resolve(&name) {
            Ok(Resolved::Value(value)) => value,
            Ok(Resolved::Placeholder(_)) | Err(VaultError::NotSet(_)) => continue,
            Err(err) => bail!("cannot check the arguments against secret {name}: {err}"),
        };
        if Scrubber::new([value.expose()]).found_in_json(&args) {
            bail!(
                "the arguments hold the value of secret {name}; pass {{\"$secret\": \"{name}\"}} instead"
            );
        }
    }
    Ok(())
}

fn secret_set(vault: &Vault, name: &SecretName) -> anyhow::Result<ExitCode> {
    let value = read_secret_value(name)?;
    vault.set_secret(name, &value)?;
    println!("secret {name} set");
    Ok(ExitCode::SUCCESS)
}

/// One line from a terminal with echo off, or all of piped stdin without its final
/// newline.
fn read_secret_value(name: &SecretName) -> anyhow::Result<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    if let Some(_echo_off) = EchoOff::on_terminal()? {
        eprint!("value for secret {name}: ");
        std::io::stdin().read_line(&mut value)?;
        eprintln!();
    } else {
        std::io::stdin().read_to_string(&mut value)?;
    }
    let trimmed = value.trim_end_matches(['\n', '\r']).len();
    value.truncate(trimmed);
    Ok(value)
}

/// Terminal echo turned off until drop.
struct EchoOff {
    #[cfg(unix)]
    saved: libc::termios,
}

impl EchoOff {
    #[cfg(unix)]
    fn on_terminal() -> anyhow::Result<Option<Self>> {
        // SAFETY: isatty and tcgetattr only read the state of fd 0 into `saved`.
        unsafe {
            if libc::isatty(libc::STDIN_FILENO) != 1 {
                return Ok(None);
            }
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut saved) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut quiet = saved;
            quiet.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Some(Self { saved }))
        }
    }

    #[cfg(not(unix))]
    fn on_terminal() -> anyhow::Result<Option<Self>> {
        Ok(None)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the attributes tcgetattr returned for the same fd.
        #[cfg(unix)]
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.saved);
        }
    }
}

fn runs_list(store: &Store) -> anyhow::Result<ExitCode> {
    for run in store.list_runs()? {
        println!(
            "{} state={} lineage={} started_at={}",
            run.run,
            run.state,
            run.lineage,
            run.started_at.get()
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// One run's calls, folded from its events in `seq` order.
fn runs_show(store: &Store, run: &RunId) -> anyhow::Result<ExitCode> {
    let events = store.read_run(run)?;
    if events.is_empty() {
        bail!("no run {run}");
    }
    let mut lineage = String::new();
    let mut state = "running";
    let mut calls: Vec<(CallId, CallView)> = Vec::new();
    for Event { body, .. } in &events {
        match body {
            Body::RunStarted { lineage: l, .. } => lineage = l.to_string(),
            Body::Finished { end } => {
                state = match end {
                    RunEnd::Completed(_) => "completed",
                    RunEnd::Failed(_) => "failed",
                }
            }
            Body::Effect(effect) => fold_call(&mut calls, effect),
        }
    }
    println!("run={run} lineage={lineage} state={state}");
    for (call, view) in calls {
        println!(
            "{}",
            escape_control(&format!("call={call} {}", view.render()))
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Default)]
struct CallView {
    target: Option<Target>,
    class: Option<Class>,
    state: &'static str,
    detail: String,
}

impl CallView {
    fn render(&self) -> String {
        let target = self
            .target
            .as_ref()
            .map_or_else(|| "-".to_owned(), Target::to_string);
        let class = match self.class {
            Some(Class::Read) => "read",
            Some(Class::Write) => "write",
            None => "-",
        };
        format!(
            "target={target} class={class} state={}{}",
            self.state, self.detail
        )
    }
}

fn fold_call(calls: &mut Vec<(CallId, CallView)>, effect: &EffectEvent) {
    let id = effect.call();
    let index = match calls.iter().position(|(call, _)| call == id) {
        Some(index) => index,
        None => {
            calls.push((id.clone(), CallView::default()));
            calls.len() - 1
        }
    };
    let view = &mut calls[index].1;
    view.detail.clear();
    match effect {
        EffectEvent::Intended { target, class, .. } => {
            view.target = Some(target.clone());
            view.class = Some(*class);
            view.state = "intended";
        }
        EffectEvent::Denied { rule, .. } => {
            view.state = "denied";
            view.detail = format!(" rule={rule}");
        }
        EffectEvent::Completed { outcome, .. } => {
            view.state = match outcome {
                Outcome::Ok(_) => "done",
                Outcome::ToolError(_) => "error",
                Outcome::NotSent => "not_sent",
            };
        }
        EffectEvent::Unknown { cause, .. } => {
            view.state = "unknown";
            view.detail = format!(" cause={}", cause_name(*cause));
        }
        EffectEvent::Resolved { to, .. } => {
            view.state = match to {
                Resolution::Done(_) => "done",
                Resolution::NotDone => "not_done",
            };
            view.detail = " resolved_by=user".to_owned();
        }
    }
}

fn recovered_line(recovered: &Recovered) -> String {
    let outcome = match &recovered.outcome {
        Delivered::Unknown { cause, .. } => format!("unknown cause={}", cause_name(*cause)),
        Delivered::Ok { .. } => "ok".to_owned(),
        Delivered::ToolError { .. } => "tool_error".to_owned(),
        Delivered::NotSent { .. } => "not_sent".to_owned(),
        Delivered::Denied { rule, .. } => format!("denied rule={rule}"),
        Delivered::DuplicateBlocked { .. } => "duplicate_blocked".to_owned(),
        Delivered::LabelArgsChanged { .. } => "label_args_changed".to_owned(),
    };
    escape_control(&format!(
        "run={} call={} {outcome}",
        recovered.run, recovered.call
    ))
}

const fn cause_name(cause: UnknownCause) -> &'static str {
    match cause {
        UnknownCause::Crash => "crash",
        UnknownCause::Timeout => "timeout",
        UnknownCause::TransportLost => "transport_lost",
    }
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
