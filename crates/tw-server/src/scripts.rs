//! `toolweir scripts`: the scripts `tw.run` may start and the skills `search` lists. A review is
//! recorded only by an answer typed on a terminal. No option stands in for it, and no MCP tool
//! reaches this command.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::Args;
use serde::Deserialize;
use serde_json::Value;
use tw_gateway::{Gateway, GrantTerms, Kept, Reviewed};
use tw_model::{Decision, RunId, ScriptName, Undo};
use tw_policy::{Ask, CallTemplate, Grant, Manifest, RequestedGrant, Review, ReviewKind};

use crate::approve::ask_tty;
use crate::cli::{escape_control, escape_keeping_layout, refuse_plaintext_secrets, tool_target};
use crate::terminal;

/// Largest skill text; an agent reads all of it at once.
const MAX_SKILL: usize = 64 << 10;

#[derive(Args)]
pub(crate) struct KeepArgs {
    /// A completed run an agent started from a script text of its own.
    run: String,
    /// What agents run the script by. It replaces the review the name had.
    #[arg(long)]
    name: String,
    /// What `search` tells agents about the script. Asked for on the terminal when left out.
    #[arg(long)]
    description: Option<String>,
    /// How to reverse a write of the run, such as
    /// `tracker.create_issue={ tool = "close_issue", args = { id = "$result/id" } }`, written as
    /// `compensate` in policy.toml.
    #[arg(long, value_name = "SERVER.TOOL=CALL")]
    undo: Vec<String>,
    /// Send this write without asking although nothing may be known to undo it.
    #[arg(long, value_name = "SERVER.TOOL")]
    once: Vec<String>,
}

/// The manifest at `path` and the text of the script or skill it names.
pub(crate) fn read(path: &Path) -> anyhow::Result<(Manifest, String)> {
    let read = |path: &Path| {
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
    };
    let manifest = Manifest::parse(&read(path)?)?;
    let source = read(&path.with_file_name("").join(&manifest.file))?;
    if manifest.kind == ReviewKind::Skill && source.len() > MAX_SKILL {
        bail!("the skill is longer than 64 KiB");
    }
    Ok((manifest, source))
}

pub(crate) async fn review(gateway: &Gateway, path: &Path) -> anyhow::Result<ExitCode> {
    let (manifest, source) = read(path)?;
    refuse_plaintext_secrets(gateway, "script lines", &Value::from(source.as_str()))?;
    let review = gateway.draft_review(&manifest, &source).await?;
    ask_and_record(gateway, &review, &source, "")
}

/// Reviews the script of a run. What it is and what it calls is taken from the log of the run.
pub(crate) async fn keep(gateway: &Gateway, args: KeepArgs) -> anyhow::Result<ExitCode> {
    let run = RunId::parse(&args.run)?;
    let name = ScriptName::parse(&args.name)?;
    let grants = requested_grants(&args.undo, &args.once)?;
    let said = Manifest {
        name,
        kind: ReviewKind::Script,
        description: args.description.map_or_else(ask_description, Ok)?,
        file: PathBuf::new(),
        grants,
        runs: [].into(),
    };
    let kept = gateway.draft_kept(&run, &said).await?;
    let source = Value::from(kept.source.as_str());
    refuse_plaintext_secrets(gateway, "script lines", &source)?;
    let origin = origin(gateway, &run, &kept)?;
    ask_and_record(gateway, &kept.review, &kept.source, &origin)
}

/// Free text is typed here and not in the command an agent has the user paste into a shell, where
/// a quote in it would end its word.
fn ask_description() -> anyhow::Result<String> {
    if !io::stdin().is_terminal() {
        bail!("pass --description, or answer on a terminal");
    }
    eprint!("What the script does and the input it takes, for agents that search: ");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if terminal::more_lines_waiting() {
        // Left there, the shell would run the rest as commands.
        terminal::discard_input()?;
        bail!(
            "the description must be one line, but more lines followed it; enter one line or pass --description"
        );
    }
    Ok(line.trim().to_owned())
}

fn requested_grants(undo: &[String], once: &[String]) -> anyhow::Result<Vec<RequestedGrant>> {
    let mut grants = BTreeMap::new();
    for text in undo {
        let Some((name, call)) = text.split_once('=') else {
            bail!("--undo {text:?} must be <server>.<tool>=<call>");
        };
        let tool = tool_target(name.trim())?;
        let call = toml::de::ValueDeserializer::parse(call.trim())
            .and_then(CallTemplate::deserialize)
            .with_context(|| format!("invalid --undo of {name}"))?;
        let grant = RequestedGrant {
            tool: tool.clone(),
            ask: None,
            compensate: Some(call),
        };
        if grants.insert(tool, grant).is_some() {
            bail!("--undo names {name} more than once");
        }
    }
    for name in once {
        let tool = tool_target(name)?;
        let grant = grants.entry(tool.clone()).or_insert(RequestedGrant {
            tool,
            ask: None,
            compensate: None,
        });
        grant.ask = Some(Ask::Once);
    }
    Ok(grants.into_values().collect())
}

/// Lines on where the kept script is from, what it replaces, and how the tools that only their
/// server calls reads stop asking.
fn origin(gateway: &Gateway, run: &RunId, kept: &Kept) -> anyhow::Result<String> {
    let name = &kept.review.name;
    let mut text = format!("From run {run}\n");
    if gateway.reviews()?.iter().any(|it| it.review.name == *name) {
        let _ = writeln!(text, "Replaces the current review of {name}");
    }
    for Grant {
        server,
        tool,
        schema,
        ..
    } in &kept.claimed_reads
    {
        let called = escape_control(&format!("{server}.{tool}"));
        let _ = writeln!(
            text,
            "{called} asks every time as a write: only its server says that it reads. If you know that it does, have this in policy.toml:\n[server.{server}.tool.{}]\nclass = \"read\"\nschema = \"{schema}\"",
            toml_key(tool.as_str())
        );
    }
    Ok(escape_keeping_layout(&gateway.redacted(&text)?))
}

fn toml_key(name: &str) -> String {
    let is_bare = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    if name.chars().all(is_bare) {
        return name.to_owned();
    }
    toml::Value::from(name).to_string()
}

/// Shows the review, with the lines of `origin` if it has any, and records it after a yes.
fn ask_and_record(
    gateway: &Gateway,
    review: &Review,
    source: &str,
    origin: &str,
) -> anyhow::Result<ExitCode> {
    // Stored and shown to agents as well.
    let record = serde_json::to_value(review)?;
    refuse_plaintext_secrets(gateway, "contents of the manifest", &record)?;
    refuse_redacted(gateway, review, source)?;

    let message = review_message(gateway, review, source, origin)?;
    if !ask_tty(&message, "A review needs an answer on a terminal.") {
        println!("not_reviewed name={}", review.name);
        return Ok(ExitCode::FAILURE);
    }
    let hash = gateway.record_review(review, source)?;
    println!("reviewed name={} review={hash}", review.name);
    Ok(ExitCode::SUCCESS)
}

/// Refuses a review of which redaction would hide a part, since what is recorded is the text
/// before redaction and the user has to see all of it.
fn refuse_redacted(gateway: &Gateway, review: &Review, source: &str) -> anyhow::Result<()> {
    let mut parts = vec![
        ("text", source.to_owned()),
        ("description", review.description.clone()),
    ];
    for grant in &review.grants {
        parts.push(("grant line", grant_line(gateway, grant)?));
    }
    for (part, text) in parts {
        if gateway.redacted(&text)? != text {
            bail!(
                "{} cannot be reviewed: its {part} would not be shown in full. toolweir redacts secrets, every header and query value in servers.toml, and text escaped too deeply to check",
                review.name
            );
        }
    }
    Ok(())
}

pub(crate) fn list(gateway: &Gateway) -> anyhow::Result<ExitCode> {
    for reviewed in gateway.reviews()? {
        println!("{}", line(&reviewed));
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn show(gateway: &Gateway, name: &ScriptName) -> anyhow::Result<ExitCode> {
    let found = gateway.reviews()?.into_iter();
    let Some(reviewed) = found.into_iter().find(|found| found.review.name == *name) else {
        bail!("{name} has no review");
    };
    let source = gateway.store().script(&reviewed.review.script)?;
    let source = source.with_context(|| format!("the store does not hold the text of {name}"))?;
    println!(
        "{}\n{}",
        line(&reviewed),
        details(gateway, &reviewed.review, &source)?
    );
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn withdraw(gateway: &Gateway, name: &ScriptName) -> anyhow::Result<ExitCode> {
    if !gateway.withdraw_review(name)? {
        bail!("{name} has no review");
    }
    println!("withdrawn name={name}");
    Ok(ExitCode::SUCCESS)
}

fn line(reviewed: &Reviewed) -> String {
    let Reviewed {
        hash,
        review,
        stands,
    } = reviewed;
    let state = if *stands {
        "reviewed"
    } else {
        "dependency_changed"
    };
    let kind = kind(review);
    format!(
        "name={} kind={kind} state={state} review={hash}",
        review.name
    )
}

fn kind(review: &Review) -> &'static str {
    match review.kind {
        ReviewKind::Script => "script",
        ReviewKind::Skill => "skill",
    }
}

fn review_message(
    gateway: &Gateway,
    review: &Review,
    source: &str,
    origin: &str,
) -> anyhow::Result<String> {
    let effect = match review.kind {
        ReviewKind::Script => {
            "Any agent may then run exactly this text, with any input it chooses. It makes the granted calls with whatever arguments it makes of that input. One with ask=once is sent without asking you again, one with ask=every_time asks each time."
        }
        ReviewKind::Skill => "Agents then get this text from search as instructions.",
    };
    Ok(format!(
        "Approve the {} {}?\n{origin}{effect}\n{}",
        kind(review),
        review.name,
        details(gateway, review, source)?
    ))
}

/// What the review holds, with every secret redacted. Everything the manifest, a server or the
/// text chose is escaped, and what one line shows cannot add another.
fn details(gateway: &Gateway, review: &Review, source: &str) -> anyhow::Result<String> {
    let mut text = format!(
        "Description: {}\nText hash: {}\n",
        escape_control(&gateway.redacted(&review.description)?),
        review.script
    );
    for grant in &review.grants {
        let line = gateway.redacted(&grant_line(gateway, grant)?)?;
        let _ = writeln!(text, "{}", escape_control(&line));
    }
    for (name, hash) in &review.runs {
        let _ = writeln!(
            text,
            "Runs: {name} under review {hash}, with its own grants"
        );
    }
    let source = escape_keeping_layout(&gateway.redacted(source)?);
    let _ = write!(text, "Text:\n{source}");
    Ok(text)
}

/// What the user grants, before redaction: whether the call can be undone, and when it asks under
/// current policy.
fn grant_line(gateway: &Gateway, grant: &Grant) -> anyhow::Result<String> {
    let GrantTerms {
        undo,
        undo_by_policy,
        decision,
    } = gateway.grant_terms(grant);
    let destructive = if grant.destructive {
        " (destructive)"
    } else {
        ""
    };
    let undo = match (undo, &grant.compensate) {
        (Undo::Declared, Some(template)) if !undo_by_policy => serde_json::to_string(template)?,
        (Undo::Declared, _) => "declared_in_policy".to_owned(),
        (Undo::NoneKnown | Undo::RestoresFile, _) => "none_known".to_owned(),
    };
    let ask = match decision {
        Decision::Allow => "once",
        Decision::Approve => "every_time",
        Decision::Deny => "denied_by_policy",
    };
    Ok(format!(
        "Grant: {}.{}{destructive} schema={} undo={undo} ask={ask}",
        grant.server, grant.tool, grant.schema
    ))
}
