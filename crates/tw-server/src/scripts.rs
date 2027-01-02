//! `toolweir scripts`: the scripts `tw.run` may start and the skills `search` lists. A review is
//! recorded only by an answer typed on a terminal. No option stands in for it, and no MCP tool
//! reaches this command.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use serde_json::Value;
use tw_gateway::{Gateway, GrantTerms, Reviewed};
use tw_model::{Decision, ScriptName, Undo};
use tw_policy::{Grant, Manifest, Review, ReviewKind};

use crate::approve::ask_tty;
use crate::cli::{escape_control, escape_keeping_layout, refuse_plaintext_secrets};

/// Largest skill text; an agent reads all of it at once.
const MAX_SKILL: usize = 64 << 10;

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
    // Stored and shown to agents as well.
    let record = serde_json::to_value(&review)?;
    refuse_plaintext_secrets(gateway, "contents of the manifest", &record)?;

    let message = review_message(gateway, &review, &source)?;
    if !ask_tty(&message, "A review needs an answer on a terminal.") {
        println!("not_reviewed name={}", review.name);
        return Ok(ExitCode::FAILURE);
    }
    let hash = gateway.record_review(&review, &source)?;
    println!("reviewed name={} review={hash}", review.name);
    Ok(ExitCode::SUCCESS)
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

fn review_message(gateway: &Gateway, review: &Review, source: &str) -> anyhow::Result<String> {
    let effect = match review.kind {
        ReviewKind::Script => {
            "Any agent may then run exactly this text, with any input it chooses. It makes the granted calls with whatever arguments it makes of that input. One with ask=once is sent without asking you again, one with ask=every_time asks each time."
        }
        ReviewKind::Skill => "Agents then get this text from search as instructions.",
    };
    Ok(format!(
        "Approve the {} {}?\n{effect}\n{}",
        kind(review),
        review.name,
        details(gateway, review, source)?
    ))
}

/// What the review holds. Everything the manifest, a server or the text chose is escaped, and
/// what one line shows cannot add another.
fn details(gateway: &Gateway, review: &Review, source: &str) -> anyhow::Result<String> {
    let mut text = format!(
        "Description: {}\nText hash: {}\n",
        escape_control(&review.description),
        review.script
    );
    for grant in &review.grants {
        let _ = writeln!(text, "{}", grant_line(gateway, grant)?);
    }
    for (name, hash) in &review.runs {
        let _ = writeln!(
            text,
            "Runs: {name} under review {hash}, with its own grants"
        );
    }
    let _ = write!(text, "Text:\n{}", escape_keeping_layout(source));
    Ok(text)
}

/// What the user grants, with every secret redacted: whether the call can be undone, and when it
/// asks under current policy.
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
    let line = format!(
        "Grant: {}.{}{destructive} schema={} undo={undo} ask={ask}",
        grant.server, grant.tool, grant.schema
    );
    Ok(escape_control(&gateway.redacted(&line)?))
}
