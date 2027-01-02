//! Script runs as the CLI and the MCP server see them.

use std::process::ExitCode;

use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;
use tw_gateway::{Gateway, GatewayError, Standing};
use tw_model::{Body, Mode, RunId, Waiting, WallMs};
use tw_sandbox::{End, Report, Sandbox, SandboxError};

use crate::cli::{EXIT_UNKNOWN, escape_control, escape_keeping_layout, note};
use crate::runs::{self, Read, Write};

/// What `execute` answers.
#[derive(Debug, Serialize)]
pub(crate) struct ExecuteResult {
    pub(crate) run: RunId,
    pub(crate) status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    /// Why a failed run failed, or what interrupted it.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(rename = "waitingFor", skip_serializing_if = "Option::is_none")]
    waiting_for: Option<WaitingFor>,
    /// How an interrupted or running run is gone on with.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<String>,
    /// Every write the run touched, sent or not. Absent when the log could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    writes: Option<Vec<Write>>,
    /// Of a dry run: what it sent as reads, and who says that they are.
    #[serde(skip_serializing_if = "Option::is_none")]
    reads: Option<Vec<Read>>,
    /// No write was sent; `writes` has those that would have been, as `dry_run`.
    #[serde(rename = "dryRun", skip_serializing_if = "std::ops::Not::not")]
    dry_run: bool,
}

#[derive(Debug, Default, Serialize)]
struct WaitingFor {
    /// The call the user has to decide.
    #[serde(skip_serializing_if = "Option::is_none")]
    call: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<String>,
    /// The server the user has to log in to.
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<String>,
    /// When the run goes on by itself.
    #[serde(rename = "wakeAt", skip_serializing_if = "Option::is_none")]
    wake_at: Option<String>,
}

impl From<Waiting> for WaitingFor {
    fn from(waiting: Waiting) -> Self {
        match waiting {
            Waiting::Approval(call) | Waiting::Resolution(call) => Self {
                call: Some(call.to_string()),
                ..Self::default()
            },
            Waiting::Timer { wake_at, .. } => Self {
                wake_at: Some(rfc3339(wake_at)),
                ..Self::default()
            },
            Waiting::Signal { name, wake_at, .. } => Self {
                signal: Some(name.to_string()),
                wake_at: wake_at.map(rfc3339),
                ..Self::default()
            },
            Waiting::Auth { server, .. } => Self {
                login: Some(server.to_string()),
                ..Self::default()
            },
        }
    }
}

/// UTC, such as `2030-01-31T08:00:00.5Z`; the bare number when no calendar reaches it.
pub(crate) fn rfc3339(at: WallMs) -> String {
    jiff::Timestamp::from_millisecond(at.get())
        .map_or_else(|_| at.get().to_string(), |at| at.to_string())
}

/// `console` output goes to stderr: stdout carries MCP messages or command results.
fn log(line: &str) {
    note(&format!("script: {}", escape_control(line)));
}

pub(crate) fn sandbox() -> Result<Sandbox, SandboxError> {
    Sandbox::new(log)
}

pub(crate) async fn resume(gateway: &Gateway, run: &RunId) -> Result<Report, SandboxError> {
    sandbox()?.resume(gateway, run).await
}

pub(crate) async fn execute(
    sandbox: &Sandbox,
    gateway: &Gateway,
    code: &str,
    dry_run: bool,
) -> Result<ExecuteResult> {
    // From here on the run exists: whatever fails, the answer names it, or the client
    // would execute the script again and repeat its writes.
    let executed = if dry_run {
        sandbox.dry_run(gateway, code).await
    } else {
        sandbox.execute(gateway, code).await
    };
    let (run, end) = match executed {
        Ok(Report { run, end, .. }) => (run, end),
        Err(SandboxError::Interrupted { run, source }) => {
            return Ok(interrupted(gateway, run, &source, dry_run));
        }
        Err(err) => return Err(err.into()),
    };
    Ok(answer(gateway, run, end, dry_run))
}

/// Goes on with a script run as far as that changes anything, and answers where it stands.
/// A run that waits for something that has not come is left as it is.
pub(crate) async fn go_on(
    sandbox: &Sandbox,
    gateway: &Gateway,
    run: &RunId,
) -> Result<ExecuteResult> {
    let standing = gateway.standing(run)?;
    let events = gateway.store().read_run(run)?;
    let dry_run = matches!(
        events.first().map(|event| &event.body),
        Some(Body::RunStarted {
            mode: Mode::DryRun,
            ..
        })
    );
    let end = match standing {
        Standing::Completed(result) => End::Completed(result),
        Standing::Failed(message) => End::Failed(message),
        Standing::Diverged => End::Diverged,
        Standing::SupersededBy(by) => {
            bail!("run {run} was superseded by run {by}; go on with that one")
        }
        Standing::Running => return Ok(running(gateway, run, dry_run)),
        Standing::Waits(waiting) => End::Suspended(waiting),
        Standing::Ready => match sandbox.resume(gateway, run).await {
            Ok(report) => report.end,
            Err(SandboxError::Gateway(GatewayError::RunBusy(_))) => {
                return Ok(running(gateway, run, dry_run));
            }
            Err(err) => return Ok(interrupted(gateway, run.clone(), &err, dry_run)),
        },
    };
    Ok(answer(gateway, run.clone(), end, dry_run))
}

fn answer(gateway: &Gateway, run: RunId, end: End, dry_run: bool) -> ExecuteResult {
    let (writes, reads) = calls_so_far(gateway, &run, dry_run);
    let status = status(&end);
    let (result, error, waiting_for) = match end {
        End::Completed(result) => (Some(result), None, None),
        End::Failed(message) => (None, Some(message), None),
        End::Diverged => (None, None, None),
        End::Suspended(waiting) => (None, None, Some(waiting.into())),
    };
    ExecuteResult {
        run,
        status,
        result,
        error,
        waiting_for,
        next: None,
        writes,
        reads,
        dry_run,
    }
}

fn running(gateway: &Gateway, run: &RunId, dry_run: bool) -> ExecuteResult {
    let (writes, reads) = calls_so_far(gateway, run, dry_run);
    ExecuteResult {
        run: run.clone(),
        status: "running",
        result: None,
        error: None,
        waiting_for: None,
        next: Some(
            "A toolweir process is running it now. Ask again later with the same run.".to_owned(),
        ),
        writes,
        reads,
        dry_run,
    }
}

fn interrupted(gateway: &Gateway, run: RunId, err: &SandboxError, dry_run: bool) -> ExecuteResult {
    let next = format!(
        "Do not execute the script again: that would repeat the writes it sent. Ask the user to run: {}",
        gateway.vault().command(&format!("resume {run}"))
    );
    let (writes, reads) = calls_so_far(gateway, &run, dry_run);
    ExecuteResult {
        status: "interrupted",
        result: None,
        error: Some(err.to_string()),
        waiting_for: None,
        next: Some(next),
        writes,
        reads,
        run,
        dry_run,
    }
}

/// The writes of `run`, and its reads when it is a dry one; nothing when the log cannot be read.
fn calls_so_far(
    gateway: &Gateway,
    run: &RunId,
    dry_run: bool,
) -> (Option<Vec<Write>>, Option<Vec<Read>>) {
    let events = gateway.store().read_run(run).map_err(GatewayError::from);
    let calls = events.and_then(|events| {
        let writes = runs::writes(gateway, run, &events)?;
        let reads = dry_run.then(|| runs::reads(gateway, &events)).transpose()?;
        Ok((writes, reads))
    });
    match calls {
        Ok((writes, reads)) => (Some(writes), reads),
        Err(err) => {
            note(&format!(
                "toolweir: cannot read the writes of run {run}: {err}"
            ));
            (None, None)
        }
    }
}

pub(crate) const fn status(end: &End) -> &'static str {
    match end {
        End::Completed(_) => "completed",
        End::Failed(_) => "failed",
        End::Diverged => "diverged",
        End::Suspended(Waiting::Approval(_)) => "awaiting_approval",
        End::Suspended(Waiting::Resolution(_)) => "needs_resolution",
        End::Suspended(Waiting::Timer { .. }) => "sleeping",
        End::Suspended(Waiting::Signal { .. }) => "awaiting_signal",
        End::Suspended(Waiting::Auth { .. }) => "needs_auth",
    }
}

/// What the user has to run for `toolweir <args>` in this home, for showing it.
fn command(gateway: &Gateway, args: &str) -> String {
    escape_control(&gateway.vault().command(args))
}

/// Tells which signals the user has to send again to `fork`, if it is to have them.
pub(crate) fn note_signals_left(gateway: &Gateway, parent: &RunId, fork: &RunId) {
    let left = match gateway.signals_left(fork) {
        Ok(left) => left,
        Err(err) => {
            return note(&format!(
                "toolweir: cannot read the signals run {parent} did not take: {err}"
            ));
        }
    };
    for (id, name) in left {
        note(&format!(
            "Signal {id} ({name}) was sent to {parent}, which did not take it, and does not go to the fork. Send it again with: {}",
            command(gateway, &format!("signal {fork} {name} <json>"))
        ));
    }
}

/// Prints how a fork left this process, what became of each write it issued, and which
/// signals of its parent it did not get.
pub(crate) fn print_fork(gateway: &Gateway, parent: &RunId, report: &Report) -> ExitCode {
    let exit = print(gateway, report);
    note_signals_left(gateway, parent, &report.run);
    let (writes, _) = calls_so_far(gateway, &report.run, false);
    for write in writes.unwrap_or_default() {
        println!("{}", escape_control(&write.to_string()));
    }
    exit
}

/// Prints how a run left this process.
pub(crate) fn print(gateway: &Gateway, report: &Report) -> ExitCode {
    let (run, status) = (&report.run, status(&report.end));
    match &report.end {
        End::Completed(result) => {
            println!("{status} run={run}");
            println!("{}", escape_keeping_layout(&format!("{result:#}")));
            ExitCode::SUCCESS
        }
        End::Failed(message) => {
            println!("{status} run={run}");
            eprintln!("{}", escape_keeping_layout(message));
            ExitCode::FAILURE
        }
        End::Diverged => {
            println!("{status} run={run}");
            eprintln!("The script did not repeat the calls in its log; nothing was sent.");
            ExitCode::FAILURE
        }
        End::Suspended(Waiting::Approval(call)) => {
            println!("{status} run={run} call={call}");
            let decide = |how: &str| command(gateway, &format!("{how} {run} {call}"));
            eprintln!("Decide with: {}, or {}", decide("approve"), decide("deny"));
            ExitCode::SUCCESS
        }
        End::Suspended(Waiting::Resolution(call)) => {
            println!("{status} run={run} call={call}");
            eprintln!(
                "This call may have been applied. Check it, then run: {}\nWith done, --result <json> gives the script the result it had.",
                command(gateway, &format!("resolve {run} {call} done|not-done"))
            );
            ExitCode::from(EXIT_UNKNOWN)
        }
        End::Suspended(Waiting::Timer { wake_at, .. }) => {
            println!("{status} run={run} wake_at={}", rfc3339(*wake_at));
            eprintln!(
                "It goes on by itself while a toolweir mcp runs, or then with: {}",
                command(gateway, &format!("resume {run}"))
            );
            ExitCode::SUCCESS
        }
        End::Suspended(Waiting::Signal { name, wake_at, .. }) => {
            let until = wake_at.map_or_else(String::new, |at| format!(" wake_at={}", rfc3339(at)));
            println!("{status} run={run} signal={name}{until}");
            let signal = command(gateway, &format!("signal {run} {name} <json>"));
            eprintln!("Send it with: {signal}");
            ExitCode::SUCCESS
        }
        End::Suspended(Waiting::Auth { server, .. }) => {
            println!("{status} run={run} server={server}");
            let login = command(gateway, &format!("oauth login {server}"));
            let resume = command(gateway, &format!("resume {run}"));
            eprintln!("Log in with: {login}, then run: {resume}");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn times_are_utc_calendar_times() {
        let times = [0, 1_700_000_000_500, i64::MAX].map(|at| rfc3339(WallMs::new(at)));

        assert_eq!(
            times,
            [
                "1970-01-01T00:00:00Z",
                "2023-11-14T22:13:20.5Z",
                "9223372036854775807"
            ]
        );
    }
}
