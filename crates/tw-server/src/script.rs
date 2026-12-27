//! Script runs as the CLI and the MCP server see them.

use std::process::ExitCode;

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use tw_gateway::Gateway;
use tw_model::{RunId, Waiting};
use tw_sandbox::{End, Report, Sandbox, SandboxError};

use crate::cli::{EXIT_UNKNOWN, escape_control, escape_keeping_layout, note};
use crate::runs::{self, Write};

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
    /// How an interrupted run is continued.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<String>,
    /// Every write the run touched, sent or not. Absent when the log could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    writes: Option<Vec<Write>>,
    /// No write was sent; `writes` has those that would have been, as `dry_run`.
    #[serde(rename = "dryRun", skip_serializing_if = "std::ops::Not::not")]
    dry_run: bool,
}

#[derive(Debug, Serialize)]
struct WaitingFor {
    call: String,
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
    let writes = writes_so_far(gateway, &run);
    let status = status(&end);
    let (result, error, waiting_for) = match end {
        End::Completed(result) => (Some(result), None, None),
        End::Failed(message) => (None, Some(message), None),
        End::Diverged => (None, None, None),
        End::Suspended(waiting) => {
            let call = waiting.call().to_string();
            (None, None, Some(WaitingFor { call }))
        }
    };
    Ok(ExecuteResult {
        run,
        status,
        result,
        error,
        waiting_for,
        next: None,
        writes,
        dry_run,
    })
}

fn interrupted(gateway: &Gateway, run: RunId, err: &SandboxError, dry_run: bool) -> ExecuteResult {
    let next = format!(
        "Do not execute the script again: that would repeat the writes it sent. Ask the user to run: tw resume {run}"
    );
    ExecuteResult {
        status: "interrupted",
        result: None,
        error: Some(err.to_string()),
        waiting_for: None,
        next: Some(next),
        writes: writes_so_far(gateway, &run),
        run,
        dry_run,
    }
}

fn writes_so_far(gateway: &Gateway, run: &RunId) -> Option<Vec<Write>> {
    match gateway.store().read_run(run) {
        Ok(events) => Some(runs::writes(&events)),
        Err(err) => {
            note(&format!("tw: cannot read the writes of run {run}: {err}"));
            None
        }
    }
}

const fn status(end: &End) -> &'static str {
    match end {
        End::Completed(_) => "completed",
        End::Failed(_) => "failed",
        End::Diverged => "diverged",
        End::Suspended(Waiting::Approval(_)) => "awaiting_approval",
        End::Suspended(Waiting::Resolution(_)) => "needs_resolution",
    }
}

/// Prints how a fork left this process and what became of each write it issued.
pub(crate) fn print_fork(gateway: &Gateway, report: &Report) -> ExitCode {
    let exit = print(report);
    for write in writes_so_far(gateway, &report.run).unwrap_or_default() {
        println!("{}", escape_control(&write.to_string()));
    }
    exit
}

/// Prints how a run left this process.
pub(crate) fn print(report: &Report) -> ExitCode {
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
            eprintln!("Decide with: tw approve {run} {call}, or tw deny {run} {call}");
            ExitCode::SUCCESS
        }
        End::Suspended(Waiting::Resolution(call)) => {
            println!("{status} run={run} call={call}");
            eprintln!(
                "The upstream may have applied this call. Check it, then run: tw resolve {run} {call} done|not-done\nWith done, --result <json> gives the script the result it had."
            );
            ExitCode::from(EXIT_UNKNOWN)
        }
    }
}
