//! What a run's events say about it: `tw runs list|show` and the writes `execute`
//! reports.

use std::process::ExitCode;

use anyhow::bail;
use serde::Serialize;
use tw_model::{
    ApprovalReason, Body, CallId, Class, EffectEvent, Event, Outcome, Resolution, Resolver, RunEnd,
    RunId, StepKey, UnknownCause, Waiting,
};
use tw_store::Store;

use crate::cli::escape_control;

/// One write a run touched, sent or not.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Write {
    /// The step label, or `<target>#<n>` for the n-th identical unlabeled call.
    step: String,
    tool: String,
    state: &'static str,
}

pub(crate) fn writes(events: &[Event]) -> Vec<Write> {
    calls(events)
        .into_iter()
        .filter(|(_, view)| view.class == Some(Class::Write))
        .filter_map(|(_, view)| {
            let step = view.step?;
            Some(Write {
                tool: step.target().to_string(),
                step: match &step {
                    StepKey::Labeled { label, .. } => label.to_string(),
                    StepKey::Derived { target, nth, .. } => format!("{target}#{nth}"),
                },
                state: view.state,
            })
        })
        .collect()
}

pub(crate) fn list(store: &Store) -> anyhow::Result<ExitCode> {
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
pub(crate) fn show(store: &Store, run: &RunId) -> anyhow::Result<ExitCode> {
    let events = store.read_run(run)?;
    if events.is_empty() {
        bail!("no run {run}");
    }
    let mut lineage = String::new();
    let mut state = "running";
    let mut unresolved = None;
    for Event { body, .. } in &events {
        match body {
            Body::RunStarted { lineage: l, .. } => lineage = l.to_string(),
            Body::Suspended { waiting } => {
                state = match waiting {
                    Waiting::Approval(_) => "awaiting_approval",
                    Waiting::Resolution(call) => {
                        unresolved = Some(call);
                        "needs_resolution"
                    }
                }
            }
            Body::Effect(EffectEvent::Resolved { call, .. }) if unresolved == Some(call) => {
                state = "resumable";
            }
            Body::Resumed => state = "running",
            Body::Finished { end } => {
                state = match end {
                    RunEnd::Completed(_) => "completed",
                    RunEnd::Failed(_) => "failed",
                    RunEnd::Diverged => "diverged",
                }
            }
            Body::Effect(_) => {}
        }
    }
    println!("run={run} lineage={lineage} state={state}");
    for (call, view) in calls(&events) {
        println!(
            "{}",
            escape_control(&format!("call={call} {}", view.render()))
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Default)]
struct CallView {
    step: Option<StepKey>,
    class: Option<Class>,
    state: &'static str,
    detail: String,
}

impl CallView {
    fn render(&self) -> String {
        let target = self
            .step
            .as_ref()
            .map_or_else(|| "-".to_owned(), |step| step.target().to_string());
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

/// The state each call is in after `events`, in issue order.
fn calls(events: &[Event]) -> Vec<(CallId, CallView)> {
    let mut calls = Vec::new();
    for Event { body, .. } in events {
        if let Body::Effect(effect) = body {
            fold_call(&mut calls, effect);
        }
    }
    calls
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
        EffectEvent::Intended { step, class, .. } => {
            view.step = Some(step.clone());
            view.class = Some(*class);
            view.state = "intended";
        }
        EffectEvent::ApprovalRequested {
            step,
            class,
            reason,
            ..
        } => {
            view.step = Some(step.clone());
            view.class = Some(*class);
            view.state = "awaiting_approval";
            if let ApprovalReason::Repeats(earlier) = reason {
                view.detail = format!(" repeats_run={} repeats_call={}", earlier.run, earlier.call);
            }
        }
        EffectEvent::ApprovalDecided { approved, .. } => {
            view.state = if *approved { "approved" } else { "declined" };
        }
        EffectEvent::Denied { rule, issued, .. } => {
            if let Some(issued) = issued {
                view.step = Some(issued.step.clone());
            }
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
        EffectEvent::Resolved { to, by, .. } => {
            view.state = match to {
                Resolution::Done(_) => "done",
                Resolution::NotDone => "not_done",
            };
            let by = match by {
                Resolver::User => "user",
                Resolver::Probe => "probe",
                Resolver::UpstreamKeyRetry => "upstream_key_retry",
            };
            view.detail = format!(" resolved_by={by}");
        }
    }
}

pub(crate) const fn cause_name(cause: UnknownCause) -> &'static str {
    match cause {
        UnknownCause::Crash => "crash",
        UnknownCause::Timeout => "timeout",
        UnknownCause::TransportLost => "transport_lost",
    }
}
