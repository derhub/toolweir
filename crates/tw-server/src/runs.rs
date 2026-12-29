//! What a run's events say about it: `toolweir runs list|show` and the writes `execute`
//! reports.

use std::fmt::{self, Write as _};
use std::process::ExitCode;

use anyhow::bail;
use serde::Serialize;
use tw_model::{
    ApprovalReason, Body, CallId, ChangedWrite, Class, Compensation, EffectEvent, Event, Mode,
    Outcome, Resolution, Resolver, RunEnd, RunId, ScriptRun, ScriptVerdict, StepKey, UnknownCause,
    Waiting,
};
use tw_store::{EffectState, Store};

use crate::cli::escape_control;
use crate::script::rfc3339;

/// One write a run touched, sent or not.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Write {
    /// The step label, or `<target>#<n>` for the n-th identical unlabeled call.
    step: String,
    tool: String,
    state: &'static str,
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { step, tool, state } = self;
        write!(f, "write state={state} tool={tool} step={step}")
    }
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
                    StepKey::Compensation { target, .. } => target.to_string(),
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
    let mut until = String::new();
    let mut about = String::new();
    for Event { body, .. } in &events {
        match body {
            Body::RunStarted {
                lineage: l,
                mode,
                origin,
                ..
            } => {
                lineage = l.to_string();
                if *mode == Mode::DryRun {
                    about.push_str(" mode=dry_run");
                }
                if let Some(origin) = origin {
                    let _ = write!(about, " forked_from={}", origin.parent);
                }
            }
            Body::Suspended { waiting } => {
                until = waits_until(waiting);
                state = match waiting {
                    Waiting::Approval(_) => "awaiting_approval",
                    Waiting::Resolution(call) => {
                        unresolved = Some(call);
                        "needs_resolution"
                    }
                    Waiting::Timer { .. } => "sleeping",
                    Waiting::Signal { .. } => "awaiting_signal",
                    Waiting::Auth { .. } => "needs_auth",
                }
            }
            Body::Effect(EffectEvent::Resolved { call, .. }) if unresolved == Some(call) => {
                state = "resumable";
            }
            Body::Resumed => {
                until.clear();
                state = "running";
            }
            Body::Finished { end } => {
                until.clear();
                state = match end {
                    RunEnd::Completed(_) => "completed",
                    RunEnd::Failed(_) => "failed",
                    RunEnd::Diverged => "diverged",
                    RunEnd::Superseded(by) => {
                        let _ = write!(about, " superseded_by={by}");
                        "superseded"
                    }
                }
            }
            Body::Effect(_) | Body::Wait(_) | Body::ScriptRun(_) => {}
        }
    }
    println!("run={run} lineage={lineage} state={state}{until}{about}");
    for (call, view) in calls(&events) {
        let rolled_back = match store.applied_effect(run, &call)?.map(|row| row.state) {
            Some(EffectState::Compensated) => " compensation=done",
            Some(EffectState::CompStuck) => " compensation=stuck",
            _ => "",
        };
        println!(
            "{}",
            escape_control(&format!("call={call} {}{rolled_back}", view.render()))
        );
    }
    for Event { body, .. } in &events {
        if let Body::ScriptRun(script) = body {
            println!("{}", script_line(script));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn script_line(run: &ScriptRun) -> String {
    let ScriptRun { call, name, .. } = run;
    match &run.verdict {
        ScriptVerdict::Reviewed { review, .. } => {
            format!("call={call} script={name} state=started review={review}")
        }
        ScriptVerdict::Refused(rule) => {
            format!("call={call} script={name} state=refused rule={rule}")
        }
    }
}

/// The signal, time, or login a suspended run waits for, as `runs show` prints them.
fn waits_until(waiting: &Waiting) -> String {
    match waiting {
        Waiting::Approval(_) | Waiting::Resolution(_) => String::new(),
        Waiting::Timer { wake_at, .. } => format!(" wake_at={}", rfc3339(*wake_at)),
        Waiting::Signal { name, wake_at, .. } => {
            let until = wake_at.map_or_else(String::new, |at| format!(" wake_at={}", rfc3339(at)));
            format!(" signal={name}{until}")
        }
        Waiting::Auth { server, .. } => format!(" server={server}"),
    }
}

#[derive(Default)]
struct CallView {
    step: Option<StepKey>,
    class: Option<Class>,
    state: &'static str,
    detail: String,
    /// Of a call of a rollback: the write it is about.
    reverses: String,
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
            "target={target} class={class} state={}{}{}",
            self.state, self.detail, self.reverses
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
            view.detail = match reason {
                ApprovalReason::Policy => String::new(),
                ApprovalReason::Repeats(earlier) => {
                    format!(" repeats_run={} repeats_call={}", earlier.run, earlier.call)
                }
                ApprovalReason::Changed(ChangedWrite { from, .. }) => {
                    format!(" changes_run={} changes_call={}", from.run, from.call)
                }
                ApprovalReason::CarriedOver { from, .. } => {
                    format!(
                        " repeats_run={} repeats_call={} carried_over=true",
                        from.run, from.call
                    )
                }
                ApprovalReason::NotInParent => " not_in_parent=true".to_owned(),
            };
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
        EffectEvent::Completed {
            outcome, issued, ..
        } => {
            if let Some(issued) = issued {
                view.step = Some(issued.step.clone());
                view.class = Some(Class::Write);
            }
            view.state = match outcome {
                Outcome::Ok(_) => "done",
                Outcome::ToolError(_) => "error",
                Outcome::NotSent => "not_sent",
                Outcome::DryRun(_) => "dry_run",
            };
        }
        EffectEvent::Reused {
            step, class, from, ..
        } => {
            view.step = Some(step.clone());
            view.class = Some(*class);
            view.state = "reused";
            view.detail = format!(" from_run={} from_call={}", from.run, from.call);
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
        EffectEvent::CompensationFor {
            compensates: (run, call),
            by,
            ..
        } => {
            view.state = match by {
                Compensation::Call => "not_sent",
                Compensation::User => "marked_compensated",
                Compensation::Skipped => "skipped",
            };
            view.reverses = format!(" reverses_run={run} reverses_call={call}");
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
