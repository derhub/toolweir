//! What a run's events say about it: `toolweir runs list|show` and the writes `execute`
//! reports.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::process::ExitCode;

use anyhow::bail;
use serde::Serialize;
use serde_json::Value;
use tw_gateway::{Gateway, GatewayError};
use tw_model::{
    ApprovalReason, Body, CallId, ChangedWrite, Class, Compensation, EffectEvent, Event, Held,
    Mode, Outcome, Resolution, Resolver, RunEnd, RunId, ScriptRun, ScriptVerdict, StepKey, Target,
    Undo, UnknownCause, Waiting,
};
use tw_store::{EffectState, Store};

use crate::cli::escape_control;
use crate::script::rfc3339;

/// Most bytes of the JSON of a write's arguments an answer holds.
const MAX_ARGS: usize = 4 * 1024;

/// One write a run touched, sent or not.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Write {
    /// The step label, or `<target>#<n>` for the n-th identical unlabeled call.
    step: String,
    tool: String,
    state: &'static str,
    /// Of a write a dry run held back, like what follows.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    args: Option<HeldArgs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    undo: Option<Undo>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(untagged)]
enum HeldArgs {
    Whole {
        args: Value,
    },
    /// The first [`MAX_ARGS`] bytes of the JSON, and how many it has.
    Cut {
        #[serde(rename = "argsCut")]
        cut: String,
        #[serde(rename = "argsBytes")]
        bytes: usize,
    },
}

impl HeldArgs {
    fn of(args: Value) -> Self {
        let mut cut = args.to_string();
        let bytes = cut.len();
        if bytes <= MAX_ARGS {
            return Self::Whole { args };
        }
        cut.truncate(cut.floor_char_boundary(MAX_ARGS));
        Self::Cut { cut, bytes }
    }
}

/// A tool, resource, prompt or file a dry run sent reads to.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Read {
    tool: String,
    calls: usize,
    basis: Basis,
}

/// Who says that a call is a read.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Basis {
    Policy,
    /// Resources and prompts only retrieve.
    Protocol,
    /// The user agreed to take the server's word in this run.
    ServerSaysNotChecked,
}

impl fmt::Display for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            step, tool, state, ..
        } = self;
        write!(f, "write state={state} tool={tool} step={step}")
    }
}

pub(crate) fn writes(
    gateway: &Gateway,
    run: &RunId,
    events: &[Event],
) -> Result<Vec<Write>, GatewayError> {
    calls(events)
        .into_iter()
        .filter(|(_, view)| view.class == Some(Class::Write))
        .filter_map(|(_, view)| Some((view.step?, view.state, view.held)))
        .map(|(step, state, held)| {
            let args = match &held {
                Some(held) => gateway.held_args(run, held)?,
                None => None,
            };
            Ok(Write {
                tool: step.target().to_string(),
                step: match &step {
                    StepKey::Labeled { label, .. } => label.to_string(),
                    StepKey::Derived { target, nth, .. } => format!("{target}#{nth}"),
                    StepKey::Compensation { target, .. } => target.to_string(),
                },
                state,
                args: args.map(HeldArgs::of),
                undo: held.map(|held| held.undo),
            })
        })
        .collect()
}

/// What a dry run sent as reads. A call that surely reached no server is left out.
pub(crate) fn reads(gateway: &Gateway, events: &[Event]) -> Result<Vec<Read>, GatewayError> {
    let mut asked: BTreeMap<&CallId, &Target> = BTreeMap::new();
    let mut claimed: BTreeSet<&Target> = BTreeSet::new();
    let mut sent: BTreeMap<&CallId, &Target> = BTreeMap::new();
    let mut unsure: BTreeSet<&CallId> = BTreeSet::new();
    for Event { body, .. } in events {
        let Body::Effect(effect) = body else { continue };
        match effect {
            EffectEvent::ApprovalRequested {
                call,
                step,
                claimed_read: true,
                ..
            } => {
                asked.insert(call, step.target());
            }
            EffectEvent::ApprovalRequested { call, .. } => {
                asked.remove(call);
            }
            EffectEvent::ApprovalDecided {
                call,
                approved: true,
                ..
            } => claimed.extend(asked.get(call)),
            EffectEvent::Intended {
                call,
                target,
                class: Class::Read,
                ..
            } => {
                sent.insert(call, target);
            }
            EffectEvent::Unknown { call, .. } => {
                unsure.insert(call);
            }
            EffectEvent::Completed {
                call,
                outcome: Outcome::NotSent,
                ..
            } if !unsure.contains(call) => {
                sent.remove(call);
            }
            _ => {}
        }
    }
    let mut calls: BTreeMap<&Target, usize> = BTreeMap::new();
    for target in sent.into_values() {
        *calls.entry(target).or_default() += 1;
    }
    calls
        .into_iter()
        .map(|(target, calls)| {
            Ok(Read {
                // The script makes up the URI of a resource.
                tool: gateway.redacted(&target.to_string())?,
                calls,
                basis: match target {
                    Target::Resource { .. } | Target::Prompt { .. } => Basis::Protocol,
                    _ if claimed.contains(target) => Basis::ServerSaysNotChecked,
                    Target::Tool { .. } | Target::Fs { .. } => Basis::Policy,
                },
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
pub(crate) fn show(gateway: &Gateway, run: &RunId) -> anyhow::Result<ExitCode> {
    let store = gateway.store();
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
        let held = match &view.held {
            Some(held) => shown(gateway, run, held)?,
            None => String::new(),
        };
        println!(
            "{}",
            escape_control(&format!("call={call} {}{rolled_back}{held}", view.render()))
        );
    }
    for Event { body, .. } in &events {
        if let Body::ScriptRun(script) = body {
            println!("{}", script_line(script));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A write a dry run held back, with all of its arguments.
fn shown(gateway: &Gateway, run: &RunId, held: &Held) -> anyhow::Result<String> {
    let undo = match held.undo {
        Undo::Declared => "declared",
        Undo::RestoresFile => "restores_file",
        Undo::NoneKnown => "none_known",
    };
    let args = gateway.held_args(run, held)?;
    let args = args.map_or_else(|| "deleted".to_owned(), |args| args.to_string());
    Ok(format!(" undo={undo} args={args}"))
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
    held: Option<Held>,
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
            claimed_read,
            ..
        } => {
            view.step = Some(step.clone());
            view.class = Some(*class);
            view.state = "awaiting_approval";
            view.detail = match reason {
                ApprovalReason::Policy if *claimed_read => " claimed_read=true".to_owned(),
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
            outcome,
            issued,
            held,
            ..
        } => {
            view.held.clone_from(held);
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
