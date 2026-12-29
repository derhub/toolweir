//! Forking a script run: a new run takes the parent's outcomes for the calls it issues
//! again and sends the rest live. A call is matched by its step key and equal arguments,
//! never by position, so an edited script can reorder, insert, and drop calls.
//!
//! A parent that is itself a fork may have stopped before it issued every write it was to
//! take over. Its own fork takes those over from the run further up: a kept one is reused,
//! and one that was to be sent again is asked about, because that choice was for the parent.
//!
//! No choice is made for the user: a write that ended after the cut needs an explicit
//! disposition, and a parent with an unknown write is not forked. The result of a write that
//! was rolled back is never taken over; it can only be sent again.
//!
//! A sleep or signal that ended by the cut ends the same way in the fork without waiting; a
//! later one is waited for again. Signals an unfinished parent had not taken go to the fork
//! that takes its place, unless the parent took an earlier one of that name after the cut.
//!
//! What the fork takes over from its parent is delivered in the order the parent recorded, and
//! a call made again keeps its place in it. An unedited script can still go another way: a read
//! made again may find something else or fail, and a race or a signal may end otherwise. So in a
//! fork of an unedited script every write that no run above it sent needs approval, whatever
//! policy says, also one the parent had only not come to yet. In an edited script a new write is
//! what the user asked for, and policy or a review alone decides. The writes of a script that
//! `tw.run` starts are asked about as well when only its caller was edited, so editing the caller
//! does not bring an unedited script past the question.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::Value;
use tw_model::{
    BlobRef, Body, CallId, Class, ContentKey, Disposition, EarlierSend, EffectEvent, Event,
    ForkOrigin, LineageId, Mode, Outcome, Resolution, RunId, ScriptHash, ScriptVerdict, Seq,
    StepKey, Target,
};
use tw_store::{EffectState, Epoch, StoreError};

use crate::history::position;
use crate::invoke::IssuedCall;
use crate::script::is_finished;
use crate::waits::{PlannedWait, TakenEnd, WaitRequest, planned_waits, take_planned, taken_after};
use crate::{Delivered, Fork, Gateway, GatewayError, RunHandle, Settlement, Start};

/// What to fork and how. A step is named by its label, or by its call id as `toolweir runs show`
/// prints it.
#[derive(Debug, Clone, Copy)]
pub struct ForkRequest<'a> {
    pub parent: &'a RunId,
    /// The last step to keep: everything that ended by the time it did is kept with it.
    pub at: &'a str,
    pub keep: &'a [String],
    pub rerun: &'a [String],
    /// For every later write `keep` and `rerun` do not name.
    pub rest: Option<Choice>,
    /// The script to run; the parent's when `None`.
    pub source: Option<&'a str>,
    /// Sends no write and leaves an unfinished parent as it is.
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Keep,
    Rerun,
}

/// A started fork and the script it runs.
#[derive(Debug)]
pub struct ForkedRun {
    pub handle: RunHandle,
    pub source: String,
}

/// A call of the parent that reached its server and has a result.
#[derive(Debug, Clone)]
pub(crate) struct Applied {
    pub(crate) class: Class,
    pub(crate) ended: Seq,
    pub(crate) from: EarlierSend,
    pub(crate) outcome: Outcome,
    args: BlobRef,
    /// The run whose blobs `outcome` and `args` are.
    held_by: RunId,
}

#[derive(Debug)]
pub(crate) enum Fate {
    /// Refused, never sent, resolved as not done, or still waiting to be sent.
    NotApplied,
    Unknown,
    Applied(Applied),
}

#[derive(Debug)]
pub(crate) struct ParentCall {
    pub(crate) id: CallId,
    pub(crate) step: StepKey,
    content: ContentKey,
    pub(crate) class: Option<Class>,
    args: Option<BlobRef>,
    /// When the call was last settled; `None` while it is open.
    ended: Option<Seq>,
    pub(crate) fate: Fate,
}

/// When a call or wait ended in the run forked from. What was left by a run further up comes
/// after all of that, because the parent never got to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EndedAt {
    runs_above: u32,
    seq: Seq,
}

/// Every earlier call that can be matched, and what the child's issued calls took. The
/// parent's calls come first, so they win over those of the runs it was forked from.
#[derive(Debug)]
pub(crate) struct ForkPlan {
    calls: Vec<Planned>,
    /// Every call that ended, also one whose outcome the child cannot take, until the child
    /// issues it again.
    ended: Vec<(StepKey, ContentKey, EndedAt)>,
    /// Calls the child issued so far, per target.
    issued: HashMap<Target, u32>,
    /// The writes the child was asked about as an edit or a repeat of a parent write. The
    /// user may have declined, so the same content is asked about however often it comes.
    asked: Vec<(ContentKey, Suspect)>,
    /// The parent's sleeps and signals up to the fork point.
    waits: Vec<PlannedWait>,
    /// The scripts of the parent and the runs above it, also those `tw.run` started.
    scripts: Vec<ScriptHash>,
    /// Whether the child runs one of `scripts`.
    unedited: bool,
}

/// The parent write a write of the child is suspected to change or repeat.
#[derive(Debug, Clone)]
enum Suspect {
    Edit(Applied),
    Repeat(EarlierSend),
}

#[derive(Debug)]
struct Planned {
    step: StepKey,
    content: ContentKey,
    /// Its position among its own run's calls to the same target.
    ordinal: u32,
    applied: Applied,
    ended: EndedAt,
    take: Take,
    claimed: bool,
}

/// What the child does when it issues the call again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Take {
    Reuse,
    /// The user chose to send it again as `attempt` when this child was forked.
    Rerun {
        attempt: u32,
    },
    /// The user chose to send it again when an earlier fork was made, and that fork did not
    /// take it over. The choice was for that fork, so this one asks.
    Ask,
}

/// What a call of a fork has to do with its parent.
#[derive(Debug)]
pub(crate) enum ForkMatch {
    Reuse(Applied),
    Rerun {
        attempt: u32,
        /// The send the user chose to repeat.
        from: EarlierSend,
        /// The same content was issued before as a changed or relabeled write.
        again: bool,
    },
    /// Likely an edit of this parent write.
    Changed {
        from: Applied,
        /// Matched only because this run was asked about the same content before.
        again: bool,
    },
    /// A parent write with the same content under another step.
    Relabeled {
        from: EarlierSend,
        /// As in `Changed`.
        again: bool,
    },
    /// This write, which an earlier fork was to send again and did not.
    CarriedOver(EarlierSend),
    /// None, though the script is unedited. A write then needs approval.
    NotInParent,
}

impl EndedAt {
    pub(crate) const fn in_parent(seq: Seq) -> Self {
        Self { runs_above: 0, seq }
    }
}

impl ForkPlan {
    fn new(origin: &ForkOrigin, calls: Vec<ParentCall>) -> Self {
        let mut issued: HashMap<Target, u32> = HashMap::new();
        let mut planned = Vec::new();
        let mut ended = Vec::new();
        for call in calls {
            if let Some(seq) = call.ended {
                ended.push((call.step.clone(), call.content, EndedAt::in_parent(seq)));
            }
            let ordinal = next_ordinal(&mut issued, call.step.target());
            let Fate::Applied(applied) = call.fate else {
                continue;
            };
            let chosen = origin.dispositions.iter().find(|(id, _)| *id == call.id);
            let take = match chosen {
                Some((_, Disposition::Rerun { attempt })) => Take::Rerun { attempt: *attempt },
                Some((_, Disposition::Keep)) => Take::Reuse,
                None if applied.ended <= origin.at => Take::Reuse,
                // A read after the cut is made again.
                None => continue,
            };
            planned.push(Planned {
                step: call.step,
                content: call.content,
                ordinal,
                ended: EndedAt::in_parent(applied.ended),
                applied,
                take,
                claimed: false,
            });
        }
        Self {
            calls: planned,
            ended,
            issued: HashMap::new(),
            asked: Vec::new(),
            waits: Vec::new(),
            scripts: Vec::new(),
            unedited: false,
        }
    }

    /// The plan for a child that runs `source`.
    pub(crate) fn of_script(mut self, source: &str) -> Self {
        self.unedited = self.scripts.contains(&ScriptHash::of(source.as_bytes()));
        self
    }

    /// How the parent's wait that the child's next one stands for ended.
    pub(crate) fn take_wait(&mut self, request: &WaitRequest) -> Option<TakenEnd> {
        take_planned(&mut self.waits, request)
    }

    /// When the earlier call that the child's next one repeats ended.
    pub(crate) fn take_ended(&mut self, step: &StepKey, content: &ContentKey) -> Option<EndedAt> {
        let mut ended = self.ended.iter();
        let at = ended.position(|(of, with, _)| of == step && with == content)?;
        Some(self.ended.remove(at).2)
    }

    /// Matches the child's next issued call. Each parent call is taken once. The result
    /// depends only on the order of issue, so a resumed fork matches the same way.
    /// `by` is the script that issued the call when `tw.run` started it.
    pub(crate) fn lookup(
        &mut self,
        step: &StepKey,
        content: &ContentKey,
        by: Option<&ScriptHash>,
    ) -> Option<ForkMatch> {
        let ordinal = next_ordinal(&mut self.issued, step.target());
        let again = self.asked.iter().any(|(before, _)| before == content);
        if let Some(call) = self.claim(step, content) {
            let applied = call.applied.clone();
            return Some(match call.take {
                Take::Reuse => ForkMatch::Reuse(applied),
                Take::Rerun { attempt } => ForkMatch::Rerun {
                    attempt,
                    from: applied.from,
                    again,
                },
                Take::Ask => ForkMatch::CarriedOver(applied.from),
            });
        }
        if let Some(suspect) = self.suspect(step, content, ordinal) {
            self.asked.push((*content, suspect.clone()));
            return Some(suspect.into_match(false));
        }
        let mut asked = self.asked.iter();
        if let Some((_, suspect)) = asked.find(|(before, _)| before == content) {
            return Some(suspect.clone().into_match(true));
        }
        let unedited = self.unedited || by.is_some_and(|script| self.scripts.contains(script));
        unedited.then_some(ForkMatch::NotInParent)
    }

    /// The parent write that the child's call, which matches none exactly, may stand for.
    fn suspect(&self, step: &StepKey, content: &ContentKey, ordinal: u32) -> Option<Suspect> {
        let writes = || {
            self.calls.iter().filter(|call| {
                call.applied.class == Class::Write && call.step.target() == step.target()
            })
        };
        // The parent write stays free: a later call may still match it exactly. One that is
        // asked about may have been declined, which also covers it under another step.
        let same_content = writes()
            .filter(|call| !call.claimed || (call.take == Take::Ask && call.step != *step))
            .find(|call| call.content == *content);
        if let Some(call) = same_content {
            return Some(Suspect::Repeat(call.applied.from.clone()));
        }
        let labeled = matches!(step, StepKey::Labeled { .. });
        let free = || writes().filter(|call| !call.claimed);
        free()
            .find(|call| labeled && call.step == *step)
            .or_else(|| free().find(|call| call.ordinal == ordinal))
            .map(|call| Suspect::Edit(call.applied.clone()))
    }

    /// Takes the free call with this step and content.
    fn claim(&mut self, step: &StepKey, content: &ContentKey) -> Option<&Planned> {
        let call = self
            .calls
            .iter_mut()
            .find(|call| !call.claimed && call.step == *step && call.content == *content)?;
        call.claimed = true;
        Some(call)
    }

    /// The writes that `calls`, issued by the run this plan was for, did not take over, for
    /// a fork of that run. A read, or a call that was not applied, took nothing.
    fn left_by(mut self, calls: &[ParentCall]) -> Vec<Planned> {
        for call in calls {
            if matches!(&call.fate, Fate::Applied(applied) if applied.class == Class::Write) {
                self.claim(&call.step, &call.content);
            }
        }
        self.calls
            .retain(|call| !call.claimed && call.applied.class == Class::Write);
        for call in &mut self.calls {
            call.ended.runs_above += 1;
            if call.take != Take::Reuse {
                call.take = Take::Ask;
            }
        }
        self.calls
    }
}

impl Suspect {
    fn into_match(self, again: bool) -> ForkMatch {
        match self {
            Self::Edit(from) => ForkMatch::Changed { from, again },
            Self::Repeat(from) => ForkMatch::Relabeled { from, again },
        }
    }
}

fn next_ordinal(issued: &mut HashMap<Target, u32>, target: &Target) -> u32 {
    let count = issued.entry(target.clone()).or_insert(0);
    *count += 1;
    *count
}

impl Gateway {
    /// Starts a fork of a script run on the guest `module`. The parent is held while the
    /// request is checked against its log, so nothing it does can come between; an
    /// unfinished parent ends as superseded in the transaction that starts the fork.
    pub async fn fork_script(
        &self,
        request: &ForkRequest<'_>,
        module: &[u8],
    ) -> Result<ForkedRun, GatewayError> {
        let parent = request.parent;
        let events = self.store.borrow().read_run(parent)?;
        self.recorded_start(parent, &events)?;
        let epoch = self
            .claim(parent)?
            .ok_or_else(|| GatewayError::RunBusy(parent.clone()))?;
        let forked = self.fork_claimed(request, module, epoch).await;
        // The fork may have started, and its caller needs it more than this error; a lease
        // that cannot be given up expires.
        let _ = self.store.borrow_mut().release(parent, &self.owner, epoch);
        forked
    }

    async fn fork_claimed(
        &self,
        request: &ForkRequest<'_>,
        module: &[u8],
        epoch: Epoch,
    ) -> Result<ForkedRun, GatewayError> {
        let parent = request.parent;
        self.settle_open_intents(parent, epoch).await?;
        let events = self.store.borrow().read_run(parent)?;
        let recorded = self.recorded_start(parent, &events)?;
        if recorded.mode == Mode::DryRun {
            return Err(refused(parent, "it is a dry run, which sent no write"));
        }
        let calls = self.parent_calls(parent, &events)?;
        let origin = self.origin(request, &recorded.lineage, &calls)?;
        let plan = self.plan(&origin, &events, calls)?;
        self.check_plan(&plan)?;
        let source = request.source.map_or(recorded.source, ToOwned::to_owned);
        let supersedes = !request.dry_run && !is_finished(&events);
        let held_back = taken_after(&events, origin.at);
        let start = Start {
            source: &source,
            input: &Value::Null,
            module: Some(module),
            mode: if request.dry_run {
                Mode::DryRun
            } else {
                Mode::Live
            },
            fork: Some(Fork {
                origin,
                seed: recorded.seed,
                held_back,
            }),
            supersedes: supersedes.then_some((parent, epoch)),
        };
        let mut handle = self.start(Some(recorded.lineage), &start)?;
        handle.fork = Some(RefCell::new(plan.of_script(&source)));
        Ok(ForkedRun { handle, source })
    }

    /// The plan of a fork being resumed, from its parent's log.
    pub(crate) fn fork_plan(&self, origin: &ForkOrigin) -> Result<ForkPlan, GatewayError> {
        let events = self.store.borrow().read_run(&origin.parent)?;
        let calls = self.parent_calls(&origin.parent, &events)?;
        self.plan(origin, &events, calls)
    }

    /// The plan of a fork of the run `events` and `calls` are of. When that run is a fork,
    /// the plan also holds the writes it was to take over and did not, however far up they
    /// were sent.
    fn plan(
        &self,
        origin: &ForkOrigin,
        events: &[Event],
        calls: Vec<ParentCall>,
    ) -> Result<ForkPlan, GatewayError> {
        let (script, above) = match events.first().map(|event| &event.body) {
            Some(Body::RunStarted { script, origin, .. }) => (*script, origin.as_ref()),
            // Taken for a run that sent nothing, it would let the fork send its writes again.
            _ => return Err(StoreError::UnknownRun(origin.parent.clone()).into()),
        };
        let (mut scripts, inherited) = match above {
            Some(above) => {
                let mut plan = self.fork_plan(above)?;
                (std::mem::take(&mut plan.scripts), plan.left_by(&calls))
            }
            None => (Vec::new(), Vec::new()),
        };
        scripts.push(script);
        scripts.extend(events.iter().filter_map(|event| match &event.body {
            Body::ScriptRun(run) => match run.verdict {
                ScriptVerdict::Reviewed { script, .. } => Some(script),
                ScriptVerdict::Refused(_) => None,
            },
            _ => None,
        }));
        let mut plan = ForkPlan::new(origin, calls);
        plan.scripts = scripts;
        let ended = |call: &Planned| (call.step.clone(), call.content, call.ended);
        plan.ended.extend(inherited.iter().map(ended));
        plan.calls.extend(inherited);
        plan.waits = planned_waits(&origin.parent, events, origin.at);
        Ok(plan)
    }

    /// Turns the request into one disposition per write that needs one, or refuses it
    /// naming the calls in the way.
    fn origin(
        &self,
        request: &ForkRequest<'_>,
        lineage: &LineageId,
        calls: &[ParentCall],
    ) -> Result<ForkOrigin, GatewayError> {
        let parent = request.parent;
        let unknown = calls
            .iter()
            .filter(|call| matches!(call.fate, Fate::Unknown) && call.class != Some(Class::Read));
        if let Some(names) = names(unknown) {
            let reason = format!(
                "the outcome of {names} is unknown; settle it first with toolweir resolve {parent} <call> done|not-done"
            );
            return Err(refused(parent, reason));
        }
        let mut rolled_back: BTreeSet<&CallId> = BTreeSet::new();
        for call in calls {
            let Fate::Applied(applied) = &call.fate else {
                continue;
            };
            match self.rolled_back(applied)? {
                Some(EffectState::Compensated) => rolled_back.insert(&call.id),
                Some(_) => {
                    let reason = format!(
                        "the compensation of {} is stuck; settle it first with toolweir rollback {}",
                        name(call),
                        applied.from.run
                    );
                    return Err(refused(parent, reason));
                }
                None => continue,
            };
        }
        let needs_no_choice = |call: &ParentCall, at| {
            needs_no_choice(call, at).filter(|_| !rolled_back.contains(&call.id))
        };
        let at_call = named(parent, calls, request.at)?;
        let Some(at) = at_call.ended else {
            let reason = format!("{} has not ended", name(at_call));
            return Err(refused(parent, reason));
        };

        let mut chosen: BTreeMap<&CallId, Choice> = BTreeMap::new();
        let keep = request.keep.iter().map(|step| (step, Choice::Keep));
        let rerun = request.rerun.iter().map(|step| (step, Choice::Rerun));
        for (step, choice) in keep.chain(rerun) {
            let call = named(parent, calls, step)?;
            if let Some(reason) = needs_no_choice(call, at) {
                return Err(refused(parent, format!("{} {reason}", name(call))));
            }
            if chosen.insert(&call.id, choice).is_some() {
                let reason = format!("{} is named more than once", name(call));
                return Err(refused(parent, reason));
            }
        }

        let open: Vec<(&ParentCall, Option<Choice>)> = calls
            .iter()
            .filter(|call| needs_no_choice(call, at).is_none())
            .map(|call| (call, chosen.get(&call.id).copied().or(request.rest)))
            .collect();
        let kept = open.iter().filter(|(call, choice)| {
            rolled_back.contains(&call.id) && *choice != Some(Choice::Rerun)
        });
        if let Some(names) = names(kept.map(|(call, _)| *call)) {
            let reason = format!(
                "{names} was rolled back, so its result cannot be kept; send it again with --rerun"
            );
            return Err(refused(parent, reason));
        }
        let missing = open.iter().filter(|(_, choice)| choice.is_none());
        if let Some(names) = names(missing.map(|(call, _)| *call)) {
            let reason = format!(
                "say what to do with {names}, sent after the fork point: --keep or --rerun"
            );
            return Err(refused(parent, reason));
        }
        let dispositions = open
            .into_iter()
            .map(|(call, choice)| {
                let disposition = match choice {
                    Some(Choice::Rerun) => Disposition::Rerun {
                        attempt: self.first_free_attempt(lineage, &call.step)?,
                    },
                    Some(Choice::Keep) | None => Disposition::Keep,
                };
                Ok((call.id.clone(), disposition))
            })
            .collect::<Result<_, GatewayError>>()?;
        Ok(ForkOrigin {
            parent: parent.clone(),
            at,
            dispositions,
        })
    }

    /// Folds the parent's log into its calls, in issue order. A call an older version
    /// refused without saying what it was is left out: nothing can match it.
    pub(crate) fn parent_calls(
        &self,
        parent: &RunId,
        events: &[Event],
    ) -> Result<Vec<ParentCall>, GatewayError> {
        let mut calls: BTreeMap<u32, ParentCall> = BTreeMap::new();
        for event in events {
            let Body::Effect(effect) = &event.body else {
                continue;
            };
            let id = effect.call();
            let at = position(id)
                .ok_or_else(|| refused(parent, format!("its call {id} has no position")))?;
            if let Some((step, content)) = self.identity(effect) {
                calls.entry(at).or_insert(ParentCall {
                    id: id.clone(),
                    step,
                    content,
                    class: None,
                    args: None,
                    ended: None,
                    fate: Fate::NotApplied,
                });
            }
            let Some(call) = calls.get_mut(&at) else {
                continue;
            };
            call.fold(parent, event, effect);
        }
        Ok(calls.into_values().collect())
    }

    /// What a rollback did to the write behind `applied`; `None` when it stands as sent.
    fn rolled_back(&self, applied: &Applied) -> Result<Option<EffectState>, GatewayError> {
        if applied.class == Class::Read {
            return Ok(None);
        }
        let from = &applied.from;
        let row = self.store.borrow().applied_effect(&from.run, &from.call)?;
        Ok(row
            .map(|row| row.state)
            .filter(|state| matches!(state, EffectState::Compensated | EffectState::CompStuck)))
    }

    /// Refuses to go on with the result of a write that was rolled back since.
    fn check_stands(&self, applied: &Applied) -> Result<(), GatewayError> {
        if self.rolled_back(applied)?.is_none() {
            return Ok(());
        }
        Err(GatewayError::RolledBack {
            run: applied.from.run.clone(),
            call: applied.from.call.clone(),
        })
    }

    /// [`Self::check_stands`] for every result `plan` may give the fork, however far up it is
    /// from. Found only when the call is reached, it would stop the fork for good after
    /// what that has sent until then.
    pub(crate) fn check_plan(&self, plan: &ForkPlan) -> Result<(), GatewayError> {
        let reused = plan.calls.iter().filter(|call| call.take == Take::Reuse);
        for call in reused {
            self.check_stands(&call.applied)?;
        }
        Ok(())
    }

    /// [`Self::check_stands`] for everything the unfinished run `events` are of took over.
    pub(crate) fn check_kept(&self, run: &RunId, events: &[Event]) -> Result<(), GatewayError> {
        for call in self.parent_calls(run, events)? {
            if let Fate::Applied(applied) = &call.fate {
                self.check_stands(applied)?;
            }
        }
        Ok(())
    }

    /// Gives the script the parent's outcome of the same call; nothing is sent.
    pub(crate) fn reuse(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        kept: &Applied,
    ) -> Result<Settlement, GatewayError> {
        let (Outcome::Ok(blob) | Outcome::ToolError(blob)) = kept.outcome else {
            return Err(refused(&kept.held_by, "a kept call has no result"));
        };
        self.check_stands(kept)?;
        let result = self.blob_json(&kept.held_by, blob)?;
        let copy = self.put_json(&run.run, &result)?;
        let is_error = matches!(kept.outcome, Outcome::ToolError(_));
        let call = issued.call.clone();
        let reused = Body::Effect(EffectEvent::Reused {
            call: call.clone(),
            step: issued.step.clone(),
            content: ContentKey::derive(&self.key, &issued.target, &issued.digest),
            class: kept.class,
            args: self.put_json(&run.run, &Value::Object(issued.args.clone()))?,
            from: kept.from.clone(),
            outcome: if is_error {
                Outcome::ToolError(copy)
            } else {
                Outcome::Ok(copy)
            },
        });
        let at = self.append(&run.run, run.epoch, reused)?;
        let delivered = if is_error {
            Delivered::ToolError { call, result }
        } else {
            Delivered::Ok { call, result }
        };
        Ok(Settlement { at, delivered })
    }

    /// Copies the arguments of a parent write into `run`, to be shown next to the changed
    /// ones even once the parent's payloads are gone.
    pub(crate) fn copy_args(
        &self,
        run: &RunId,
        applied: &Applied,
    ) -> Result<BlobRef, GatewayError> {
        self.put_json(run, &self.blob_json(&applied.held_by, applied.args)?)
    }
}

impl ParentCall {
    fn fold(&mut self, parent: &RunId, event: &Event, effect: &EffectEvent) {
        let sent_here = || EarlierSend {
            run: parent.clone(),
            call: self.id.clone(),
            at: event.at,
        };
        let (from, outcome) = match effect {
            EffectEvent::Intended { class, args, .. } => {
                (self.class, self.args) = (Some(*class), Some(*args));
                return self.open(Fate::Unknown);
            }
            EffectEvent::ApprovalRequested { class, .. } => {
                self.class = Some(*class);
                return self.open(Fate::NotApplied);
            }
            EffectEvent::ApprovalDecided { approved: true, .. }
            | EffectEvent::Completed {
                will_retry: true, ..
            }
            | EffectEvent::Resolved {
                to: Resolution::NotDone,
                ..
            } => return self.open(Fate::NotApplied),
            EffectEvent::ApprovalDecided {
                approved: false, ..
            }
            | EffectEvent::Denied { .. } => return self.end(event.seq, Fate::NotApplied),
            EffectEvent::Unknown { .. } => return self.end(event.seq, Fate::Unknown),
            EffectEvent::CompensationFor { .. } => return,
            EffectEvent::Completed { outcome, .. } => (sent_here(), *outcome),
            EffectEvent::Resolved {
                to: Resolution::Done(blob),
                ..
            } => (sent_here(), Outcome::Ok(*blob)),
            EffectEvent::Reused {
                class,
                args,
                from,
                outcome,
                ..
            } => {
                (self.class, self.args) = (Some(*class), Some(*args));
                (from.clone(), *outcome)
            }
        };
        let fate = match (outcome, self.class, self.args) {
            (Outcome::Ok(_) | Outcome::ToolError(_), Some(class), Some(args)) => {
                Fate::Applied(Applied {
                    class,
                    ended: event.seq,
                    from,
                    outcome,
                    args,
                    held_by: parent.clone(),
                })
            }
            _ => Fate::NotApplied,
        };
        self.end(event.seq, fate);
    }

    fn open(&mut self, fate: Fate) {
        (self.ended, self.fate) = (None, fate);
    }

    fn end(&mut self, at: Seq, fate: Fate) {
        (self.ended, self.fate) = (Some(at), fate);
    }
}

/// Why the user has nothing to decide about `call` when forking at `at`; `None` when they
/// must.
fn needs_no_choice(call: &ParentCall, at: Seq) -> Option<&'static str> {
    match &call.fate {
        Fate::NotApplied | Fate::Unknown => {
            Some("was not applied; the fork issues it again under current policy")
        }
        Fate::Applied(applied) if applied.ended <= at => {
            Some("ended by the fork point and is always kept")
        }
        Fate::Applied(applied) if applied.class == Class::Read => {
            Some("is a read after the fork point and is always made again")
        }
        Fate::Applied(_) => None,
    }
}

/// The one call `step` names.
fn named<'a>(
    parent: &RunId,
    calls: &'a [ParentCall],
    step: &str,
) -> Result<&'a ParentCall, GatewayError> {
    let labeled = |call: &ParentCall| match &call.step {
        StepKey::Labeled { label, .. } => label.as_str() == step,
        StepKey::Derived { .. } | StepKey::Compensation { .. } => false,
    };
    let mut found = calls
        .iter()
        .filter(|call| call.id.as_str() == step || labeled(call));
    let reason = match (found.next(), names(found)) {
        (Some(call), None) => return Ok(call),
        (Some(call), Some(others)) => format!(
            "step {step:?} is {} and also {others}; name one by its call id",
            name(call)
        ),
        (None, _) => {
            format!("it has no step {step:?}; see its calls with toolweir runs show {parent}")
        }
    };
    Err(refused(parent, reason))
}

/// `c-3 (fake.pay, step "charge")`.
pub(crate) fn name(call: &ParentCall) -> String {
    let (id, target) = (&call.id, call.step.target());
    match &call.step {
        StepKey::Labeled { label, .. } => format!("{id} ({target}, step {:?})", label.as_str()),
        StepKey::Derived { .. } | StepKey::Compensation { .. } => format!("{id} ({target})"),
    }
}

/// The names of `calls`, or `None` when there are none.
pub(crate) fn names<'a>(calls: impl Iterator<Item = &'a ParentCall>) -> Option<String> {
    let names: Vec<String> = calls.map(name).collect();
    (!names.is_empty()).then(|| names.join(", "))
}

fn refused(run: &RunId, reason: impl Into<String>) -> GatewayError {
    GatewayError::NotForkable {
        run: run.clone(),
        reason: reason.into(),
    }
}
