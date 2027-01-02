//! Reviewed scripts: recording what the user agreed to, starting a script for `tw.run`, and
//! what its review lets it do. A review lifts only the question policy asks before a call, and not
//! that of a write nothing is known to undo, unless the user said so; what
//! policy or a limit refuses stays refused, and a call that is asked about for another reason
//! still is. It counts only while it is the current review of its name and so is that of every
//! script it runs.
//!
//! No method here is reachable from a script or an MCP tool except [`Gateway::issue_script`]:
//! only a command of the user records a review.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use serde_json::{Map, Value};
use tw_model::{
    ArgsDigest, Body, CallId, Class, Decision, ReviewHash, RuleId, SchemaHash, ScriptHash,
    ScriptName, ScriptRun, ScriptVerdict, Seed, ServerName, Target,
};
use tw_policy::{Annotations, CallTemplate, Grant, Manifest, Review, ReviewKind, classify};
use tw_store::StoredReview;

use crate::invoke::{Intent, Listing};
use crate::{Gateway, GatewayError, RunHandle};

const NOT_REVIEWED: &str = "run:not_reviewed";
const IS_SKILL: &str = "run:skill";
const NOT_DECLARED: &str = "run:not_declared";
const STALE: &str = "run:dependency_changed";
const TOO_MANY: &str = "limit:scripts";

/// One `tw.run(name, input)`.
#[derive(Debug, Clone)]
pub struct ScriptRequest {
    pub name: ScriptName,
    pub input: Map<String, Value>,
}

/// A script `tw.run` started, with the review it was started under.
#[derive(Debug)]
pub struct RunningScript {
    pub(crate) script: ScriptHash,
    pub(crate) review: ReviewHash,
    pub(crate) record: Review,
}

#[derive(Debug)]
pub struct StartedScript {
    pub script: Rc<RunningScript>,
    pub source: String,
    pub seed: Seed,
}

/// What became of a `tw.run`.
#[derive(Debug)]
pub enum IssuedScript {
    Started(StartedScript),
    /// Nothing runs; the rule says why.
    Refused(RuleId),
}

/// The current review of a name.
#[derive(Debug, Clone, PartialEq)]
pub struct Reviewed {
    pub hash: ReviewHash,
    pub review: Review,
    /// False once a script it runs was reviewed anew or withdrawn. It then neither runs nor
    /// grants anything until it is reviewed again.
    pub stands: bool,
}

impl Gateway {
    /// The review of `source` that `manifest` asks for, with every tool and script it names
    /// pinned as it is now. Nothing is recorded.
    pub async fn draft_review(
        &self,
        manifest: &Manifest,
        source: &str,
    ) -> Result<Review, GatewayError> {
        Ok(self.draft_annotated(manifest, source).await?.0)
    }

    /// [`Self::draft_review`], and what the servers say of the tool of each grant.
    pub(crate) async fn draft_annotated(
        &self,
        manifest: &Manifest,
        source: &str,
    ) -> Result<(Review, Vec<Annotations>), GatewayError> {
        let refused = |reason: String| GatewayError::NotReviewable {
            name: manifest.name.clone(),
            reason,
        };
        let (mut grants, mut said) = (Vec::new(), Vec::new());
        for requested in &manifest.grants {
            let (server, tool) = requested.tool.clone();
            let target = Target::Tool {
                server: server.clone(),
                tool: tool.clone(),
            };
            let (schema, annotations) = match self.listing(&target).await {
                Listing::Found(_, schema, annotations) => (schema, annotations),
                Listing::NeedsAuth => return Err(refused(self.needs_login(&server))),
                _ => return Err(refused(format!("{target} is not listed by its server"))),
            };
            let decision = classify(&self.policy, &target, &schema, &annotations).decision;
            if decision == Decision::Deny {
                return Err(refused(format!("policy denies {target}")));
            }
            if let Some(template) = &requested.compensate {
                self.check_compensator(&target, template).map_err(refused)?;
                let compensator = Target::Tool {
                    server: server.clone(),
                    tool: template.tool.clone(),
                };
                let undo = format!("{compensator}, which reverses {target},");
                let why = match self.listing(&compensator).await {
                    Listing::Found(..) => None,
                    Listing::Absent => Some(format!("{undo} is not listed by its server")),
                    Listing::NeedsAuth => Some(self.needs_login(&server)),
                    Listing::Unlisted => Some(format!(
                        "{server} did not list its tools, so {undo} cannot be checked"
                    )),
                };
                if let Some(why) = why {
                    return Err(refused(why));
                }
            }
            grants.push(Grant {
                server,
                tool,
                schema,
                destructive: annotations.destructive_hint == Some(true),
                ask: requested.ask,
                compensate: requested.compensate.clone(),
            });
            said.push(annotations);
        }
        let mut runs = BTreeMap::new();
        for name in &manifest.runs {
            let hash = self
                .runnable(name)?
                .map_err(|rule| refused(format!("it cannot run {name} ({rule})")))?
                .0;
            runs.insert(name.clone(), hash);
        }
        let review = Review {
            name: manifest.name.clone(),
            kind: manifest.kind,
            description: manifest.description.clone(),
            script: ScriptHash::of(source.as_bytes()),
            grants,
            runs,
        };
        // Refused here too, so the user is not asked about a review that cannot be kept.
        record_of(&review)?;
        Ok((review, said))
    }

    fn needs_login(&self, server: &ServerName) -> String {
        let login = self.vault().command(&format!("oauth login {server}"));
        format!("{server} needs a login; run {login}")
    }

    /// Why a rollback could never call the compensator `template` of `target`.
    pub(crate) fn check_compensator(
        &self,
        target: &Target,
        template: &CallTemplate,
    ) -> Result<(), String> {
        let Some(server) = target.server() else {
            return Ok(());
        };
        let compensator = Target::Tool {
            server: server.clone(),
            tool: template.tool.clone(),
        };
        let entry = self.policy.entry(&compensator);
        if entry.is_some_and(|entry| entry.decision == Some(Decision::Deny)) {
            return Err(format!(
                "policy denies {compensator}, which reverses {target}"
            ));
        }
        if entry.is_some_and(|entry| entry.class == Some(Class::Read)) {
            return Err(format!(
                "policy calls {compensator} a read, so it reverses nothing"
            ));
        }
        Ok(())
    }

    /// Makes `review` the current one of its name. The caller has the user's word on exactly
    /// this review and `source`.
    pub fn record_review(&self, review: &Review, source: &str) -> Result<ReviewHash, GatewayError> {
        if ScriptHash::of(source.as_bytes()) != review.script {
            return Err(GatewayError::NotReviewable {
                name: review.name.clone(),
                reason: "the review is of another text".to_owned(),
            });
        }
        let record = record_of(review)?;
        let mut store = self.store.borrow_mut();
        Ok(store.put_review(&review.name, &record, source)?)
    }

    /// Every current review, by name.
    pub fn reviews(&self) -> Result<Vec<Reviewed>, GatewayError> {
        let stored = self.store.borrow().current_reviews()?;
        stored
            .into_iter()
            .map(|stored| {
                let (hash, review) = parsed(stored)?;
                let stands = self.stands(&review)?;
                Ok(Reviewed {
                    hash,
                    review,
                    stands,
                })
            })
            .collect()
    }

    fn current_review(
        &self,
        name: &ScriptName,
    ) -> Result<Option<(ReviewHash, Review)>, GatewayError> {
        let stored = self.store.borrow().current_review(name)?;
        stored.map(parsed).transpose()
    }

    /// Whether every script `review` runs, however deep, is still under the pinned review.
    fn stands(&self, review: &Review) -> Result<bool, GatewayError> {
        self.stand_all(review, &mut BTreeSet::new())
    }

    /// [`Self::stands`] without the reviews `seen` before. One that does not stand ends the
    /// whole search, so those seen do, or are being looked at.
    fn stand_all(
        &self,
        review: &Review,
        seen: &mut BTreeSet<ReviewHash>,
    ) -> Result<bool, GatewayError> {
        for (name, pinned) in &review.runs {
            if !seen.insert(*pinned) {
                continue;
            }
            let current = self.current_review(name)?;
            let Some((_, review)) = current.filter(|(hash, _)| hash == pinned) else {
                return Ok(false);
            };
            if !self.stand_all(&review, seen)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The current review of the script `name`, or the rule that keeps it from running.
    fn runnable(
        &self,
        name: &ScriptName,
    ) -> Result<Result<(ReviewHash, Review), &'static str>, GatewayError> {
        let Some((hash, review)) = self.current_review(name)? else {
            return Ok(Err(NOT_REVIEWED));
        };
        if review.kind == ReviewKind::Skill {
            return Ok(Err(IS_SKILL));
        }
        if !self.stands(&review)? {
            return Ok(Err(STALE));
        }
        Ok(Ok((hash, review)))
    }

    /// Takes the script's next request, a `tw.run`, and logs what its name stands for, or
    /// matches it against the log: one that differs is `Diverged`. A resumed run goes on with
    /// the text it started. `by` is the script that asks, when `tw.run` started that itself;
    /// it may start only what its review names, under the review pinned there. Without `room`
    /// for another script the request is refused.
    pub fn issue_script(
        &self,
        run: &RunHandle,
        request: &ScriptRequest,
        by: Option<&RunningScript>,
        room: bool,
    ) -> Result<IssuedScript, GatewayError> {
        let position = run.issued.get() + 1;
        run.issued.set(position);
        let call = CallId::parse(format!("c-{position}"))?;
        let input = ArgsDigest::compute(&self.key, &Value::Object(request.input.clone()));
        let past = {
            let history = run.history.borrow();
            let past = history.script(position).cloned();
            // Logged as it is issued, like a wait.
            let expected = past.as_ref().map_or_else(
                || position > history.last_position(),
                |past| past.name == request.name && past.input == input,
            );
            if !expected {
                return Err(GatewayError::Diverged {
                    run: run.run.clone(),
                    call,
                });
            }
            past
        };
        let verdict = match past {
            Some(past) => past.verdict,
            None => {
                let verdict = self.verdict(&request.name, by, room)?;
                let event = Body::ScriptRun(ScriptRun {
                    call,
                    name: request.name.clone(),
                    input,
                    verdict: verdict.clone(),
                });
                self.append(&run.run, run.epoch, event)?;
                verdict
            }
        };
        let (script, review) = match verdict {
            ScriptVerdict::Refused(rule) => return Ok(IssuedScript::Refused(rule)),
            ScriptVerdict::Reviewed { script, review } => (script, review),
        };
        let store = self.store.borrow();
        let (Some(stored), Some(source)) = (store.review(&review)?, store.script(&script)?) else {
            return Err(GatewayError::MissingReview(review));
        };
        let (_, record) = parsed(stored)?;
        Ok(IssuedScript::Started(StartedScript {
            script: Rc::new(RunningScript {
                script,
                review,
                record,
            }),
            source,
            seed: run.seed.nested(position),
        }))
    }

    fn verdict(
        &self,
        name: &ScriptName,
        by: Option<&RunningScript>,
        room: bool,
    ) -> Result<ScriptVerdict, GatewayError> {
        let found = match self.runnable(name)? {
            Ok((hash, _)) if by.is_some_and(|by| by.record.runs.get(name) != Some(&hash)) => {
                Err(NOT_DECLARED)
            }
            Ok(_) if !room => Err(TOO_MANY),
            found => found,
        };
        Ok(match found {
            Ok((review, record)) => ScriptVerdict::Reviewed {
                script: record.script,
                review,
            },
            Err(rule) => ScriptVerdict::Refused(RuleId::parse(rule)?),
        })
    }

    /// `decision` after what the review of `by` grants: a call policy would ask about is
    /// allowed while the review still counts, as far as [`Self::asked_when_granted`] says.
    pub(crate) fn lift(
        &self,
        decision: Decision,
        by: Option<&RunningScript>,
        class: Class,
        target: &Target,
        schema: &SchemaHash,
        annotations: &Annotations,
    ) -> Result<Decision, GatewayError> {
        let Some(by) = by.filter(|_| decision == Decision::Approve) else {
            return Ok(decision);
        };
        let Some(grant) = by.record.grant(target, schema, annotations) else {
            return Ok(decision);
        };
        let current = self.current_review(&by.record.name)?;
        let counts = current.is_some_and(|(hash, _)| hash == by.review);
        Ok(if counts && self.stands(&by.record)? {
            self.asked_when_granted(grant, class, target)
        } else {
            decision
        })
    }

    /// Why `intent` may not be sent now although it was allowed: only a review allowed it, and
    /// that no longer counts or cannot be read.
    pub(crate) fn check_grant(&self, intent: &Intent) -> Result<(), String> {
        let Some(by) = &intent.granted_by else {
            return Ok(());
        };
        let name = &by.record.name;
        let (target, schema) = (&intent.target, &intent.schema);
        let (asked, class) = (Decision::Approve, intent.class);
        match self.lift(asked, Some(by), class, target, schema, &intent.annotations) {
            Ok(Decision::Allow) => Ok(()),
            Ok(_) => Err(format!(
                "the review of {name} no longer allows this call; nothing was sent"
            )),
            Err(err) => Err(format!(
                "the review of {name} could not be read ({err}); nothing was sent"
            )),
        }
    }

    /// How the review that the write `intent` was sent under reverses it. That holds also once
    /// the review was replaced: it says what the write did then. The compensator is granted
    /// nothing.
    pub(crate) fn reviewed_compensator(
        &self,
        intent: &Intent,
    ) -> Result<Option<CallTemplate>, GatewayError> {
        let Some(hash) = intent.review else {
            return Ok(None);
        };
        let stored = self.store.borrow().review(&hash)?;
        let (_, review) = parsed(stored.ok_or(GatewayError::MissingReview(hash))?)?;
        Ok(review.compensator(&intent.target, &intent.schema).cloned())
    }

    /// Leaves `name` without a review, so `tw.run` refuses it; false when it had none.
    pub fn withdraw_review(&self, name: &ScriptName) -> Result<bool, GatewayError> {
        Ok(self.store.borrow().withdraw_review(name)?)
    }
}

/// `review` as it is stored. Refused when it would not be read back as it is, such as one with
/// a number in the arguments of a compensator that JSON does not have.
fn record_of(review: &Review) -> Result<String, GatewayError> {
    let record = serde_json::to_value(review)?.to_string();
    let reason = match serde_json::from_str::<Review>(&record) {
        Ok(stored) if stored == *review => return Ok(record),
        Ok(_) => "it would be read back as another review".to_owned(),
        Err(err) => err.to_string(),
    };
    Err(GatewayError::NotReviewable {
        name: review.name.clone(),
        reason: format!("it cannot be stored: {reason}"),
    })
}

fn parsed(stored: StoredReview) -> Result<(ReviewHash, Review), GatewayError> {
    Ok((stored.hash, serde_json::from_str(&stored.record)?))
}
