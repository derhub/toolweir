//! The review of a script the user keeps from a run. Its text and the tools it is granted are
//! those the log of the run holds, whatever the agent says of them.

use std::collections::BTreeMap;

use tw_model::{
    Body, Decision, EffectEvent, Event, Mode, RunEnd, RunId, SchemaHash, ServerName, Target,
    ToolName,
};
use tw_policy::{Annotations, Grant, Manifest, RequestedGrant, Review};
use tw_store::StoreError;

use crate::claimed::says_it_reads;
use crate::{Gateway, GatewayError};

/// A drafted review of what a run did. Nothing is recorded.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    pub review: Review,
    pub source: String,
    /// The grants that ask every time although their server says that the tool reads, because
    /// policy does not say what it is.
    pub claimed_reads: Vec<Grant>,
}

impl Gateway {
    /// The review of the script `run` ran, with a grant for every upstream tool it sent a call
    /// to. `said` names the script, and its grants say more of tools the run used.
    pub async fn draft_kept(&self, run: &RunId, said: &Manifest) -> Result<Kept, GatewayError> {
        let refused = |reason: String| GatewayError::NotReviewable {
            name: said.name.clone(),
            reason,
        };
        let events = self.store.borrow().read_run(run)?;
        if events.is_empty() {
            return Err(StoreError::UnknownRun(run.clone()).into());
        }
        if let Some(why) = not_keepable(&events) {
            return Err(refused(format!("run {run} {why}")));
        }
        let source = self.recorded_start(run, &events)?.source;

        let used = tools_used(&events);
        let unused = said.grants.iter().find(|it| !used.contains_key(&it.tool));
        if let Some(RequestedGrant { tool, .. }) = unused {
            let (server, tool) = tool;
            return Err(refused(format!("run {run} did not call {server}.{tool}")));
        }
        let requested = |tool: &(ServerName, ToolName)| {
            let said = said.grants.iter().find(|grant| grant.tool == *tool);
            said.cloned().unwrap_or_else(|| RequestedGrant {
                tool: tool.clone(),
                ask: None,
                compensate: None,
            })
        };
        let manifest = Manifest {
            grants: used.keys().map(requested).collect(),
            ..said.clone()
        };
        manifest.check().map_err(|err| refused(err.to_string()))?;

        let (review, annotations) = self.draft_annotated(&manifest, &source).await?;
        for (grant, schemas) in review.grants.iter().zip(used.values()) {
            if schemas.iter().any(|schema| *schema != grant.schema) {
                return Err(refused(format!(
                    "{}.{} changed since run {run} called it; run the script again and keep that run",
                    grant.server, grant.tool
                )));
            }
        }
        let claimed_reads = review
            .grants
            .iter()
            .zip(&annotations)
            .filter(|(grant, annotations)| self.asks_only_as_claimed(grant, annotations))
            .map(|(grant, _)| grant.clone())
            .collect();
        Ok(Kept {
            review,
            source,
            claimed_reads,
        })
    }

    fn asks_only_as_claimed(&self, grant: &Grant, annotations: &Annotations) -> bool {
        let target = Target::Tool {
            server: grant.server.clone(),
            tool: grant.tool.clone(),
        };
        let entry = self.policy.reviewed(&target, &grant.schema);
        says_it_reads(annotations)
            && entry.is_none_or(|entry| entry.class.is_none())
            && self.grant_terms(grant).decision == Decision::Approve
    }
}

/// Why the log does not hold all that the script of the run did, if it does not.
fn not_keepable(events: &[Event]) -> Option<&'static str> {
    let start = events.first().map(|event| &event.body);
    let Some(Body::RunStarted {
        source: Some(_),
        mode,
        origin,
        ..
    }) = start
    else {
        return Some("is not a script run");
    };
    if *mode == Mode::DryRun {
        return Some("is a dry run; run the script live and keep that run");
    }
    if origin.is_some() {
        return Some("is a fork; run its script once more and keep that run");
    }
    if events
        .iter()
        .any(|it| matches!(it.body, Body::ScriptRun(_)))
    {
        return Some("called tw.run; only a run of the script's own text can be kept");
    }
    let end = events.iter().find_map(|event| match &event.body {
        Body::Finished { end } => Some(end),
        _ => None,
    });
    match end {
        Some(RunEnd::Completed(_)) => None,
        Some(_) => Some("did not complete"),
        None => Some("has not ended"),
    }
}

/// The upstream tools calls were sent to, each with the schemas it had then.
fn tools_used(events: &[Event]) -> BTreeMap<(ServerName, ToolName), Vec<SchemaHash>> {
    let mut used = BTreeMap::<_, Vec<_>>::new();
    for event in events {
        let Body::Effect(EffectEvent::Intended {
            target: Target::Tool { server, tool },
            schema,
            ..
        }) = &event.body
        else {
            continue;
        };
        let schemas = used.entry((server.clone(), tool.clone())).or_default();
        schemas.push(*schema);
    }
    used
}
