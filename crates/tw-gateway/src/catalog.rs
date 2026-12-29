//! The upstream tools an agent may discover.

use serde_json::Value;
use tw_model::{Decision, ServerName, Target, ToolName};
use tw_policy::{Annotations, classify};

use crate::Gateway;

/// One tool policy does not deny.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogTool {
    pub server: ServerName,
    pub tool: ToolName,
    pub description: Option<String>,
    pub input_schema: Value,
    pub decision: Decision,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Catalog {
    pub tools: Vec<CatalogTool>,
    /// Servers that could not be listed, and why.
    pub unavailable: Vec<(ServerName, String)>,
}

impl Gateway {
    /// Lists every configured server, with the secrets known by then scrubbed. A denied tool
    /// is left out, so an agent never learns of it.
    pub async fn catalog(&self) -> Catalog {
        let mut catalog = Catalog::default();
        for server in self.upstream.names() {
            let listed = match self.connect(server).await {
                Ok(conn) => conn.list_tools().await.map_err(|err| err.to_string()),
                Err(err) => Err(err.to_string()),
            };
            match listed {
                Ok(tools) => catalog.tools.extend(
                    tools
                        .into_iter()
                        .filter_map(|tool| self.visible(server, tool)),
                ),
                Err(reason) => catalog
                    .unavailable
                    .push((server.clone(), self.scrubber.borrow().scrub_str(&reason))),
            }
        }
        catalog
    }

    fn visible(&self, server: &ServerName, info: tw_upstream::ToolInfo) -> Option<CatalogTool> {
        // A name toolweir cannot represent cannot be called either.
        let tool = ToolName::parse(&info.name).ok()?;
        let target = Target::Tool {
            server: server.clone(),
            tool: tool.clone(),
        };
        let annotations = Annotations {
            read_only_hint: info.read_only_hint,
            destructive_hint: info.destructive_hint,
        };
        let decision = classify(&self.policy, &target, &info.schema, &annotations).decision;
        let scrubber = self.scrubber.borrow();
        (decision != Decision::Deny).then(|| CatalogTool {
            server: server.clone(),
            tool,
            description: info.description.map(|text| scrubber.scrub_str(&text)),
            input_schema: scrubber.scrub_json(&info.input_schema),
            decision,
        })
    }
}
