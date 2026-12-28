//! Full-text search over the upstream tools an agent may call. Ranking and query rules
//! are adapted from the legacy `src/store/index.rs`, signatures from
//! `src/upstream/signature.rs`.

use rusqlite::{Connection, Row, params};
use serde::Serialize;
use serde_json::Value;
use tw_gateway::{Catalog, CatalogTool, Reviewed};
use tw_model::Decision;
use tw_policy::ReviewKind;

const MAX_HITS: u32 = 50;

#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct Hit {
    tool: String,
    signature: String,
    description: String,
    /// `allow`, or `approve` when each call waits for the user.
    decision: String,
}

/// A reviewed script or skill.
#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct ReviewHit {
    pub(crate) name: String,
    pub(crate) description: String,
    /// How to run a script or to get the text of a skill.
    #[serde(rename = "use")]
    usage: String,
    #[serde(skip)]
    pub(crate) kind: ReviewKind,
}

/// The reviews that stand and match any word of `query` by name or description, the best
/// first; without words all, in name order. None when the query narrows to a server.
pub(crate) fn search_reviews(
    reviews: &[Reviewed],
    query: &str,
    limit: u32,
) -> rusqlite::Result<Vec<ReviewHit>> {
    let limit = limit.clamp(1, MAX_HITS);
    let (server, words) = split_server_filter(query);
    let terms = fts_terms(&words);
    if server.is_some() || terms.is_empty() && !words.is_empty() {
        return Ok(Vec::new());
    }
    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "CREATE VIRTUAL TABLE reviews USING fts5(
             name, description, at UNINDEXED, tokenize = 'porter unicode61'
         );",
    )?;
    let mut insert = db.prepare("INSERT INTO reviews VALUES (?1, ?2, ?3)")?;
    for (at, reviewed) in reviews.iter().enumerate().filter(|(_, r)| r.stands) {
        let review = &reviewed.review;
        insert.execute(params![review.name.as_str(), review.description, at as i64])?;
    }
    let found: Vec<i64> = if terms.is_empty() {
        db.prepare("SELECT at FROM reviews ORDER BY name LIMIT ?1")?
            .query_map([limit], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        db.prepare(
            "SELECT at FROM reviews WHERE reviews MATCH ?1 ORDER BY bm25(reviews), name LIMIT ?2",
        )?
        .query_map(params![terms, limit], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?
    };
    let found = found.into_iter().filter_map(|at| reviews.get(at as usize));
    Ok(found.map(review_hit).collect())
}

fn review_hit(reviewed: &Reviewed) -> ReviewHit {
    let review = &reviewed.review;
    ReviewHit {
        name: review.name.to_string(),
        description: review.description.clone(),
        usage: match review.kind {
            ReviewKind::Script => format!("tw.run(\"{}\", input)", review.name),
            ReviewKind::Skill => format!("search with query skill:{}", review.name),
        },
        kind: review.kind,
    }
}

/// An in-memory index of one catalog.
pub(crate) struct Index {
    db: Connection,
}

impl Index {
    pub(crate) fn build(catalog: &Catalog) -> rusqlite::Result<Self> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE VIRTUAL TABLE tools USING fts5(
                 name, server, description, signature, decision UNINDEXED,
                 tokenize = 'porter unicode61'
             );",
        )?;
        {
            let mut insert = db.prepare("INSERT INTO tools VALUES (?1, ?2, ?3, ?4, ?5)")?;
            for tool in &catalog.tools {
                insert.execute(params![
                    format!("{}.{}", tool.server, tool.tool),
                    tool.server.as_str(),
                    tool.description.as_deref().unwrap_or_default(),
                    signature(tool),
                    match tool.decision {
                        Decision::Allow => "allow",
                        Decision::Approve => "approve",
                        Decision::Deny => "deny",
                    },
                ])?;
            }
        }
        Ok(Self { db })
    }

    /// The best matches for any word of `query`; `server:<name>` narrows to one server.
    /// Without words, tools in name order.
    pub(crate) fn search(&self, query: &str, limit: u32) -> rusqlite::Result<Vec<Hit>> {
        let limit = limit.clamp(1, MAX_HITS);
        let (server, words) = split_server_filter(query);
        let terms = fts_terms(&words);
        if terms.is_empty() {
            // Text with nothing searchable in it matches nothing; only no text browses.
            if !words.is_empty() {
                return Ok(Vec::new());
            }
            return self
                .db
                .prepare(
                    "SELECT name, signature, description, decision FROM tools
                     WHERE ?1 IS NULL OR server = ?1 COLLATE NOCASE ORDER BY name LIMIT ?2",
                )?
                .query_map(params![server, limit], hit)?
                .collect();
        }
        self.db
            .prepare(
                "SELECT name, signature, description, decision FROM tools
                 WHERE tools MATCH ?1 AND (?2 IS NULL OR server = ?2 COLLATE NOCASE)
                 ORDER BY bm25(tools), name LIMIT ?3",
            )?
            .query_map(params![terms, server, limit], hit)?
            .collect()
    }
}

fn hit(row: &Row<'_>) -> rusqlite::Result<Hit> {
    Ok(Hit {
        tool: row.get(0)?,
        signature: row.get(1)?,
        description: row.get(2)?,
        decision: row.get(3)?,
    })
}

fn split_server_filter(query: &str) -> (Option<&str>, String) {
    let mut server = None;
    let mut words = Vec::new();
    for token in query.split_whitespace() {
        match token.strip_prefix("server:") {
            Some(name) if !name.is_empty() => server = Some(name),
            _ => words.push(token),
        }
    }
    (server, words.join(" "))
}

/// Quoted prefix terms joined by OR, so no part of the query is FTS5 syntax.
fn fts_terms(words: &str) -> String {
    words
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|term| !term.is_empty())
        .map(|term| format!("\"{term}\"*"))
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// `tw.call("<server>.<tool>", { param: string, limit?: number })`.
fn signature(tool: &CatalogTool) -> String {
    let args = object_fields(&tool.input_schema).unwrap_or_else(|| "{}".to_owned());
    format!("tw.call(\"{}.{}\", {args})", tool.server, tool.tool)
}

/// The `properties` of an object schema as `{ a: T, b?: U }`, keys sorted and those
/// missing from `required` marked optional. `None` when there are no properties.
fn object_fields(schema: &Value) -> Option<String> {
    let props = schema.get("properties")?.as_object()?;
    if props.is_empty() {
        return None;
    }
    let required = schema.get("required").and_then(Value::as_array);
    let is_required = |key: &str| required.is_some_and(|all| all.iter().any(|name| name == key));
    let mut keys: Vec<&String> = props.keys().collect();
    keys.sort();
    let fields: Vec<String> = keys
        .into_iter()
        .map(|key| {
            let optional = if is_required(key) { "" } else { "?" };
            format!("{key}{optional}: {}", ts_type(&props[key]))
        })
        .collect();
    Some(format!("{{ {} }}", fields.join(", ")))
}

fn ts_type(schema: &Value) -> String {
    let literals: Vec<String> = schema
        .get("enum")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|literal| literal.is_string() || literal.is_number() || literal.is_boolean())
        .map(Value::to_string)
        .collect();
    if !literals.is_empty() {
        return literals.join(" | ");
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("string") => "string".to_owned(),
        Some("integer" | "number") => "number".to_owned(),
        Some("boolean") => "boolean".to_owned(),
        Some("null") => "null".to_owned(),
        Some("array") => {
            let item = schema.get("items").map_or("any".to_owned(), ts_type);
            if item.contains(" | ") {
                format!("({item})[]")
            } else {
                format!("{item}[]")
            }
        }
        Some("object") => object_fields(schema).unwrap_or_else(|| "Record<string, any>".to_owned()),
        _ => "any".to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;
    use tw_model::{ServerName, ToolName};

    use super::*;

    fn tool(server: &str, tool: &str, description: &str, input_schema: Value) -> CatalogTool {
        CatalogTool {
            server: ServerName::parse(server).unwrap(),
            tool: ToolName::parse(tool).unwrap(),
            description: Some(description.to_owned()),
            input_schema,
            decision: Decision::Approve,
        }
    }

    fn names(query: &str) -> Vec<String> {
        let catalog = Catalog {
            tools: vec![
                tool("github", "create_issue", "Open a new issue", json!({})),
                tool("github", "list_repos", "List repositories", json!({})),
                tool(
                    "jira",
                    "create_ticket",
                    "Open an issue in a project",
                    json!({}),
                ),
            ],
            unavailable: Vec::new(),
        };
        let hits = Index::build(&catalog).unwrap().search(query, 10).unwrap();
        hits.into_iter().map(|hit| hit.tool).collect()
    }

    #[test]
    fn search_matches_words_and_filters_by_server() {
        assert_eq!(
            [
                names("repository"),
                names("issue server:jira"),
                names("server:github"),
                names("\" OR *"),
                names("***"),
            ],
            [
                vec!["github.list_repos".to_owned()],
                vec!["jira.create_ticket".to_owned()],
                vec![
                    "github.create_issue".to_owned(),
                    "github.list_repos".to_owned(),
                ],
                vec![],
                vec![],
            ]
        );
    }

    #[test]
    fn hit_shows_how_to_call_the_tool() {
        let schema = json!({
            "type": "object",
            "required": ["repo", "state"],
            "properties": {
                "repo": { "type": "string" },
                "state": { "enum": ["open", "closed"] },
                "labels": { "type": "array", "items": { "type": "string" } },
                "assignee": { "type": "object", "properties": { "id": { "type": "integer" } } },
            },
        });
        let catalog = Catalog {
            tools: vec![tool("github", "create_issue", "Open a new issue", schema)],
            unavailable: Vec::new(),
        };

        assert_eq!(
            Index::build(&catalog).unwrap().search("issue", 1).unwrap(),
            [Hit {
                tool: "github.create_issue".to_owned(),
                signature: "tw.call(\"github.create_issue\", { assignee?: { id?: number }, \
                            labels?: string[], repo: string, state: \"open\" | \"closed\" })"
                    .to_owned(),
                description: "Open a new issue".to_owned(),
                decision: "approve".to_owned(),
            }]
        );
    }
}
