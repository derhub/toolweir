use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Store, StoreError};
use crate::store::assets::{ScriptAsset, SkillAsset};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexKind {
    Script,
    Skill,
    Tool,
}

impl IndexKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::Skill => "skill",
            Self::Tool => "tool",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw {
            "script" => Self::Script,
            "skill" => Self::Skill,
            _ => Self::Tool,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolIndexEntry {
    pub server: String,
    pub name: String,
    pub description: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub kind: IndexKind,
    pub name: String,
    pub server: Option<String>,
    pub summary: String,
    pub body: String,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternHint {
    pub sequence_hash: String,
    pub steps: Vec<String>,
    pub run_count: u64,
    pub message: String,
}

impl Store {
    pub fn replace_scripts(&self, scripts: &[ScriptAsset]) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM search_index WHERE kind = 'script'", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO search_index (kind, name, server, summary, body) VALUES ('script', ?1, '', ?2, ?3)",
            )?;
            for script in scripts {
                stmt.execute(params![
                    script.manifest.name.as_str(),
                    script.manifest.description,
                    script.compact_signature(),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_skills(&self, skills: &[SkillAsset]) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM search_index WHERE kind = 'skill'", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO search_index (kind, name, server, summary, body) VALUES ('skill', ?1, '', ?2, ?3)",
            )?;
            for skill in skills {
                stmt.execute(params![skill.name.as_str(), skill.description, skill.body,])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_tools(&self, tools: &[ToolIndexEntry]) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM search_index WHERE kind = 'tool'", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO search_index (kind, name, server, summary, body) VALUES ('tool', ?1, ?2, ?3, ?4)",
            )?;
            for tool in tools {
                stmt.execute(params![
                    tool.name,
                    tool.server,
                    tool.description,
                    tool.signature,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Searches scripts, skills, and upstream tools via FTS5 with priority boosts:
    /// script (3.0x) > skill (2.0x) > tool (1.0x).
    /// Supports optional `server:<name>` and `kind:script|skill|tool` filter tokens.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>, StoreError> {
        let limit = limit.clamp(1, 50) as i64;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let (server_filter, kind_filter, text_query) = parse_search_filters(query);
        let fts_query = sanitize_fts_query(&text_query);

        if fts_query.is_empty() {
            // Text with nothing searchable in it matches nothing; only no text browses.
            if !text_query.is_empty() {
                return Ok(Vec::new());
            }
            let mut stmt = conn.prepare(
                "SELECT kind, name, server, summary, body,
                        CASE kind WHEN 'script' THEN 3.0 WHEN 'skill' THEN 2.0 ELSE 1.0 END AS boost
                 FROM search_index
                 WHERE (?1 IS NULL OR server = ?1)
                   AND (?2 IS NULL OR kind = ?2)
                 ORDER BY boost DESC, name ASC
                 LIMIT ?3",
            )?;
            let rows = stmt
                .query_map(params![server_filter, kind_filter, limit], row_to_hit)?
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(rows);
        }

        // SQLite FTS5 bm25() returns negative numbers (closer to -inf is better).
        // Negate and add 1.0 before multiplying by kind boost so scripts > skills > tools.
        let mut stmt = conn.prepare(
            "SELECT kind, name, server, summary, body,
                    ((-bm25(search_index)) + 1.0) *
                    (CASE kind WHEN 'script' THEN 3.0 WHEN 'skill' THEN 2.0 ELSE 1.0 END) AS score
             FROM search_index
             WHERE search_index MATCH ?1
               AND (?2 IS NULL OR server = ?2)
               AND (?3 IS NULL OR kind = ?3)
             ORDER BY score DESC, name ASC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(
                params![fts_query, server_filter, kind_filter, limit],
                row_to_hit,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Records a structural call sequence and returns a promotion hint when a workflow
    /// repeats (>= 2 successful runs) or chains >= 3 upstream calls.
    pub fn record_call_sequence(
        &self,
        steps: &[String],
        succeeded: bool,
    ) -> Result<Option<PatternHint>, StoreError> {
        if steps.is_empty() {
            return Ok(None);
        }

        let steps_json = serde_json::to_string(steps)?;
        let mut hasher = Sha256::new();
        hasher.update(steps_json.as_bytes());
        let digest = hasher.finalize();
        let mut sequence_hash = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut sequence_hash, "{byte:02x}");
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO call_sequences (sequence_hash, steps_json, succeeded, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![sequence_hash, steps_json, i32::from(succeeded), now],
        )?;

        if !succeeded {
            return Ok(None);
        }

        let run_count: u64 = conn
            .query_row(
                "SELECT COUNT(*) FROM call_sequences WHERE sequence_hash = ?1 AND succeeded = 1",
                params![sequence_hash],
                |row| row.get::<_, i64>(0),
            )?
            .max(0) as u64;

        if run_count >= 2 || steps.len() >= 3 {
            let reason = if run_count >= 2 {
                format!("workflow succeeded {run_count} times")
            } else {
                format!("workflow chained {} calls", steps.len())
            };
            Ok(Some(PatternHint {
                sequence_hash,
                steps: steps.to_vec(),
                run_count,
                message: format!(
                    "Reusable pattern detected ({reason}: {}). You may offer to save it via toolweir.propose(...).",
                    steps.join(" -> ")
                ),
            }))
        } else {
            Ok(None)
        }
    }

    pub fn telemetry_stats(&self, limit: usize) -> Result<TelemetryStats, StoreError> {
        let cap = limit.clamp(1, 100);
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;

        let mut total_runs = 0u64;
        let mut succeeded_runs = 0u64;
        let mut failed_runs = 0u64;
        let mut call_counts: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        let mut seq_counts: std::collections::BTreeMap<String, (Vec<String>, u64)> =
            std::collections::BTreeMap::new();

        let mut stmt =
            conn.prepare("SELECT sequence_hash, steps_json, succeeded FROM call_sequences")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i32>(2)?,
            ))
        })?;

        for row in rows {
            let (hash, steps_json, succeeded) = row?;
            total_runs += 1;
            let steps: Vec<String> = serde_json::from_str(&steps_json).unwrap_or_default();
            for step in &steps {
                *call_counts.entry(step.clone()).or_insert(0) += 1;
            }
            if succeeded != 0 {
                succeeded_runs += 1;
                let entry = seq_counts.entry(hash).or_insert_with(|| (steps, 0));
                entry.1 += 1;
            } else {
                failed_runs += 1;
            }
        }

        let mut top_calls: Vec<ToolCallStat> = call_counts
            .into_iter()
            .map(|(call, count)| ToolCallStat { call, count })
            .collect();
        top_calls.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.call.cmp(&b.call)));
        top_calls.truncate(cap);

        let mut top_sequences: Vec<SequenceStat> = seq_counts
            .into_values()
            .map(|(steps, run_count)| {
                let promotion_candidate = run_count >= 2 || steps.len() >= 3;
                SequenceStat {
                    steps,
                    run_count,
                    promotion_candidate,
                }
            })
            .collect();
        top_sequences.sort_by(|a, b| {
            b.run_count
                .cmp(&a.run_count)
                .then_with(|| b.steps.len().cmp(&a.steps.len()))
        });
        top_sequences.truncate(cap);

        let context_savings = query_context_savings(&conn)?;

        Ok(TelemetryStats {
            total_runs,
            succeeded_runs,
            failed_runs,
            top_calls,
            top_sequences,
            context_savings,
        })
    }

    /// Replaces cached tool schemas for every server represented in `tools` (plus any
    /// explicitly listed empty servers), leaving other servers' cached entries intact.
    pub fn upsert_cached_tools(
        &self,
        refreshed_servers: &std::collections::BTreeSet<String>,
        tools: &[CachedToolRecord],
    ) -> Result<(), StoreError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;

        for server in refreshed_servers {
            tx.execute(
                "DELETE FROM cached_tools WHERE server = ?1",
                params![server],
            )?;
        }
        for tool in tools {
            if !refreshed_servers.contains(&tool.server) {
                continue;
            }
            let schema_json = serde_json::to_string(&tool.input_schema)?;
            tx.execute(
                "INSERT OR REPLACE INTO cached_tools (server, name, description, input_schema_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![tool.server, tool.name, tool.description, schema_json, now],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Loads cached tool schemas for the configured server set.
    pub fn load_cached_tools(
        &self,
        configured_servers: &std::collections::BTreeSet<String>,
    ) -> Result<Vec<CachedToolRecord>, StoreError> {
        if configured_servers.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT server, name, description, input_schema_json
             FROM cached_tools
             ORDER BY server, name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (server, name, description, schema_json) = row?;
            if !configured_servers.contains(&server) {
                continue;
            }
            let input_schema =
                serde_json::from_str(&schema_json).unwrap_or(serde_json::Value::Null);
            out.push(CachedToolRecord {
                server,
                name,
                description,
                input_schema,
            });
        }
        Ok(out)
    }

    pub fn record_execution(
        &self,
        duration_ms: u64,
        succeeded: bool,
        calls: &[String],
        error_summary: Option<&str>,
    ) -> Result<(), StoreError> {
        let started_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let calls_json = serde_json::to_string(calls)?;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO execution_log (started_at, duration_ms, succeeded, calls_json, error_summary)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                started_at,
                duration_ms as i64,
                i32::from(succeeded),
                calls_json,
                error_summary
            ],
        )?;
        Ok(())
    }

    pub fn recent_executions(&self, limit: usize) -> Result<Vec<ExecutionRecord>, StoreError> {
        let cap = limit.clamp(1, 200) as i64;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, started_at, duration_ms, succeeded, calls_json, error_summary
             FROM execution_log
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![cap], |row| {
            let calls_json: String = row.get(4)?;
            let calls: Vec<String> = serde_json::from_str(&calls_json).unwrap_or_default();
            Ok(ExecutionRecord {
                id: row.get(0)?,
                started_at: row.get(1)?,
                duration_ms: row.get::<_, i64>(2)?.max(0) as u64,
                succeeded: row.get::<_, i32>(3)? != 0,
                calls,
                error_summary: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let now = now_unix_secs();
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let row: Option<(String, Option<i64>)> = conn
            .query_row(
                "SELECT value_json, expires_at FROM kv_store WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((value_json, expires_at)) = row else {
            return Ok(None);
        };
        if expires_at.is_some_and(|exp| exp <= now) {
            let _ = conn.execute("DELETE FROM kv_store WHERE key = ?1", params![key]);
            return Ok(None);
        }
        let parsed: serde_json::Value = serde_json::from_str(&value_json)?;
        Ok(Some(parsed))
    }

    pub fn kv_set(
        &self,
        key: &str,
        value: &serde_json::Value,
        ttl_secs: Option<u64>,
    ) -> Result<(), StoreError> {
        let now = now_unix_secs();
        let expires_at = ttl_secs.map(|s| now.saturating_add(i64::try_from(s).unwrap_or(i64::MAX)));
        let value_json = serde_json::to_string(value)?;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT OR REPLACE INTO kv_store (key, value_json, expires_at, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![key, value_json, expires_at, now],
        )?;
        Ok(())
    }

    pub fn kv_delete(&self, key: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let deleted = conn.execute("DELETE FROM kv_store WHERE key = ?1", params![key])?;
        Ok(deleted > 0)
    }

    pub fn kv_list(&self, prefix: Option<&str>, limit: usize) -> Result<Vec<String>, StoreError> {
        let now = now_unix_secs();
        let cap = limit.clamp(1, 500) as i64;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let _ = conn.execute(
            "DELETE FROM kv_store WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now],
        );
        let prefix = prefix.unwrap_or("");
        let mut stmt = conn.prepare(
            "SELECT key FROM kv_store WHERE substr(key, 1, length(?1)) = ?1
             ORDER BY key ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![prefix, cap], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn describe_tool(
        &self,
        server: &str,
        name: &str,
    ) -> Result<Option<CachedToolRecord>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT description, input_schema_json FROM cached_tools WHERE server = ?1 AND name = ?2",
                params![server, name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((description, schema_json)) = row else {
            return Ok(None);
        };
        let input_schema = serde_json::from_str(&schema_json).unwrap_or(serde_json::Value::Null);
        Ok(Some(CachedToolRecord {
            server: server.to_owned(),
            name: name.to_owned(),
            description,
            input_schema,
        }))
    }

    pub fn record_context_saving(
        &self,
        event_type: &str,
        raw_bytes: usize,
        returned_bytes: usize,
    ) -> Result<(), StoreError> {
        let now = now_unix_secs();
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO context_savings (event_type, raw_bytes, returned_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![event_type, raw_bytes as i64, returned_bytes as i64, now],
        )?;
        Ok(())
    }
}

fn parse_search_filters(query: &str) -> (Option<String>, Option<String>, String) {
    let mut server_filter = None;
    let mut kind_filter = None;
    let mut remaining = Vec::new();

    for token in query.split_whitespace() {
        if let Some(srv) = token.strip_prefix("server:")
            && !srv.is_empty()
        {
            server_filter = Some(srv.to_ascii_lowercase());
            continue;
        }
        if let Some(kind) = token.strip_prefix("kind:")
            && matches!(kind, "script" | "skill" | "tool")
        {
            kind_filter = Some(kind.to_owned());
            continue;
        }
        remaining.push(token);
    }

    (server_filter, kind_filter, remaining.join(" "))
}

fn query_context_savings(conn: &rusqlite::Connection) -> Result<ContextSavingsSummary, StoreError> {
    let (events, raw_bytes, returned_bytes): (i64, i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(raw_bytes), 0), COALESCE(SUM(returned_bytes), 0)
         FROM context_savings",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let events = events.max(0) as u64;
    let raw = raw_bytes.max(0) as u64;
    let returned = returned_bytes.max(0) as u64;
    let saved_bytes = raw.saturating_sub(returned);
    let estimated_tokens_saved = saved_bytes / 4;
    let savings_percent = if raw > 0 {
        ((saved_bytes as f64 / raw as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    Ok(ContextSavingsSummary {
        events,
        raw_bytes: raw,
        returned_bytes: returned,
        estimated_tokens_saved,
        savings_percent,
    })
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRecord {
    pub id: i64,
    pub started_at: i64,
    pub duration_ms: u64,
    pub succeeded: bool,
    pub calls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedToolRecord {
    pub server: String,
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallStat {
    pub call: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceStat {
    pub steps: Vec<String>,
    pub run_count: u64,
    pub promotion_candidate: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ContextSavingsSummary {
    pub events: u64,
    pub raw_bytes: u64,
    pub returned_bytes: u64,
    pub estimated_tokens_saved: u64,
    pub savings_percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryStats {
    pub total_runs: u64,
    pub succeeded_runs: u64,
    pub failed_runs: u64,
    pub top_calls: Vec<ToolCallStat>,
    pub top_sequences: Vec<SequenceStat>,
    pub context_savings: ContextSavingsSummary,
}

fn row_to_hit(row: &rusqlite::Row<'_>) -> rusqlite::Result<SearchHit> {
    let kind_raw: String = row.get(0)?;
    let name: String = row.get(1)?;
    let server_raw: String = row.get(2)?;
    let summary: String = row.get(3)?;
    let body: String = row.get(4)?;
    let score: f64 = row.get(5)?;
    Ok(SearchHit {
        kind: IndexKind::parse(&kind_raw),
        name,
        server: if server_raw.is_empty() {
            None
        } else {
            Some(server_raw)
        },
        summary,
        body,
        score,
    })
}

/// Converts a free-form query into safe FTS5 prefix tokens joined by OR/AND.
fn sanitize_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .map(|tok| format!("\"{tok}\"*"))
        .collect();
    tokens.join(" OR ")
}
