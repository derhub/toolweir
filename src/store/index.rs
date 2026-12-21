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
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>, StoreError> {
        let limit = limit.clamp(1, 50) as i64;
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;

        let fts_query = sanitize_fts_query(query);
        if fts_query.is_empty() {
            let mut stmt = conn.prepare(
                "SELECT kind, name, server, summary, body,
                        CASE kind WHEN 'script' THEN 3.0 WHEN 'skill' THEN 2.0 ELSE 1.0 END AS boost
                 FROM search_index
                 ORDER BY boost DESC, name ASC
                 LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit], row_to_hit)?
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
             ORDER BY score DESC, name ASC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![fts_query, limit], row_to_hit)?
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

        Ok(TelemetryStats {
            total_runs,
            succeeded_runs,
            failed_runs,
            top_calls,
            top_sequences,
        })
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryStats {
    pub total_runs: u64,
    pub succeeded_runs: u64,
    pub failed_runs: u64,
    pub top_calls: Vec<ToolCallStat>,
    pub top_sequences: Vec<SequenceStat>,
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
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .map(|tok| format!("\"{tok}\"*"))
        .collect();
    tokens.join(" OR ")
}
