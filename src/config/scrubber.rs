use std::fmt;

use serde_json::Value;

const REDACTED: &str = "[REDACTED]";
const MIN_SECRET_LEN: usize = 4;

/// Redacts resolved secret values from strings and JSON payloads before they reach the LLM.
#[derive(Clone, Default)]
pub struct SecretScrubber {
    secrets: Vec<String>,
}

impl SecretScrubber {
    pub fn new<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut secrets: Vec<String> = values
            .into_iter()
            .map(Into::into)
            .filter(|s| s.len() >= MIN_SECRET_LEN)
            .collect();
        // Longest-first avoids partial redaction when one secret is a substring of another.
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        secrets.dedup();
        Self { secrets }
    }

    pub fn with_extra<I, S>(self, extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut combined = self.secrets;
        combined.extend(extra.into_iter().map(Into::into));
        Self::new(combined)
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    pub fn scrub_str(&self, input: &str) -> String {
        if self.secrets.is_empty() || input.is_empty() {
            return input.to_owned();
        }
        let mut out = input.to_owned();
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        out
    }

    pub fn scrub_json(&self, value: &Value) -> Value {
        if self.secrets.is_empty() {
            return value.clone();
        }
        match value {
            Value::String(s) => Value::String(self.scrub_str(s)),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.scrub_json(v)).collect()),
            Value::Object(map) => {
                let mut scrubbed = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    scrubbed.insert(self.scrub_str(k), self.scrub_json(v));
                }
                Value::Object(scrubbed)
            }
            other => other.clone(),
        }
    }
}

impl fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretScrubber")
            .field("count", &self.secrets.len())
            .finish()
    }
}
