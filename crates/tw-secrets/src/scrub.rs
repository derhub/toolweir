//! Redaction of secret values from text and JSON. Adapted from the legacy
//! `src/config/scrubber.rs` (exact match), with each value's base64 and URL-encoded
//! forms and its JSON string escape (a value inside JSON text a tool returned as a
//! string) redacted too. A value transformed any other way (hashed, truncated, hex,
//! or encoded together with other bytes, as in HTTP Basic credentials) is not found.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Map, Value};

pub const REDACTED: &str = "[REDACTED]";
/// Shorter values would redact ordinary words; the vault refuses to bind them.
pub const MIN_SECRET_LEN: usize = 4;

/// Redacts every added value, in each scrubbed form, from strings and JSON.
#[derive(Clone, Default)]
pub struct Scrubber {
    /// Longest first, so a form that contains another is redacted whole.
    forms: Vec<String>,
}

impl Scrubber {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut scrubber = Self::default();
        for value in values {
            scrubber.add(value);
        }
        scrubber
    }

    /// Adds `value` and its encoded forms; a value shorter than [`MIN_SECRET_LEN`] is
    /// ignored.
    pub fn add(&mut self, value: &str) {
        if value.len() < MIN_SECRET_LEN {
            return;
        }
        self.forms.extend(forms(value));
        self.forms
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        self.forms.dedup();
    }

    pub fn is_empty(&self) -> bool {
        self.forms.is_empty()
    }

    pub fn scrub_str(&self, input: &str) -> String {
        self.forms.iter().fold(input.to_owned(), |out, form| {
            if out.contains(form.as_str()) {
                out.replace(form.as_str(), REDACTED)
            } else {
                out
            }
        })
    }

    /// `value` with every string and object key scrubbed.
    pub fn scrub_json(&self, value: &Value) -> Value {
        if self.forms.is_empty() {
            return value.clone();
        }
        match value {
            Value::String(s) => Value::String(self.scrub_str(s)),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.scrub_json(v)).collect()),
            Value::Object(members) => {
                let mut scrubbed = Map::with_capacity(members.len());
                for (key, item) in members {
                    scrubbed.insert(self.scrub_str(key), self.scrub_json(item));
                }
                Value::Object(scrubbed)
            }
            other => other.clone(),
        }
    }

    /// True when any string or object key in `value` holds a scrubbed form.
    pub fn found_in_json(&self, value: &Value) -> bool {
        match value {
            Value::String(s) => self.found_in(s),
            Value::Array(items) => items.iter().any(|v| self.found_in_json(v)),
            Value::Object(members) => members
                .iter()
                .any(|(key, item)| self.found_in(key) || self.found_in_json(item)),
            _ => false,
        }
    }

    fn found_in(&self, text: &str) -> bool {
        self.forms.iter().any(|form| text.contains(form.as_str()))
    }
}

impl fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubber")
            .field("forms", &self.forms.len())
            .finish()
    }
}

/// Exact; JSON-escaped; base64 standard and URL-safe, padded and not; percent-encoded
/// the RFC 3986, `encodeURIComponent`, and form (`+` for space) ways, with upper and
/// lower hex.
fn forms(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let quoted = Value::from(value).to_string();
    let mut out = vec![
        value.to_owned(),
        quoted[1..quoted.len() - 1].to_owned(),
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
    ];
    for (keep, plus) in [("-._~", false), ("-._~!'()*", false), ("-._*", true)] {
        for upper in [true, false] {
            out.push(percent_encode(bytes, keep, plus, upper));
        }
    }
    out
}

/// Every byte but ASCII alphanumerics and `keep` as `%XX`; with `plus`, space as `+`.
fn percent_encode(bytes: &[u8], keep: &str, plus: bool, upper: bool) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || keep.as_bytes().contains(&b) {
            out.push(char::from(b));
        } else if plus && b == b' ' {
            out.push('+');
        } else if upper {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    // "p@ss word/1" in base64 is "cEBzcyB3b3JkLzE=", percent-encoded "p%40ss%20word%2F1".
    const SECRET: &str = "p@ss word/1";

    #[test]
    fn scrub_str_redacts_exact_base64_and_url_forms() {
        let scrubber = Scrubber::new([SECRET]);

        let got = scrubber.scrub_str(
            "a=p@ss word/1 b=cEBzcyB3b3JkLzE= c=cEBzcyB3b3JkLzE d=p%40ss%20word%2F1 e=p%40ss+word%2f1",
        );

        assert_eq!(
            got,
            "a=[REDACTED] b=[REDACTED] c=[REDACTED] d=[REDACTED] e=[REDACTED]"
        );
    }

    #[test]
    fn scrub_json_redacts_keys_and_nested_strings() {
        let scrubber = Scrubber::new([SECRET]);

        let got = scrubber.scrub_json(&json!({"p@ss word/1": ["x cEBzcyB3b3JkLzE=", 1]}));

        assert_eq!(got, json!({"[REDACTED]": ["x [REDACTED]", 1]}));
    }

    #[test]
    fn scrub_str_redacts_the_json_escaped_form() {
        let scrubber = Scrubber::new([r#"a"b\c"#]);

        let got = scrubber.scrub_str(r#"{"t":"a\"b\\c"}"#);

        assert_eq!(got, r#"{"t":"[REDACTED]"}"#);
    }

    #[test]
    fn short_values_are_not_scrubbed() {
        let scrubber = Scrubber::new(["abc"]);

        assert_eq!(scrubber.scrub_str("abc abcd"), "abc abcd");
    }

    #[test]
    fn found_in_json_sees_an_encoded_form() {
        let scrubber = Scrubber::new([SECRET]);

        assert_eq!(
            (
                scrubber.found_in_json(&json!({"q": ["p%40ss%20word%2F1"]})),
                scrubber.found_in_json(&json!({"q": "nothing"}))
            ),
            (true, false)
        );
    }
}
