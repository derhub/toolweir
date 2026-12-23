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

    /// `input` with every span that holds a form redacted. Forms are matched in the
    /// text as written and in its JSON-unescaped view (`\/`, `\"`, `\uXXXX` and
    /// surrogate pairs decoded), so JSON text a tool returned inside a string cannot hide
    /// a value behind escapes.
    pub fn scrub_str(&self, input: &str) -> String {
        let spans = self.matched_spans(input);
        if spans.is_empty() {
            return input.to_owned();
        }
        let mut out = String::with_capacity(input.len());
        let mut at = 0;
        for (start, end) in spans {
            out.push_str(&input[at..start]);
            out.push_str(REDACTED);
            at = end;
        }
        out.push_str(&input[at..]);
        out
    }

    /// Byte ranges of `input` covering every form found in it as written or in its
    /// unescaped view, sorted and merged. A secret that itself holds a backslash
    /// sequence is found as written; one hidden behind escapes, in the view.
    fn matched_spans(&self, input: &str) -> Vec<(usize, usize)> {
        if self.forms.is_empty() {
            return Vec::new();
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for form in &self.forms {
            spans.extend(
                input
                    .match_indices(form.as_str())
                    .map(|(found, _)| (found, found + form.len())),
            );
        }
        let Some(views) = unescaped_views(input) else {
            // Escapes remain past the decode limit: the value could hide anywhere.
            return vec![(0, input.len())];
        };
        for (level, view) in views.iter().enumerate() {
            for form in &self.forms {
                for (found, _) in view.text.match_indices(form.as_str()) {
                    spans.push(origin_span(&views[..=level], found, found + form.len()));
                }
            }
        }
        spans.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    /// `value` with every string and object key scrubbed.
    pub fn scrub_json(&self, value: &Value) -> Value {
        if self.forms.is_empty() {
            return value.clone();
        }
        match value {
            Value::String(s) => Value::String(self.scrub_str(s)),
            // A numeric secret printed as a JSON number becomes a redacted string.
            Value::Number(n) if self.found_in(&n.to_string()) => {
                Value::String(self.scrub_str(&n.to_string()))
            }
            Value::Array(items) => Value::Array(items.iter().map(|v| self.scrub_json(v)).collect()),
            Value::Object(members) => {
                let mut scrubbed = Map::with_capacity(members.len());
                for (key, item) in members {
                    // Two keys that redact alike must both survive.
                    let base = self.scrub_str(key);
                    let mut key = base.clone();
                    let mut n = 2;
                    while scrubbed.contains_key(&key) {
                        key = format!("{base}#{n}");
                        n += 1;
                    }
                    scrubbed.insert(key, self.scrub_json(item));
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
            Value::Number(n) => self.found_in(&n.to_string()),
            Value::Array(items) => items.iter().any(|v| self.found_in_json(v)),
            Value::Object(members) => members
                .iter()
                .any(|(key, item)| self.found_in(key) || self.found_in_json(item)),
            _ => false,
        }
    }

    fn found_in(&self, text: &str) -> bool {
        !self.matched_spans(text).is_empty()
    }
}

/// `input` with JSON string escapes decoded, and where each part of the decoded text
/// came from. Anything that is not a valid escape stays as written.
struct View {
    text: String,
    /// Sorted by view offset: `(view offset, input offset, input length, escaped)`. A
    /// run of unescaped text is one segment mapped byte for byte; each escape is one
    /// segment of its own.
    segments: Vec<(usize, usize, usize, bool)>,
}

impl View {
    /// The `input` range that byte `at` of `text` came from.
    fn origin_at(&self, at: usize) -> (usize, usize) {
        let index = self.segments.partition_point(|(view, ..)| *view <= at) - 1;
        let (view, input, len, escaped) = self.segments[index];
        if escaped {
            (input, input + len)
        } else {
            let byte = input + (at - view);
            (byte, byte + 1)
        }
    }
}

/// How many levels of JSON string escaping are decoded: JSON text inside a JSON string
/// inside a JSON string, and one more.
const DECODE_DEPTH: usize = 4;

/// The successive decodings of `input`, each from the one before, stopping at the first
/// that decodes nothing; empty for text without escapes. `None` when escapes remain
/// after [`DECODE_DEPTH`] levels.
fn unescaped_views(input: &str) -> Option<Vec<View>> {
    let mut views: Vec<View> = Vec::new();
    loop {
        let text = views.last().map_or(input, |view| view.text.as_str());
        let Some(view) = unescaped_view(text) else {
            return Some(views);
        };
        if views.len() == DECODE_DEPTH {
            return None;
        }
        views.push(view);
    }
}

/// The `input` range that bytes `start..end` of the last of `views` came from, mapped
/// back through every level.
fn origin_span(views: &[View], start: usize, end: usize) -> (usize, usize) {
    views.iter().rev().fold((start, end), |(start, end), view| {
        (view.origin_at(start).0, view.origin_at(end - 1).1)
    })
}

/// `None` when `input` holds no decodable escape, so the common string costs nothing
/// and decoding stops once a level changes nothing.
fn unescaped_view(input: &str) -> Option<View> {
    if !input.contains('\\') {
        return None;
    }
    let mut view = View {
        text: String::with_capacity(input.len()),
        segments: Vec::new(),
    };
    let mut at = 0;
    while at < input.len() {
        let run = input[at..].find('\\').map_or(input.len(), |i| at + i);
        if run > at {
            view.segments.push((view.text.len(), at, run - at, false));
            view.text.push_str(&input[at..run]);
            at = run;
            continue;
        }
        let (c, len) = decode_at(input, at);
        view.segments.push((view.text.len(), at, len, len > 1));
        view.text.push(c);
        at += len;
    }
    view.segments
        .iter()
        .any(|(.., escaped)| *escaped)
        .then_some(view)
}

/// The char starting at byte `at` and the bytes it spans: a JSON escape decoded, or
/// the char itself.
fn decode_at(input: &str, at: usize) -> (char, usize) {
    let rest = &input[at..];
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return ('\0', 1);
    };
    let literal = (first, first.len_utf8());
    if first != '\\' {
        return literal;
    }
    let simple = match rest.as_bytes().get(1) {
        Some(b'"') => Some('"'),
        Some(b'\\') => Some('\\'),
        Some(b'/') => Some('/'),
        Some(b'b') => Some('\u{8}'),
        Some(b'f') => Some('\u{c}'),
        Some(b'n') => Some('\n'),
        Some(b'r') => Some('\r'),
        Some(b't') => Some('\t'),
        _ => None,
    };
    if let Some(c) = simple {
        return (c, 2);
    }
    let Some(high) = rest
        .get(1..2)
        .filter(|u| *u == "u")
        .and_then(|_| hex4(rest, 2))
    else {
        return literal;
    };
    if (0xD800..0xDC00).contains(&high) {
        let low = rest
            .get(6..8)
            .filter(|s| *s == "\\u")
            .and_then(|_| hex4(rest, 8))
            .filter(|low| (0xDC00..0xE000).contains(low));
        if let Some(low) = low {
            let code = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
            if let Some(c) = char::from_u32(code) {
                return (c, 12);
            }
        }
        return literal;
    }
    char::from_u32(high).map_or(literal, |c| (c, 6))
}

/// The four hex digits at `rest[at..]`.
fn hex4(rest: &str, at: usize) -> Option<u32> {
    let digits = rest.get(at..at + 4)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

impl fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubber")
            .field("forms", &self.forms.len())
            .finish()
    }
}

/// Exact; base64 standard and URL-safe, padded and not; percent-encoded
/// the RFC 3986, `encodeURIComponent`, and form (`+` for space) ways, with upper and
/// lower hex.
fn forms(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let mut out = vec![
        value.to_owned(),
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
    fn scrub_str_redacts_unicode_and_slash_escaped_forms() {
        let scrubber = Scrubber::new(["p@ss/w\u{1F600}rd"]);

        let got =
            scrubber.scrub_str(r#"a=p\u0040ss\/w\ud83d\ude00rd b=\u0070@ss/w\uD83D\uDE00rd c=ok"#);

        assert_eq!(got, "a=[REDACTED] b=[REDACTED] c=ok");
    }

    #[test]
    fn numeric_secret_is_scrubbed_and_found_in_numbers() {
        let scrubber = Scrubber::new(["48151623"]);
        let value = json!({"pin": 48151623, "n": 1});

        assert_eq!(
            (scrubber.scrub_json(&value), scrubber.found_in_json(&value)),
            (json!({"pin": "[REDACTED]", "n": 1}), true)
        );
    }

    #[test]
    fn secrets_holding_backslashes_and_quotes_are_found_as_written_and_escaped() {
        // (secret, text holding it, expected)
        let cases = [
            (r"pa\nss", r"x pa\nss y", "x [REDACTED] y"),
            (r"pa\nss", r"x pa\\nss y", "x [REDACTED] y"),
            (r#"q"uo\te"#, r#"x q"uo\te y"#, "x [REDACTED] y"),
            (r#"q"uo\te"#, r#"x q\"uo\\te y"#, "x [REDACTED] y"),
            (r"\u0041bcd", r"x \u0041bcd y", "x [REDACTED] y"),
            (r"c:\dir\", r"x c:\dir\ y", "x [REDACTED] y"),
        ];

        let got: Vec<(String, bool)> = cases
            .iter()
            .map(|(secret, text, _)| {
                let scrubber = Scrubber::new([*secret]);
                (scrubber.scrub_str(text), scrubber.found_in(text))
            })
            .collect();

        let want: Vec<(String, bool)> = cases
            .iter()
            .map(|(_, _, expected)| ((*expected).to_owned(), true))
            .collect();
        assert_eq!(got, want);
    }

    /// `text` as the body of a JSON string, the way a tool nests JSON in a string.
    fn escape(text: &str) -> String {
        let quoted = Value::from(text).to_string();
        quoted[1..quoted.len() - 1].to_owned()
    }

    /// `{"t":"<inner>"}` two levels deep and `{"text":"<that>"}` three levels deep.
    fn nested(inner: &str) -> (String, String) {
        let two = escape(&format!(r#"{{"t":"{inner}"}}"#));
        let three = escape(&format!(r#"{{"text":"{two}"}}"#));
        (two, three)
    }

    #[test]
    fn secrets_nested_two_and_three_levels_deep_are_redacted() {
        let secrets = [r#"q"u\o"#, "line\nbreak", "caf\u{e9}-\u{1F600}"];
        let got: Vec<(String, String)> = secrets
            .iter()
            .map(|secret| {
                let scrubber = Scrubber::new([*secret]);
                // The innermost level spells every non-ASCII char as \uXXXX units.
                let inner: String = secret
                    .chars()
                    .map(|c| match c {
                        c if c.is_ascii() => escape(&c.to_string()),
                        c => c
                            .encode_utf16(&mut [0u16; 2])
                            .iter()
                            .map(|u| format!("\\u{u:04X}"))
                            .collect(),
                    })
                    .collect();
                let (two, three) = nested(&inner);
                (scrubber.scrub_str(&two), scrubber.scrub_str(&three))
            })
            .collect();

        let redacted = nested(REDACTED);
        assert_eq!(got, vec![redacted; 3]);
    }

    #[test]
    fn escapes_past_the_decode_limit_redact_the_whole_string() {
        let scrubber = Scrubber::new(["needle-1"]);
        // Five levels of escaping around a newline; four are decoded.
        let five = format!("x {}n y", "\\".repeat(31));

        assert_eq!(scrubber.scrub_str(&five), REDACTED);
    }

    #[test]
    fn backslash_heavy_text_is_not_redacted_wholesale() {
        let scrubber = Scrubber::new(["needle-1"]);
        let texts = [
            r"C:\Users\new\table\file.txt",
            r"^\d+\.\w*(\s|\\)$",
            r"\\server\share\needle-1",
        ];

        let got: Vec<String> = texts.iter().map(|t| scrubber.scrub_str(t)).collect();

        assert_eq!(
            got,
            vec![
                texts[0].to_owned(),
                texts[1].to_owned(),
                r"\\server\share\[REDACTED]".to_owned()
            ]
        );
    }

    #[test]
    fn empty_scrubber_leaves_over_limit_text_alone() {
        let five = format!("x {}n y", "\\".repeat(31));

        assert_eq!(Scrubber::default().scrub_str(&five), five);
    }

    #[test]
    fn keys_redacting_alike_keep_both_members() {
        let scrubber = Scrubber::new(["alpha-secret", "beta-secret"]);

        let got = scrubber.scrub_json(&json!({"alpha-secret": 1, "beta-secret": 2}));

        assert_eq!(got, json!({"[REDACTED]": 1, "[REDACTED]#2": 2}));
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
