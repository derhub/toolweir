//! Step, effect, and content keys, the argument digest, and RFC 8785 canonical JSON.
//!
//! The JSON shapes hashed here are written out by hand, not derived from serde, so a
//! serde attribute change can never move an existing key.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

use crate::ids::{LineageId, StepLabel, Target};
use crate::numbers::MAX_SAFE_INTEGER;

type HmacSha256 = Hmac<Sha256>;

/// A 32-byte value printed as `prefix` plus lowercase hex.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{kind} {value:?} must be {prefix:?} followed by 64 lowercase hex digits")]
pub struct HashParseError {
    kind: &'static str,
    prefix: &'static str,
    value: String,
}

macro_rules! bytes32 {
    ($(#[$meta:meta])* $name:ident, $kind:literal, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name([u8; 32]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($prefix)?;
                f.write_str(&to_hex(&self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl FromStr for $name {
            type Err = HashParseError;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                raw.strip_prefix($prefix)
                    .and_then(from_hex)
                    .map(Self)
                    .ok_or_else(|| HashParseError {
                        kind: $kind,
                        prefix: $prefix,
                        value: raw.to_owned(),
                    })
            }
        }

        impl TryFrom<String> for $name {
            type Error = HashParseError;

            fn try_from(raw: String) -> Result<Self, Self::Error> {
                raw.parse()
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.to_string()
            }
        }
    };
}

bytes32!(
    /// Keyed digest of a call's arguments; equal arguments digest equally across runs.
    ArgsDigest,
    "args digest",
    ""
);
bytes32!(
    /// `H(lineage, step, attempt)`: the ledger's duplicate guard within one lineage.
    EffectKey,
    "effect key",
    ""
);
bytes32!(
    /// `H(target, args digest)`: lineage-independent, for cross-run duplicate checks.
    ContentKey,
    "content key",
    ""
);
bytes32!(
    /// Keyed digest of the server a request went to and the arguments it carried.
    SendDigest,
    "send digest",
    ""
);
bytes32!(
    /// SHA-256 of a tool's description and input schema; policy entries pin it.
    SchemaHash,
    "schema hash",
    "sha256:"
);
bytes32!(
    /// SHA-256 of a script's source text.
    ScriptHash,
    "script hash",
    "sha256:"
);
bytes32!(
    /// SHA-256 of a review record as stored: the script's hash, what it is granted, and the
    /// reviews of the scripts it runs.
    ReviewHash,
    "review hash",
    "sha256:"
);
bytes32!(
    /// SHA-256 of a guest module's bytes.
    ModuleHash,
    "module hash",
    "sha256:"
);
bytes32!(
    /// SHA-256 of the policy file bytes a run started under.
    PolicyHash,
    "policy hash",
    "sha256:"
);
bytes32!(
    /// Seed of a run's PRNG.
    Seed,
    "seed",
    ""
);

impl SchemaHash {
    /// Recorded for a tool whose server could not be listed, and for resources and
    /// prompts, which have no schema. No SHA-256 output is known
    /// to equal it, so no policy pin matches and the call stays unclassified.
    pub const UNLISTED: Self = Self([0; 32]);

    /// Hash of `{"description": d, "inputSchema": s}` in canonical JSON; a change to
    /// either is a changed tool.
    pub fn of_tool(description: Option<&str>, input_schema: &Value) -> Self {
        let mut object = Map::new();
        let description = description.map_or(Value::Null, |d| Value::String(d.to_owned()));
        object.insert("description".to_owned(), description);
        object.insert("inputSchema".to_owned(), input_schema.clone());
        Self(sha256(canonical_json(&Value::Object(object)).as_bytes()))
    }
}

impl ScriptHash {
    pub fn of(source: &[u8]) -> Self {
        Self(sha256(source))
    }
}

impl ReviewHash {
    pub fn of(record: &[u8]) -> Self {
        Self(sha256(record))
    }
}

impl Seed {
    /// The seed of the script that the `position`-th request of a run with this seed starts.
    pub fn nested(&self, position: u32) -> Self {
        let mut input = self.0.to_vec();
        input.extend(position.to_be_bytes());
        Self(sha256(&input))
    }
}

impl ModuleHash {
    pub fn of(module: &[u8]) -> Self {
        Self(sha256(module))
    }
}

impl PolicyHash {
    pub fn of(file: &[u8]) -> Self {
        Self(sha256(file))
    }
}

/// HMAC key for every keyed digest. Supplied by the caller from the keychain vault.
#[derive(Clone)]
pub struct DigestKey([u8; 32]);

impl DigestKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn mac(&self, domain: &str, data: &[u8]) -> [u8; 32] {
        // HMAC zero-pads a key shorter than the 64-byte block, so this equals HMAC
        // keyed with the 32 bytes alone, through the infallible constructor.
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&self.0);
        let mut mac = HmacSha256::new(&block.into());
        mac.update(domain.as_bytes());
        mac.update(&[0]);
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    /// A value that identifies this key without revealing it; a store records it to
    /// refuse a different key later.
    pub fn check(&self) -> [u8; 32] {
        self.mac("tw.key_check.digest", b"")
    }
}

impl Drop for DigestKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for DigestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DigestKey(..)")
    }
}

/// Key that wraps every run's data key. Supplied by the caller from the OS keychain;
/// the store never writes it.
#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A value that identifies this key without revealing it; see [`DigestKey::check`].
    pub fn check(&self) -> [u8; 32] {
        DigestKey(self.0).mac("tw.key_check.master", b"")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl ArgsDigest {
    pub fn compute(key: &DigestKey, args: &Value) -> Self {
        Self(key.mac("tw.args", exact_json(args).as_bytes()))
    }
}

impl EffectKey {
    /// `attempt` starts at 0 and changes only by an explicit rerun or `NotDone` resolution.
    pub fn derive(key: &DigestKey, lineage: &LineageId, step: &StepKey, attempt: u32) -> Self {
        let mut object = Map::new();
        object.insert("attempt".to_owned(), Value::from(attempt));
        object.insert("lineage".to_owned(), Value::from(lineage.as_str()));
        object.insert("step".to_owned(), step.hash_json());
        Self(key.mac(
            "tw.effect",
            canonical_json(&Value::Object(object)).as_bytes(),
        ))
    }
}

impl ContentKey {
    pub fn derive(key: &DigestKey, target: &Target, args: &ArgsDigest) -> Self {
        let mut object = Map::new();
        object.insert("args".to_owned(), Value::String(args.to_string()));
        object.insert("target".to_owned(), target_json(target));
        Self(key.mac(
            "tw.content",
            canonical_json(&Value::Object(object)).as_bytes(),
        ))
    }
}

impl SendDigest {
    /// `server` is whatever selects the upstream account, `args` the arguments with every
    /// secret bound. Both may hold secrets; the key is what keeps the digest from
    /// revealing them.
    pub fn compute(key: &DigestKey, server: &Value, args: &Map<String, Value>) -> Self {
        let mut object = Map::new();
        object.insert("args".to_owned(), Value::Object(args.clone()));
        object.insert("server".to_owned(), server.clone());
        Self(key.mac("tw.send", exact_json(&Value::Object(object)).as_bytes()))
    }
}

/// The idempotency key an upstream dedups on: the first 160 bits of the effect key in
/// base32, so every send of one effect carries the same one and it reveals nothing of the
/// arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UpstreamKey(String);

impl UpstreamKey {
    pub fn derive(effect: &EffectKey) -> Self {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut key = String::with_capacity(32);
        for group in effect.as_bytes()[..20].as_chunks::<5>().0 {
            let bits = group
                .iter()
                .fold(0u64, |bits, byte| bits << 8 | u64::from(*byte));
            for shift in (0..40).step_by(5).rev() {
                key.push(char::from(ALPHABET[(bits >> shift & 31) as usize]));
            }
        }
        Self(key)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Identity of a call within a run's script, stable across insertions and reorders.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKey {
    Labeled {
        target: Target,
        label: StepLabel,
    },
    /// The `nth` (from 0) unlabeled issue of identical `(target, args)` in issue order.
    Derived {
        target: Target,
        args: ArgsDigest,
        nth: u32,
    },
    /// The compensator of the write `of`. Its effect key does not depend on `target`, so
    /// every try to reverse one write is an attempt of the same step.
    Compensation {
        target: Target,
        of: EffectKey,
    },
}

impl StepKey {
    pub fn target(&self) -> &Target {
        match self {
            Self::Labeled { target, .. }
            | Self::Derived { target, .. }
            | Self::Compensation { target, .. } => target,
        }
    }

    fn hash_json(&self) -> Value {
        let mut inner = Map::new();
        let tag = match self {
            Self::Labeled { target, label } => {
                inner.insert("label".to_owned(), Value::from(label.as_str()));
                inner.insert("target".to_owned(), target_json(target));
                "labeled"
            }
            Self::Derived { target, args, nth } => {
                inner.insert("args".to_owned(), Value::String(args.to_string()));
                inner.insert("nth".to_owned(), Value::from(*nth));
                inner.insert("target".to_owned(), target_json(target));
                "derived"
            }
            Self::Compensation { of, .. } => {
                inner.insert("of".to_owned(), Value::String(of.to_string()));
                "compensation"
            }
        };
        let mut outer = Map::new();
        outer.insert(tag.to_owned(), Value::Object(inner));
        Value::Object(outer)
    }
}

fn target_json(target: &Target) -> Value {
    let (tag, fields) = match target {
        Target::Tool { server, tool } => (
            "tool",
            [("server", server.as_str()), ("tool", tool.as_str())],
        ),
        Target::Resource { server, uri } => (
            "resource",
            [("server", server.as_str()), ("uri", uri.as_str())],
        ),
        Target::Prompt { server, prompt } => (
            "prompt",
            [("server", server.as_str()), ("prompt", prompt.as_str())],
        ),
        Target::Fs { root, path } => ("fs", [("root", root.as_str()), ("path", path.as_str())]),
    };
    let inner = fields
        .into_iter()
        .map(|(field, name)| (field.to_owned(), Value::from(name)))
        .collect();
    let mut outer = Map::new();
    outer.insert(tag.to_owned(), Value::Object(inner));
    Value::Object(outer)
}

/// Assigns step keys in synchronous issue order for one execution of a script.
///
/// Labeled calls do not advance `nth`, so adding or removing a label never moves
/// another call's derived key.
#[derive(Debug, Default)]
pub struct StepAssigner {
    issued: HashMap<(Target, ArgsDigest), u32>,
}

impl StepAssigner {
    pub fn assign(
        &mut self,
        target: &Target,
        args: ArgsDigest,
        label: Option<StepLabel>,
    ) -> StepKey {
        if let Some(label) = label {
            return StepKey::Labeled {
                target: target.clone(),
                label,
            };
        }
        let count = self.issued.entry((target.clone(), args)).or_insert(0);
        let nth = *count;
        *count += 1;
        StepKey::Derived {
            target: target.clone(),
            args,
            nth,
        }
    }
}

/// RFC 8785 (JCS) serialization: object members sorted by UTF-16 code units, no
/// whitespace, ECMAScript number and string forms. It rounds an integer beyond
/// [`MAX_SAFE_INTEGER`] to a double, so it is neither to be stored nor to be sent.
fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, write_number, &mut out);
    out
}

/// [`canonical_json`] with every digit of an integer. Arguments are compared by the digest of
/// this: were two ids one, the write of the second would be taken for a repeat of the first.
fn exact_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, write_exact_number, &mut out);
    out
}

fn write_value(value: &Value, number: fn(&Number, &mut String), out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => number(n, out),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, number, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (key, item)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(item, number, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < '\u{20}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_exact_number(n: &Number, out: &mut String) {
    if n.is_f64() {
        write_number(n, out);
    } else {
        out.push_str(&n.to_string());
    }
}

/// Integers JavaScript holds exactly print as integers.
fn write_number(n: &Number, out: &mut String) {
    if let Some(u) = n.as_u64().filter(|u| *u <= MAX_SAFE_INTEGER) {
        out.push_str(&u.to_string());
        return;
    }
    if let Some(i) = n.as_i64().filter(|i| i.unsigned_abs() <= MAX_SAFE_INTEGER) {
        out.push_str(&i.to_string());
        return;
    }
    // Without `arbitrary_precision` every serde_json number has an f64 view.
    write_es_double(n.as_f64().unwrap_or(0.0), out);
}

/// ECMAScript `Number::toString` for a finite double (ECMA-262 6.1.6.1.20).
fn write_es_double(f: f64, out: &mut String) {
    if f == 0.0 {
        out.push('0');
        return;
    }
    if f < 0.0 {
        out.push('-');
    }
    // `{:e}` prints the shortest round-trip digits as `d[.ddd]e<exp>`.
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().unwrap_or(0) + 1;
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        let (int, frac) = digits.split_at(n as usize);
        out.push_str(int);
        out.push('.');
        out.push_str(frac);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if n - 1 < 0 { '-' } else { '+' });
        out.push_str(&(n - 1).abs().to_string());
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn to_hex(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

fn from_hex(raw: &str) -> Option<[u8; 32]> {
    let raw = raw.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, [high, low]) in raw.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::ids::{ServerName, ToolName};

    fn tool(server: &str, name: &str) -> Target {
        Target::Tool {
            server: ServerName::parse(server).unwrap(),
            tool: ToolName::parse(name).unwrap(),
        }
    }

    fn key() -> DigestKey {
        DigestKey::from_bytes([7; 32])
    }

    #[test]
    fn canonical_json_and_digest_sorts_members_recursively() {
        let input: Value = serde_json::from_str(r#"{"b":1,"a":[2,{"d":0,"c":1}]}"#).unwrap();
        assert_eq!(canonical_json(&input), r#"{"a":[2,{"c":1,"d":0}],"b":1}"#);
    }

    #[test]
    fn canonical_json_and_digest_ignores_input_key_order() {
        let one: Value = serde_json::from_str(r#"{"b":1,"a":[2,{"d":0,"c":1}]}"#).unwrap();
        let two: Value = serde_json::from_str(r#"{"a":[2,{"c":1,"d":0}],"b":1}"#).unwrap();
        assert_eq!(
            ArgsDigest::compute(&key(), &one),
            ArgsDigest::compute(&key(), &two)
        );
    }

    #[test]
    fn canonical_json_digest_depends_on_key() {
        let args = json!({"a": 1});
        let other = DigestKey::from_bytes([8; 32]);
        assert_ne!(
            ArgsDigest::compute(&key(), &args),
            ArgsDigest::compute(&other, &args)
        );
    }

    #[test]
    fn canonical_json_matches_rfc8785_number_and_string_forms() {
        // Values from RFC 8785 Appendix B and section 3.2.2.2.
        let cases = [
            ("1e21", "1e+21"),
            ("1e20", "100000000000000000000"),
            ("0.000001", "0.000001"),
            ("1e-7", "1e-7"),
            ("-0.0", "0"),
            ("333333333.3333333", "333333333.3333333"),
            ("4.50", "4.5"),
            ("2e-3", "0.002"),
            ("9007199254740993", "9007199254740992"),
            (
                "\"\\u20ac$\\u000f\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\"",
                "\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"",
            ),
        ];
        for (input, expected) in cases {
            let value: Value = serde_json::from_str(input).unwrap();
            assert_eq!(canonical_json(&value), expected, "input {input}");
        }
    }

    #[test]
    fn digests_tell_integers_apart_that_are_one_double() {
        let digests = |id: u64| {
            let args = json!({"to": [{"id": id}]});
            let sent = SendDigest::compute(&key(), &Value::Null, args.as_object().unwrap());
            (ArgsDigest::compute(&key(), &args), sent)
        };

        let (one, next) = (
            digests(9_007_199_254_740_992),
            digests(9_007_199_254_740_993),
        );

        assert_ne!(one.0, next.0);
        assert_ne!(one.1, next.1);
    }

    #[test]
    fn canonical_json_sorts_by_utf16_code_units() {
        // RFC 8785 3.2.3: U+1F600 (surrogate D83D) sorts before U+FB33 in UTF-16 order.
        let value: Value = serde_json::from_str(r#"{"\ufb33":1,"\ud83d\ude00":2}"#).unwrap();
        assert_eq!(canonical_json(&value), "{\"\u{1f600}\":2,\"\u{fb33}\":1}");
    }

    #[test]
    fn derived_nth_counts_identical_calls_only() {
        let (a, b) = (tool("srv", "a"), tool("srv", "b"));
        let x = ArgsDigest::compute(&key(), &json!({"x": 1}));
        let y = ArgsDigest::compute(&key(), &json!({"y": 1}));

        let mut with_b = StepAssigner::default();
        let keys = [
            with_b.assign(&a, x, None),
            with_b.assign(&b, y, None),
            with_b.assign(&a, x, None),
        ];
        let derived = |target: &Target, args, nth| StepKey::Derived {
            target: target.clone(),
            args,
            nth,
        };
        assert_eq!(
            keys,
            [derived(&a, x, 0), derived(&b, y, 0), derived(&a, x, 1)]
        );

        let mut without_b = StepAssigner::default();
        let keys = [without_b.assign(&a, x, None), without_b.assign(&a, x, None)];
        assert_eq!(keys, [derived(&a, x, 0), derived(&a, x, 1)]);
    }

    #[test]
    fn effect_key_changes_with_attempt_only_when_asked() {
        let lineage = LineageId::parse("lin1").unwrap();
        let step = StepKey::Labeled {
            target: tool("srv", "a"),
            label: StepLabel::parse("charge:42").unwrap(),
        };
        let first = EffectKey::derive(&key(), &lineage, &step, 0);
        assert_eq!(first, EffectKey::derive(&key(), &lineage, &step, 0));
        assert_ne!(first, EffectKey::derive(&key(), &lineage, &step, 1));
    }

    /// The expected value is Python's HMAC-SHA256 of `tw.send`, a zero byte, and
    /// `{"args":{"n":1},"server":{"command":"pay","env":{"TOKEN":"a"}}}`.
    #[test]
    fn send_digest_is_keyed_over_server_and_arguments() {
        let server = json!({"env": {"TOKEN": "a"}, "command": "pay"});
        let args = json!({"n": 1}).as_object().unwrap().clone();

        let digest = SendDigest::compute(&key(), &server, &args);

        assert_eq!(
            digest.to_string(),
            "40ab982e040556d3de6bf044c61381fe244c7303a31cacf31498aa94086dfe3f"
        );
    }

    #[test]
    fn upstream_key_is_base32_of_the_first_160_bits() {
        let mut effect = [0xff; 32];
        effect[..20].copy_from_slice(&std::array::from_fn::<u8, 20, _>(|i| i as u8));

        let key = UpstreamKey::derive(&EffectKey::from_bytes(effect));

        // `base64.b32encode(bytes(range(20)))` in Python.
        assert_eq!(key.as_str(), "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT");
    }

    #[test]
    fn keys_round_trip_through_display() {
        let hash = SchemaHash::of_tool(Some("d"), &json!({"type": "object"}));
        assert_eq!(hash.to_string().parse::<SchemaHash>(), Ok(hash));
        assert!("sha256:XYZ".parse::<SchemaHash>().is_err());
    }
}
