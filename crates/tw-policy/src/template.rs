//! JSON Pointers of policy entries applied to a call: where its upstream key goes, the
//! arguments of its probe and of its compensator, and what the probe found.

use serde_json::{Map, Value};
use tw_model::{HANDLE_KEY, secret_handles};

use crate::file::{Probe, UpstreamKeySlot};

const UPSTREAM_KEY: &str = "$upstream_key";
const REFERENCES: [&str; 3] = ["$args", "$result", UPSTREAM_KEY];

impl UpstreamKeySlot {
    /// Adds `key` to `args` at the slot. False, with `args` unchanged, when the slot is
    /// already filled or its parent is no object of `args`.
    pub fn fill(&self, args: &mut Map<String, Value>, key: &str) -> bool {
        let Some((parent, member)) = self.arg.rsplit_once('/') else {
            return false;
        };
        let member = member.replace("~1", "/").replace("~0", "~");
        let mut root = Value::Object(std::mem::take(args));
        let filled = match root.pointer_mut(parent) {
            Some(Value::Object(parent)) if !parent.contains_key(&member) => {
                parent.insert(member, Value::from(key));
                true
            }
            _ => false,
        };
        if let Value::Object(root) = root {
            *args = root;
        }
        filled
    }
}

impl Probe {
    /// What `done_if` points at in the probe's structured result, when it shows that the
    /// write was done.
    pub fn found<'a>(&self, result: &'a Value) -> Option<&'a Value> {
        let pointer = self.done_if.strip_prefix("$result")?;
        result.pointer(pointer).filter(|found| !is_empty(found))
    }

    /// Whether the probe asks for the upstream key, which no other write carries.
    pub(crate) fn asks_for_upstream_key(&self) -> bool {
        self.args.values().any(asks_for_upstream_key)
    }
}

/// What a search that matched nothing answers with.
fn is_empty(found: &Value) -> bool {
    match found {
        Value::Null => true,
        Value::Bool(found) => !found,
        Value::Number(count) => count.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(members) => members.is_empty(),
    }
}

fn asks_for_upstream_key(template: &toml::Value) -> bool {
    match template {
        toml::Value::String(text) => text == UPSTREAM_KEY,
        toml::Value::Array(items) => items.iter().any(asks_for_upstream_key),
        toml::Value::Table(members) => members.values().any(asks_for_upstream_key),
        _ => false,
    }
}

/// The first text of `template` holding a reference that [`expand`] would not replace:
/// one inside other text, in a member name, or without a pointer.
pub(crate) fn misplaced_reference(template: &toml::Table) -> Option<&str> {
    template.iter().find_map(|(name, value)| {
        if holds_reference(name) {
            return Some(name.as_str());
        }
        misplaced_in(value)
    })
}

/// The first reference of `template` that would name a secret: whoever made the arguments or
/// the result would then choose which one is sent.
pub(crate) fn secret_reference(template: &toml::Table) -> Option<&str> {
    template
        .iter()
        .find_map(|(name, value)| reference_in_handle(value, name == HANDLE_KEY))
}

fn reference_in_handle(value: &toml::Value, in_handle: bool) -> Option<&str> {
    match value {
        toml::Value::String(text) => (in_handle && holds_reference(text)).then_some(text),
        toml::Value::Array(items) => items
            .iter()
            .find_map(|item| reference_in_handle(item, in_handle)),
        toml::Value::Table(members) => members
            .iter()
            .find_map(|(name, value)| reference_in_handle(value, in_handle || name == HANDLE_KEY)),
        _ => None,
    }
}

fn misplaced_in(value: &toml::Value) -> Option<&str> {
    match value {
        toml::Value::String(text) => {
            let around = text
                .strip_prefix("$args/")
                .or_else(|| text.strip_prefix("$result/"))
                .unwrap_or(text);
            (text != UPSTREAM_KEY && holds_reference(around)).then_some(text)
        }
        toml::Value::Array(items) => items.iter().find_map(misplaced_in),
        toml::Value::Table(members) => misplaced_reference(members),
        _ => None,
    }
}

fn holds_reference(text: &str) -> bool {
    REFERENCES.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let next = text[at + name.len()..].chars().next();
            !next.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    })
}

/// `template` with each `$args/...` string replaced by what it points at in `args`, and
/// each `$upstream_key` by `upstream_key`, and each `$result/...` by what it points at in the
/// structured `result`, which an unknown write does not have. `None` when one of them has no
/// value, or a part of the result reads as a secret handle: an upstream names no secret.
pub fn expand(
    template: &toml::Table,
    args: &Map<String, Value>,
    upstream_key: Option<&str>,
    result: Option<&Value>,
) -> Option<Map<String, Value>> {
    let args = Value::Object(args.clone());
    let template = serde_json::to_value(template).ok()?;
    match expand_value(template, &args, upstream_key, result)? {
        Value::Object(expanded) => Some(expanded),
        _ => None,
    }
}

fn expand_value(
    template: Value,
    args: &Value,
    upstream_key: Option<&str>,
    result: Option<&Value>,
) -> Option<Value> {
    let expand = |value| expand_value(value, args, upstream_key, result);
    Some(match template {
        Value::String(text) if text == UPSTREAM_KEY => Value::from(upstream_key?),
        Value::String(text) if text.starts_with("$args/") => {
            args.pointer(text.strip_prefix("$args")?)?.clone()
        }
        Value::String(text) if text.starts_with("$result/") => {
            let found = result?.pointer(text.strip_prefix("$result")?)?;
            let holds_handle = !secret_handles(found).is_ok_and(|names| names.is_empty());
            return (!holds_handle).then(|| found.clone());
        }
        Value::Array(items) => items.into_iter().map(expand).collect::<Option<_>>()?,
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .map(|(name, value)| Some((name, expand(value)?)))
                .collect::<Option<_>>()?,
        ),
        literal => literal,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn fill_adds_the_key_only_to_a_free_member_of_an_existing_object() {
        let fill = |arg: &str, args: Value| {
            let slot = UpstreamKeySlot {
                arg: arg.to_owned(),
                window_hours: 24,
            };
            let mut args = object(args);
            let filled = slot.fill(&mut args, "K");
            (filled, Value::Object(args))
        };

        assert_eq!(
            fill("/key", json!({"n": 1})),
            (true, json!({"n": 1, "key": "K"}))
        );
        assert_eq!(fill("/a~1b", json!({})), (true, json!({"a/b": "K"})));
        assert_eq!(
            fill("/meta/key", json!({"meta": {}})),
            (true, json!({"meta": {"key": "K"}}))
        );
        for (arg, args) in [
            ("/key", json!({"key": null})),
            ("/meta/key", json!({"n": 1})),
            ("/list/0", json!({"list": []})),
        ] {
            assert_eq!(fill(arg, args.clone()), (false, args), "{arg}");
        }
    }

    #[test]
    fn found_is_neither_absent_nor_empty() {
        let probe = Probe {
            tool: tw_model::ToolName::parse("t").unwrap(),
            args: toml::Table::new(),
            done_if: "$result/items/0".to_owned(),
        };
        let found = |result: Value| probe.found(&result).cloned();

        assert_eq!(found(json!({"items": [{"id": 1}]})), Some(json!({"id": 1})));
        assert_eq!(found(json!({"items": [2]})), Some(json!(2)));
        assert_eq!(found(json!({"items": ["x"]})), Some(json!("x")));
        assert_eq!(found(json!({"items": [true]})), Some(json!(true)));
        for none in [
            json!({"items": []}),
            json!({"items": [null]}),
            json!({"items": [false]}),
            json!({"items": [0]}),
            json!({"items": [0.0]}),
            json!({"items": [""]}),
            json!({"items": [[]]}),
            json!({"items": [{}]}),
        ] {
            assert_eq!(found(none.clone()), None, "{none}");
        }
    }

    #[test]
    fn expand_replaces_references_and_refuses_missing_ones() {
        let args = object(json!({"to": {"id": 7}, "n": 1}));
        let expand = |template: &str, key| {
            expand(&template.parse().unwrap(), &args, key, None).map(Value::Object)
        };

        assert_eq!(
            expand(
                r#"q = "$upstream_key"
                   to = ["$args/to", "literal"]
                   nested = { id = "$args/to/id" }"#,
                Some("K")
            ),
            Some(json!({"q": "K", "to": [{"id": 7}, "literal"], "nested": {"id": 7}}))
        );
        assert_eq!(expand(r#"q = "$upstream_key""#, None), None);
        assert_eq!(expand(r#"q = "$args/missing""#, Some("K")), None);
        assert_eq!(expand(r#"q = "$result/id""#, Some("K")), None);
    }

    #[test]
    fn expand_takes_from_the_result_all_but_secret_handles() {
        let result = json!({"id": 7, "owner": {"$secret": "token"}, "bad": [{"$secret": 1}]});
        let expand = |template: &str| {
            let template = template.parse().unwrap();
            expand(&template, &Map::new(), None, Some(&result)).map(Value::Object)
        };

        assert_eq!(expand(r#"id = "$result/id""#), Some(json!({"id": 7})));
        assert_eq!(expand(r#"id = "$result/gone""#), None);
        assert_eq!(expand(r#"id = "$result/owner""#), None);
        assert_eq!(expand(r#"id = "$result/bad""#), None);
    }
}
