//! JSON numbers beyond what a double holds exactly. JavaScript has no other number, and an
//! integer that fits no 64 bits is read as one.

use serde_json::{Number, Value};

/// The largest integer a double tells apart from its neighbours.
pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The first number in `value` that may have been rounded when it was read: a double so large
/// that it may stand for an integer next to it.
pub fn rounded_number(value: &Value) -> Option<&Number> {
    find(value, |number| number.is_f64() && is_beyond_safe(number))
}

/// The first number in `value` that is beyond the safe integers of JavaScript, so a script may
/// have rounded it.
pub fn unsafe_number(value: &Value) -> Option<&Number> {
    find(value, is_beyond_safe)
}

/// `value` as a script gets it: an integer that JavaScript would round is the string of its
/// digits.
pub fn large_integers_as_strings(value: Value) -> Value {
    match value {
        Value::Number(number) if !number.is_f64() && is_beyond_safe(&number) => {
            Value::String(number.to_string())
        }
        Value::Array(items) => items.into_iter().map(large_integers_as_strings).collect(),
        Value::Object(members) => members
            .into_iter()
            .map(|(name, item)| (name, large_integers_as_strings(item)))
            .collect(),
        other => other,
    }
}

fn is_beyond_safe(number: &Number) -> bool {
    match (number.as_u64(), number.as_i64()) {
        (Some(number), _) => number > MAX_SAFE_INTEGER,
        (None, Some(number)) => number.unsigned_abs() > MAX_SAFE_INTEGER,
        (None, None) => number
            .as_f64()
            .is_some_and(|number| number.abs() > MAX_SAFE_INTEGER as f64),
    }
}

fn find(value: &Value, is_found: fn(&Number) -> bool) -> Option<&Number> {
    match value {
        Value::Number(number) => is_found(number).then_some(number),
        Value::Array(items) => items.iter().find_map(|item| find(item, is_found)),
        Value::Object(members) => members.values().find_map(|item| find(item, is_found)),
        Value::Null | Value::Bool(_) | Value::String(_) => None,
    }
}
