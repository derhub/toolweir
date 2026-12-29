//! Secret handles inside call arguments. A handle is the object `{"$secret": "<name>"}`;
//! it stands in for the secret's value in the log and in every digest, and the gateway
//! replaces it with the value only for the send.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use thiserror::Error;

use crate::ids::{IdentifierError, SecretName};

/// The one member of a handle object.
pub const HANDLE_KEY: &str = "$secret";

/// Environment variable with the bearer token `toolweir mcp --http` asks clients for.
pub const HTTP_TOKEN_ENV: &str = "TW_HTTP_TOKEN";
/// The variables a shell of the user may hold a bearer token of a toolweir HTTP server in. Every
/// child process is started without them: whoever holds one can run tools as the user.
pub const HTTP_TOKEN_ENVS: [&str; 2] = [HTTP_TOKEN_ENV, "TOOLWEIR_HTTP_TOKEN"];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HandleError {
    /// The object is not echoed: its other members may hold anything.
    #[error("an object holding {HANDLE_KEY:?} must hold nothing else and name a secret")]
    Malformed,
    #[error(transparent)]
    Name(#[from] IdentifierError),
}

/// Every secret name the handles in `value` refer to.
pub fn secret_handles(value: &Value) -> Result<BTreeSet<SecretName>, HandleError> {
    let mut names = BTreeSet::new();
    map_handles(value, &mut |name| {
        names.insert(name.clone());
        Ok::<_, HandleError>(Value::Null)
    })?;
    Ok(names)
}

/// `value` with each handle replaced by `bind(name)`. An object that holds
/// [`HANDLE_KEY`] next to other members, or a non-string name, is refused, so a handle
/// can never be passed through unbound.
pub fn map_handles<E: From<HandleError>>(
    value: &Value,
    bind: &mut impl FnMut(&SecretName) -> Result<Value, E>,
) -> Result<Value, E> {
    match value {
        Value::Object(members) if members.contains_key(HANDLE_KEY) => {
            let name = handle_name(members)?;
            bind(&name)
        }
        Value::Object(members) => {
            let mut mapped = Map::with_capacity(members.len());
            for (key, item) in members {
                mapped.insert(key.clone(), map_handles(item, bind)?);
            }
            Ok(Value::Object(mapped))
        }
        Value::Array(items) => items.iter().map(|item| map_handles(item, bind)).collect(),
        other => Ok(other.clone()),
    }
}

fn handle_name(members: &Map<String, Value>) -> Result<SecretName, HandleError> {
    if members.len() != 1 {
        return Err(HandleError::Malformed);
    }
    let Some(Value::String(name)) = members.get(HANDLE_KEY) else {
        return Err(HandleError::Malformed);
    };
    Ok(SecretName::parse(name)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn secret_handles_finds_nested_names() {
        let args = json!({"a": {"$secret": "github"}, "b": [{"$secret": "npm"}, "x"]});

        let names = secret_handles(&args).unwrap();

        assert_eq!(
            names,
            BTreeSet::from([
                SecretName::parse("github").unwrap(),
                SecretName::parse("npm").unwrap()
            ])
        );
    }

    #[test]
    fn handle_with_extra_member_is_refused() {
        let args = json!({"a": {"$secret": "github", "other": 1}});

        let err = secret_handles(&args).unwrap_err();

        assert_eq!(
            err.to_string(),
            r#"an object holding "$secret" must hold nothing else and name a secret"#
        );
    }

    #[test]
    fn map_handles_replaces_only_handles() {
        let args = json!({"token": {"$secret": "github"}, "n": 1});

        let bound = map_handles(&args, &mut |name| {
            Ok::<_, HandleError>(Value::from(format!("value-of-{name}")))
        })
        .unwrap();

        assert_eq!(bound, json!({"token": "value-of-github", "n": 1}));
    }
}
