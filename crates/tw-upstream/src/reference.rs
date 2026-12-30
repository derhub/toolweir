//! `${secret:<name>}` in a value of `servers.toml`: the vault's value of that name takes its
//! place when a connection is made.

use std::collections::BTreeSet;

use tw_model::SecretName;
use tw_secrets::{Resolved, SecretValue, Vault};

const OPEN: &str = "${secret:";

/// Whether `text` holds a reference, or the start of one.
pub(crate) fn is_in(text: &str) -> bool {
    text.contains(OPEN)
}

enum Piece<'a> {
    Text(&'a str),
    Secret(SecretName),
}

/// `text` cut at its references. The error does not quote `text`.
fn pieces(text: &str) -> Result<Vec<Piece<'_>>, String> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(OPEN) {
        let named = after.split_once('}').and_then(|(name, after)| {
            let name = SecretName::parse(name).ok()?;
            Some((name, after))
        });
        let Some((name, after)) = named else {
            return Err("a secret is referred to as ${secret:<name>}".to_owned());
        };
        pieces.extend([Piece::Text(before), Piece::Secret(name)]);
        rest = after;
    }
    pieces.push(Piece::Text(rest));
    Ok(pieces)
}

/// The secrets `text` refers to.
pub(crate) fn names(text: &str) -> Result<BTreeSet<SecretName>, String> {
    let pieces = pieces(text)?.into_iter();
    Ok(pieces
        .filter_map(|piece| match piece {
            Piece::Secret(name) => Some(name),
            Piece::Text(_) => None,
        })
        .collect())
}

/// What the references of one server stood for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Filled {
    pub(crate) values: Vec<SecretValue>,
    /// Whether a proxy replaces part of what is sent, so the values are not all of it.
    pub(crate) has_placeholder: bool,
}

impl Filled {
    /// `text` with each value in place of its reference, as `encode` writes it.
    pub(crate) fn fill(
        &mut self,
        text: &str,
        vault: &Vault,
        encode: fn(&str) -> String,
    ) -> Result<String, String> {
        let mut filled = String::with_capacity(text.len());
        for piece in pieces(text)? {
            let name = match piece {
                Piece::Text(text) => {
                    filled.push_str(text);
                    continue;
                }
                Piece::Secret(name) => name,
            };
            match vault.resolve(&name).map_err(|err| err.to_string())? {
                Resolved::Value(value) => {
                    filled.push_str(&encode(value.expose()));
                    self.values.push(value);
                }
                Resolved::Placeholder(text) => {
                    filled.push_str(&encode(&text));
                    self.has_placeholder = true;
                }
            }
        }
        Ok(filled)
    }
}

/// `text` with the `known` values in place of its references, as `encode` writes them. `None`
/// when it refers to any other secret.
pub(crate) fn fill_known(
    text: &str,
    known: &[(SecretName, SecretValue)],
    encode: fn(&str) -> String,
) -> Option<String> {
    // Parsing refused every malformed reference.
    let pieces = pieces(text).ok()?.into_iter();
    pieces
        .map(|piece| match piece {
            Piece::Text(text) => Some(text.to_owned()),
            Piece::Secret(name) => {
                let (_, value) = known.iter().find(|(known, _)| *known == name)?;
                Some(encode(value.expose()))
            }
        })
        .collect()
}

/// `value` as a value in the query of a URL. A space is `%20`, which every server reads as one.
pub(crate) fn query_encoded(value: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    encoded.replace('+', "%20")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn references_are_found_and_malformed_ones_refused() {
        let found = |text| {
            names(text).map(|names| {
                let names = names.iter().map(SecretName::to_string);
                names.collect::<Vec<_>>()
            })
        };
        let malformed = Err("a secret is referred to as ${secret:<name>}".to_owned());

        assert_eq!(
            [
                "Bearer ${secret:b_key}${secret:a}",
                "${HOME} $secret:a",
                "${secret:Key}",
                "${secret:}",
                "x ${secret:a",
            ]
            .map(found),
            [
                Ok(vec!["a".to_owned(), "b_key".to_owned()]),
                Ok(vec![]),
                malformed.clone(),
                malformed.clone(),
                malformed,
            ]
        );
    }

    #[test]
    fn a_query_value_cannot_add_a_parameter() {
        assert_eq!(query_encoded("a b+c&d=e#%"), "a%20b%2Bc%26d%3De%23%25");
    }
}
