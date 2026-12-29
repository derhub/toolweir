#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use serde_json::{Map, Value, json};
use tw_model::{DigestKey, SecretName};
use tw_secrets::{Keyring, SecretsFile, Vault, VaultError};

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<keyring_core::CredentialStore>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            store: keyring_core::mock::Store::new().unwrap(),
        }
    }

    /// A vault over the shared mock store, as a second process would open it.
    fn vault(&self) -> Vault {
        Vault::new(
            Box::new(Keyring::new(self.store.clone())),
            self.dir.path().join("keys.lock"),
            SecretsFile::default(),
        )
    }
}

fn name(raw: &str) -> SecretName {
    SecretName::parse(raw).unwrap()
}

fn object(value: Value) -> Map<String, Value> {
    let Value::Object(map) = value else { panic!() };
    map
}

#[test]
fn master_key_is_created_once() {
    let fx = Fixture::new();

    let first = fx.vault().master_key("store-a", true).unwrap();
    let second = fx.vault().master_key("store-a", false).unwrap();

    assert_eq!(first.as_bytes(), second.as_bytes());
}

#[test]
fn legacy_digest_key_is_imported_and_its_file_deleted() {
    let fx = Fixture::new();
    let legacy = fx.dir.path().join("digest.key");
    std::fs::write(&legacy, [7u8; 32]).unwrap();
    let expected = tw_model::ArgsDigest::compute(&DigestKey::from_bytes([7; 32]), &json!({}));

    let key = fx
        .vault()
        .digest_key("store-a", &legacy, None, false)
        .unwrap();
    let again = fx
        .vault()
        .digest_key("store-a", &legacy, None, false)
        .unwrap();

    assert_eq!(
        (
            tw_model::ArgsDigest::compute(&key, &json!({})),
            tw_model::ArgsDigest::compute(&again, &json!({})),
            legacy.exists()
        ),
        (expected, expected, false)
    );
}

#[test]
fn bind_replaces_handles_and_returns_values() {
    let fx = Fixture::new();
    let vault = fx.vault();
    vault.set_secret(&name("github"), "ghp-value-1").unwrap();

    let bound = vault
        .bind(&object(json!({"token": {"$secret": "github"}, "n": 1})))
        .unwrap();

    assert_eq!(
        (
            Value::Object(bound.args),
            bound
                .values
                .iter()
                .map(|v| v.expose().to_owned())
                .collect::<Vec<_>>()
        ),
        (
            json!({"token": "ghp-value-1", "n": 1}),
            vec!["ghp-value-1".to_owned()]
        )
    );
}

#[test]
fn bind_of_unset_secret_names_it() {
    let fx = Fixture::new();

    let err = fx
        .vault()
        .bind(&object(json!({"token": {"$secret": "github"}})))
        .err()
        .unwrap();

    assert_eq!(
        err.to_string(),
        "secret github is not set; run toolweir secret set github"
    );
}

#[test]
fn short_secret_is_refused() {
    let fx = Fixture::new();

    let err = fx.vault().set_secret(&name("pin"), "123").unwrap_err();

    assert!(matches!(err, VaultError::TooShort { .. }), "{err}");
}

#[test]
fn varlock_mapping_without_source_is_refused() {
    let err = SecretsFile::parse("[secret.github]\nvarlock = \"GITHUB_TOKEN\"\n").unwrap_err();

    assert_eq!(
        err.to_string(),
        "invalid secrets file: secrets map to varlock but no [varlock] table is set"
    );
}

#[test]
fn stores_keep_their_own_keys() {
    let fx = Fixture::new();

    let a = fx.vault().master_key("store-a", true).unwrap();
    let b = fx.vault().master_key("store-b", true).unwrap();

    assert_ne!(a.as_bytes(), b.as_bytes());
}

#[test]
fn lost_key_of_a_used_store_is_not_recreated() {
    let fx = Fixture::new();

    let err = fx.vault().master_key("store-a", false).err().unwrap();

    assert_eq!(
        err.to_string(),
        "keychain entry master-key:store-a is missing but its store already holds data; restore it, a new key would not match"
    );
}

#[test]
fn legacy_file_differing_from_the_keychain_key_is_kept() {
    let fx = Fixture::new();
    let legacy = fx.dir.path().join("digest.key");
    std::fs::write(&legacy, [1u8; 32]).unwrap();
    fx.vault()
        .digest_key("store-a", &legacy, None, false)
        .unwrap();
    std::fs::write(&legacy, [2u8; 32]).unwrap();

    fx.vault()
        .digest_key("store-a", &legacy, None, false)
        .unwrap();

    assert_eq!(std::fs::read(&legacy).unwrap(), vec![2u8; 32]);
}

#[test]
fn legacy_file_not_matching_the_store_check_is_refused_and_kept() {
    let fx = Fixture::new();
    let legacy = fx.dir.path().join("digest.key");
    std::fs::write(&legacy, [2u8; 32]).unwrap();
    let store_check = DigestKey::from_bytes([1; 32]).check();

    let err = fx
        .vault()
        .digest_key("store-a", &legacy, Some(store_check), false)
        .err()
        .unwrap();

    assert_eq!(
        (err.to_string(), std::fs::read(&legacy).unwrap()),
        (
            format!(
                "{} does not hold the digest key this store was created with; it was kept and not imported",
                legacy.display()
            ),
            vec![2u8; 32]
        )
    );
}

#[cfg(unix)]
#[test]
fn known_values_runs_varlock_once() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    let bin = fx.dir.path().join("varlock");
    let count = fx.dir.path().join("count");
    std::fs::write(
        &bin,
        format!(
            "#!/bin/sh\necho x >> {count:?}\necho '{{\"A_TOKEN\":\"value-aaaa\",\"B_TOKEN\":\"value-bbbb\"}}'\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sources = SecretsFile::parse(&format!(
        "[varlock]\nbin = {:?}\ndir = {:?}\n[secret.a]\nvarlock = \"A_TOKEN\"\n[secret.b]\nvarlock = \"B_TOKEN\"\n",
        bin.to_str().unwrap(),
        fx.dir.path().to_str().unwrap()
    ))
    .unwrap();
    let vault = Vault::new(
        Box::new(Keyring::new(fx.store.clone())),
        fx.dir.path().join("keys.lock"),
        sources,
    );

    let known = vault.known_values(&vault.configured_names()).unwrap();

    assert_eq!(
        (
            known
                .iter()
                .map(|(n, v)| (n.to_string(), v.expose().to_owned()))
                .collect::<Vec<_>>(),
            std::fs::read_to_string(&count).unwrap()
        ),
        (
            vec![
                ("a".to_owned(), "value-aaaa".to_owned()),
                ("b".to_owned(), "value-bbbb".to_owned())
            ],
            "x\n".to_owned()
        )
    );
}
