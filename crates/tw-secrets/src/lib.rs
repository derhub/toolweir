//! Secrets of the event-sourced core: the keychain vault holding the master key, the
//! digest key, and secret values; binding of `{"$secret": name}` handles at send time;
//! and scrubbing of secret values from everything persisted or delivered.

#[cfg(feature = "insecure-file-keystore")]
mod file_store;
pub mod hint;
mod scrub;
mod varlock;
mod vault;

#[cfg(feature = "insecure-file-keystore")]
pub use file_store::FileKeyStore;
pub use scrub::{MIN_SECRET_LEN, REDACTED, Scrubber};
pub use varlock::VarlockSource;
pub use vault::{
    Bound, KeyStore, Keyring, Resolved, SecretSource, SecretValue, SecretsFile, Vault, VaultError,
    default_keystore,
};
