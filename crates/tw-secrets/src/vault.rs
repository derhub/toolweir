//! The vault: the master and digest keys and every secret value, held in the OS
//! keychain (`keyring-core` with the Apple keychain store on macOS and the D-Bus Secret
//! Service store on Linux), or in varlock for secrets `secrets.toml` maps there.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;
use tw_model::{DigestKey, HandleError, MasterKey, SecretName, ServerName, map_handles};
use zeroize::Zeroizing;

use crate::hint;
use crate::scrub::MIN_SECRET_LEN;
use crate::varlock::{VarlockSource, valid_var};

/// Keychain service of the master and digest keys.
const KEY_SERVICE: &str = "toolweir.tw";
/// Keychain service of secret values; the account is the secret's name, followed by
/// `@<home>` in a home other than the default one.
const SECRET_SERVICE: &str = "toolweir.tw.secret";
/// Keychain service of OAuth logins; the account is the upstream server's name, followed
/// by `@<home>` in a home other than the default one.
const LOGIN_SERVICE: &str = "toolweir.tw.oauth";
/// Key entries are `<kind>:<store id>`: each store has its own keys, so two homes never
/// share or overwrite one.
const MASTER_KEY: &str = "master-key";
const DIGEST_KEY: &str = "digest-key";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("keychain: {0}")]
    Keychain(String),
    #[error("secret {0} is not set; run toolweir secret set {0}")]
    NotSet(SecretName),
    #[error(
        "secret {name} is not set in the home {}, and those of other homes are not used; run {}",
        hint::quoted(home),
        hint::command(Some(home), &format!("secret set {name}"))
    )]
    NotSetInHome { name: SecretName, home: String },
    #[error(
        "secret {name} must be at least {MIN_SECRET_LEN} bytes, or scrubbing could not find it"
    )]
    TooShort { name: String },
    #[error("keychain entry {user} must hold exactly 32 bytes")]
    BadKey { user: String },
    #[error("keychain entry {user} changed while it was being created; retry")]
    KeyRace { user: String },
    #[error(
        "keychain entry {user} is missing but its store already holds data; restore it, a new key would not match"
    )]
    KeyLost { user: String },
    #[error(
        "{path} does not hold the digest key this store was created with; it was kept and not imported"
    )]
    LegacyKeyMismatch { path: PathBuf },
    #[error("this toolweir was built with insecure-file-keystore; set TW_INSECURE_FILE_KEYSTORE")]
    TestKeystoreUnset,
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("random source failed: {0}")]
    Random(String),
    #[error("varlock: {0}")]
    Varlock(String),
    #[error("varlock printed no value for {var}")]
    VarlockMissing { var: String },
    #[error("invalid secrets file: {0}")]
    Config(String),
    #[error(transparent)]
    Handle(#[from] HandleError),
    #[error("no OS keychain is supported on this platform")]
    Unsupported,
}

/// Where the vault keeps bytes by `(service, user)`.
pub trait KeyStore: Send {
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError>;
    fn set(&self, service: &str, user: &str, secret: &[u8]) -> Result<(), VaultError>;
}

/// A `keyring-core` credential store: the OS keychain, or its mock store in tests.
pub struct Keyring(Arc<keyring_core::CredentialStore>);

impl Keyring {
    pub fn new(store: Arc<keyring_core::CredentialStore>) -> Self {
        Self(store)
    }

    /// The login keychain on macOS, the Secret Service on Linux.
    pub fn native() -> Result<Self, VaultError> {
        #[cfg(target_os = "macos")]
        {
            let store = apple_native_keyring_store::keychain::Store::new().map_err(keychain)?;
            Ok(Self(store))
        }
        #[cfg(target_os = "linux")]
        {
            let store = dbus_secret_service_keyring_store::Store::new().map_err(keychain)?;
            Ok(Self(store))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        Err(VaultError::Unsupported)
    }

    fn entry(&self, service: &str, user: &str) -> Result<keyring_core::Entry, VaultError> {
        keyring_core::Entry::new_in_store(&self.0, service, user).map_err(keychain)
    }
}

impl KeyStore for Keyring {
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        match self.entry(service, user)?.get_secret() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(err) => Err(keychain(err)),
        }
    }

    fn set(&self, service: &str, user: &str, secret: &[u8]) -> Result<(), VaultError> {
        self.entry(service, user)?
            .set_secret(secret)
            .map_err(keychain)
    }
}

fn keychain(err: keyring_core::Error) -> VaultError {
    VaultError::Keychain(err.to_string())
}

/// The store the `toolweir` binary uses: the OS keychain. Built with
/// `insecure-file-keystore`, it is instead the plaintext directory named by
/// `TW_INSECURE_FILE_KEYSTORE`, and nothing else, so a test build never reaches the
/// user's keychain.
pub fn default_keystore() -> Result<Box<dyn KeyStore>, VaultError> {
    #[cfg(feature = "insecure-file-keystore")]
    {
        let dir =
            std::env::var_os("TW_INSECURE_FILE_KEYSTORE").ok_or(VaultError::TestKeystoreUnset)?;
        Ok(Box::new(crate::file_store::FileKeyStore::new(
            PathBuf::from(dir),
        )))
    }
    #[cfg(not(feature = "insecure-file-keystore"))]
    Ok(Box::new(Keyring::native()?))
}

/// A secret's plaintext; never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(..)")
    }
}

/// What a secret name binds to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    Value(SecretValue),
    /// Varlock proxy mode: a stand-in the proxy replaces on the wire; not secret.
    Placeholder(String),
}

/// `secrets.toml`: optional varlock source and the secrets it serves. A secret with no
/// entry resolves from the keychain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsFile {
    pub varlock: Option<VarlockSource>,
    #[serde(default)]
    pub secret: BTreeMap<SecretName, SecretSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSource {
    /// The varlock variable holding this secret.
    pub varlock: String,
}

impl SecretsFile {
    pub fn parse(text: &str) -> Result<Self, VaultError> {
        let file: Self = toml::from_str(text).map_err(|err| VaultError::Config(err.to_string()))?;
        if let Some((name, _)) = file.secret.iter().find(|(_, s)| !valid_var(&s.varlock)) {
            return Err(VaultError::Config(format!(
                "secret {name}: varlock variable must be ASCII letters, digits, and _"
            )));
        }
        if file.varlock.is_none() && !file.secret.is_empty() {
            return Err(VaultError::Config(
                "secrets map to varlock but no [varlock] table is set".to_owned(),
            ));
        }
        Ok(file)
    }
}

/// Arguments with every handle replaced, and the values to scrub from what comes back.
pub struct Bound {
    pub args: Map<String, Value>,
    pub values: Vec<SecretValue>,
    /// Whether a proxy replaces part of `args` on the wire, so they are not all that is
    /// sent.
    pub has_placeholder: bool,
}

pub struct Vault {
    store: Box<dyn KeyStore>,
    /// Serializes creation of the master and digest keys across processes.
    lock: PathBuf,
    sources: SecretsFile,
    /// `None` for the default home.
    home: Option<String>,
}

impl Vault {
    /// The vault of the default home; see [`Self::in_home`].
    pub fn new(store: Box<dyn KeyStore>, lock: PathBuf, sources: SecretsFile) -> Self {
        Self {
            store,
            lock,
            sources,
            home: None,
        }
    }

    /// This vault with the secrets and logins of `home` alone, or of the default home for
    /// `None`. Keys are those of a store, whatever its home.
    pub fn in_home(self, home: Option<String>) -> Self {
        Self { home, ..self }
    }

    /// The home whose secrets and logins these are, unless it is the default one.
    pub fn home(&self) -> Option<&str> {
        self.home.as_deref()
    }

    /// What the user has to run for `toolweir <args>` in this home.
    pub fn command(&self, args: &str) -> String {
        hint::command(self.home(), args)
    }

    /// The account of the secret or login `name`. No name holds an `@`.
    fn account(&self, name: &str) -> String {
        match &self.home {
            Some(home) => format!("{name}@{home}"),
            None => name.to_owned(),
        }
    }

    /// The varlock that some secrets come from.
    pub fn varlock(&self) -> Option<&VarlockSource> {
        self.sources.varlock.as_ref()
    }

    /// The master key of store `store`. Created only when `may_create` (the store holds
    /// no sealed data); otherwise a missing entry is [`VaultError::KeyLost`].
    pub fn master_key(&self, store: &str, may_create: bool) -> Result<MasterKey, VaultError> {
        self.key(&format!("{MASTER_KEY}:{store}"), None, may_create)
            .map(|key| MasterKey::from_bytes(*key))
    }

    /// The HMAC key of store `store`'s digests. When the keychain has none, a `legacy`
    /// key file (written by the first toolweir release next to that store) is imported, so
    /// its effect keys still match; a new key is created only when `may_create` (nothing
    /// logged yet). A file whose key does not match the store's recorded `check` is
    /// neither imported nor deleted. The file is deleted only once the keychain holds
    /// the same bytes.
    pub fn digest_key(
        &self,
        store: &str,
        legacy: &Path,
        check: Option<[u8; 32]>,
        may_create: bool,
    ) -> Result<DigestKey, VaultError> {
        let user = format!("{DIGEST_KEY}:{store}");
        if self.read_key(&user)?.is_none()
            && let (Some(file), Some(check)) = (read_legacy_key(legacy)?, check)
            && DigestKey::from_bytes(*file).check() != check
        {
            return Err(VaultError::LegacyKeyMismatch {
                path: legacy.to_path_buf(),
            });
        }
        let key = self.key(&user, Some(legacy), may_create)?;
        if read_legacy_key(legacy)?.is_some_and(|file| *file == *key) {
            fs::remove_file(legacy).map_err(|source| VaultError::Io {
                path: legacy.to_path_buf(),
                source,
            })?;
        }
        Ok(DigestKey::from_bytes(*key))
    }

    /// Reads a 32-byte key, creating it under the lock file when absent. The keychain
    /// has no compare-and-swap: two processes creating at once would each use a
    /// different key, so creation re-reads under the lock and confirms the stored bytes
    /// before returning them.
    fn key(
        &self,
        user: &str,
        import: Option<&Path>,
        may_create: bool,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if let Some(key) = self.read_key(user)? {
            return Ok(key);
        }
        let _guard = self.lock_file()?;
        if let Some(key) = self.read_key(user)? {
            return Ok(key);
        }
        let key = match import.map(read_legacy_key).transpose()?.flatten() {
            Some(key) => key,
            None if may_create => {
                let mut key = Zeroizing::new([0u8; 32]);
                getrandom::fill(key.as_mut()).map_err(|err| VaultError::Random(err.to_string()))?;
                key
            }
            None => {
                return Err(VaultError::KeyLost {
                    user: user.to_owned(),
                });
            }
        };
        self.store.set(KEY_SERVICE, user, key.as_slice())?;
        match self.read_key(user)? {
            Some(stored) if *stored == *key => Ok(key),
            _ => Err(VaultError::KeyRace {
                user: user.to_owned(),
            }),
        }
    }

    fn read_key(&self, user: &str) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
        let Some(bytes) = self.store.get(KEY_SERVICE, user)? else {
            return Ok(None);
        };
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(|key| Some(Zeroizing::new(key)))
            .map_err(|_| VaultError::BadKey {
                user: user.to_owned(),
            })
    }

    fn lock_file(&self) -> Result<File, VaultError> {
        let file = open_lock(&self.lock)?;
        file.lock().map_err(|source| VaultError::Io {
            path: self.lock.clone(),
            source,
        })?;
        Ok(file)
    }

    /// What [`Self::set_login`] stored for `server`.
    pub fn login(&self, server: &ServerName) -> Result<Option<SecretValue>, VaultError> {
        let Some(bytes) = self
            .store
            .get(LOGIN_SERVICE, &self.account(server.as_str()))?
        else {
            return Ok(None);
        };
        String::from_utf8(bytes.to_vec())
            .map(|text| Some(SecretValue::new(text)))
            .map_err(|_| VaultError::Keychain(format!("the login to {server} is not UTF-8")))
    }

    /// The keychain entry of the login to `server`, for a user who has to delete it.
    pub fn login_entry(&self, server: &ServerName) -> String {
        let account = hint::quoted(&self.account(server.as_str()));
        format!("the keychain entry with service {LOGIN_SERVICE} and account {account}")
    }

    /// Replaces the login to `server`. The caller holds its lock.
    pub fn set_login(&self, server: &ServerName, login: &SecretValue) -> Result<(), VaultError> {
        let account = self.account(server.as_str());
        self.store
            .set(LOGIN_SERVICE, &account, login.expose().as_bytes())
    }

    /// The lock that serializes changes of the login to `server` across processes; `None`
    /// while someone else holds it. Never waits: two tasks of one thread may want it.
    pub fn try_lock_login(&self, server: &ServerName) -> Result<Option<File>, VaultError> {
        let path = self.lock.with_file_name(format!("login-{server}.lock"));
        let file = open_lock(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(source)) => Err(VaultError::Io { path, source }),
        }
    }

    /// Stores `value` as secret `name` in the keychain.
    pub fn set_secret(&self, name: &SecretName, value: &str) -> Result<(), VaultError> {
        if value.len() < MIN_SECRET_LEN {
            return Err(VaultError::TooShort {
                name: name.to_string(),
            });
        }
        self.store.set(
            SECRET_SERVICE,
            &self.account(name.as_str()),
            value.as_bytes(),
        )
    }

    /// Every name `secrets.toml` maps to varlock.
    pub fn configured_names(&self) -> BTreeSet<SecretName> {
        self.sources.secret.keys().cloned().collect()
    }

    pub fn resolve(&self, name: &SecretName) -> Result<Resolved, VaultError> {
        if let (Some(source), Some(varlock)) =
            (self.sources.secret.get(name), &self.sources.varlock)
        {
            return checked(name, varlock.resolve(&source.varlock)?);
        }
        let bytes = self
            .store
            .get(SECRET_SERVICE, &self.account(name.as_str()))?
            .ok_or_else(|| self.not_set(name))?;
        let value = String::from_utf8(bytes.to_vec())
            .map_err(|_| VaultError::Keychain(format!("secret {name} is not UTF-8")))?;
        checked(name, Resolved::Value(SecretValue::new(value)))
    }

    fn not_set(&self, name: &SecretName) -> VaultError {
        let name = name.clone();
        match self.home.clone() {
            Some(home) => VaultError::NotSetInHome { name, home },
            None => VaultError::NotSet(name),
        }
    }

    /// The value of every one of `names` that has one, for scrubbing and plaintext
    /// checks. Unset secrets and proxy placeholders are skipped; varlock runs at most
    /// once. Any other failure is returned with the name it concerns.
    pub fn known_values(
        &self,
        names: &BTreeSet<SecretName>,
    ) -> Result<Vec<(SecretName, SecretValue)>, (SecretName, VaultError)> {
        let mut varlock_output = None;
        let mut known = Vec::new();
        for name in names {
            let resolved = match (self.sources.secret.get(name), &self.sources.varlock) {
                (Some(_), Some(varlock)) if varlock.is_proxy() => continue,
                (Some(source), Some(varlock)) => {
                    if varlock_output.is_none() {
                        varlock_output = Some(varlock.load().map_err(|e| (name.clone(), e))?);
                    }
                    let output = varlock_output.as_ref().ok_or_else(|| {
                        (name.clone(), VaultError::Varlock("no output".to_owned()))
                    })?;
                    varlock
                        .value_in(output, &source.varlock)
                        .and_then(|r| checked(name, r))
                }
                _ => self.resolve(name),
            };
            match resolved {
                Ok(Resolved::Value(value)) => known.push((name.clone(), value)),
                Ok(Resolved::Placeholder(_))
                | Err(VaultError::NotSet(_) | VaultError::NotSetInHome { .. }) => {}
                Err(err) => return Err((name.clone(), err)),
            }
        }
        Ok(known)
    }

    /// `args` with each `{"$secret": name}` replaced by its value.
    pub fn bind(&self, args: &Map<String, Value>) -> Result<Bound, VaultError> {
        let mut values = Vec::new();
        let mut has_placeholder = false;
        let bound = map_handles(&Value::Object(args.clone()), &mut |name| {
            Ok::<_, VaultError>(match self.resolve(name)? {
                Resolved::Value(value) => {
                    let text = Value::from(value.expose());
                    values.push(value);
                    text
                }
                Resolved::Placeholder(placeholder) => {
                    has_placeholder = true;
                    Value::from(placeholder)
                }
            })
        })?;
        let Value::Object(args) = bound else {
            return Err(VaultError::Handle(HandleError::Malformed));
        };
        Ok(Bound {
            args,
            values,
            has_placeholder,
        })
    }
}

fn open_lock(path: &Path) -> Result<File, VaultError> {
    let io = |source| VaultError::Io {
        path: path.to_path_buf(),
        source,
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(parent).map_err(io)?;
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map_err(io)
}

/// A value too short to scrub is never bound.
fn checked(name: &SecretName, resolved: Resolved) -> Result<Resolved, VaultError> {
    match &resolved {
        Resolved::Value(value) if value.expose().len() < MIN_SECRET_LEN => {
            Err(VaultError::TooShort {
                name: name.to_string(),
            })
        }
        _ => Ok(resolved),
    }
}

fn read_legacy_key(path: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, VaultError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(VaultError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    <[u8; 32]>::try_from(bytes.as_slice())
        .map(|key| Some(Zeroizing::new(key)))
        .map_err(|_| VaultError::Config(format!("{} must hold exactly 32 bytes", path.display())))
}
