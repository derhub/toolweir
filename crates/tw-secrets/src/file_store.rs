//! Plaintext key store for tests that run the `toolweir` binary as a child process, where the
//! in-memory mock store cannot persist between runs. Compiled only with
//! `insecure-file-keystore`.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::vault::{KeyStore, VaultError};

/// One 0600 file per entry in a 0700 directory.
pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, service: &str, user: &str) -> PathBuf {
        let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        self.dir.join(format!("{}.{}", hex(service), hex(user)))
    }
}

impl KeyStore for FileKeyStore {
    fn get(&self, service: &str, user: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let path = self.path(service, user);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(source) => Err(VaultError::Io { path, source }),
        }
    }

    fn set(&self, service: &str, user: &str, secret: &[u8]) -> Result<(), VaultError> {
        let path = self.path(service, user);
        let io = |source| VaultError::Io {
            path: path.clone(),
            source,
        };
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(&self.dir).map_err(io)?;
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp).map_err(io)?;
        file.write_all(secret).map_err(io)?;
        file.sync_all().map_err(io)?;
        fs::rename(&tmp, &path).map_err(io)
    }
}
