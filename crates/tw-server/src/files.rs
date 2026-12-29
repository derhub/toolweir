//! Files toolweir replaces as a whole, so a reader never finds half of one.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;

/// Writes `text` to `path`, or to the file a link there leads to. An existing file keeps its
/// permissions; a new one is for its owner only.
pub(crate) fn replace(path: &Path, text: &str) -> anyhow::Result<()> {
    write(path, text, true)
}

/// [`replace`] for a file that is for its owner only, whatever was there before.
pub(crate) fn replace_private(path: &Path, text: &str) -> anyhow::Result<()> {
    write(path, text, false)
}

fn write(path: &Path, text: &str, keeps_permissions: bool) -> anyhow::Result<()> {
    let failed = || format!("failed to write {}", path.display());
    let path = behind_link(path).with_context(failed)?;
    let directory = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(directory).with_context(failed)?;
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let temporary = directory.join(name);
    let written = write_new(&temporary, text)
        .and_then(|()| match fs::metadata(&path) {
            Ok(old) if keeps_permissions => fs::set_permissions(&temporary, old.permissions()),
            Err(err) if err.kind() != ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        })
        .and_then(|()| fs::rename(&temporary, &path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written.with_context(failed)
}

fn behind_link(path: &Path) -> std::io::Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(_) => fs::canonicalize(path),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(path.to_owned()),
        Err(err) => Err(err),
    }
}

fn write_new(path: &Path, text: &str) -> std::io::Result<()> {
    // Left by a process that had this id and died here.
    match fs::remove_file(path) {
        Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}
