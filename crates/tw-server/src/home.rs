//! Which home a `--home` directory is. The keychain is one for all homes, so its entries for
//! secrets and logins are named after the directory; those of the default home are not.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// The data directory of the default home, which its secrets and logins go with.
pub(crate) fn default_data() -> Option<PathBuf> {
    Some(dirs::data_local_dir()?.join("toolweir").join("tw"))
}

/// The name of the home at `dir`: one name for one directory, whatever path leads to it, also
/// before it is made. `None` for the default home, which `dir` may lead to as well.
pub(crate) fn name(dir: Option<&Path>) -> Result<Option<String>> {
    let Some(dir) = dir else { return Ok(None) };
    let real = real_path(dir)?;
    // If the default home cannot be reached, it is not the one `dir` led to.
    if default_data()
        .is_some_and(|default| real_path(&default).is_ok_and(|default| default == real))
    {
        return Ok(None);
    }
    match real.into_os_string().into_string() {
        Ok(name) => Ok(Some(name)),
        Err(path) => bail!("the home {path:?} is not UTF-8"),
    }
}

/// `path` without links, `.` and `..`. What is missing of it is made below its nearest
/// directory that is there.
fn real_path(path: &Path) -> Result<PathBuf> {
    let failed = || format!("cannot tell which home {} is", path.display());
    match fs::canonicalize(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        real => return real.with_context(failed),
    }
    if fs::symlink_metadata(path).is_ok() {
        bail!("the home {path:?} is a link to a directory that does not exist");
    }
    // A missing directory has no `..` to go to.
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(anyhow::Error::from(std::io::Error::from(
            ErrorKind::NotFound,
        )))
        .with_context(failed);
    };
    let parent = match parent.as_os_str().is_empty() {
        true => Path::new("."),
        false => parent,
    };
    Ok(real_path(parent)?.join(name))
}
