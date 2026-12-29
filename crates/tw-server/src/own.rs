//! The paths toolweir itself runs on, which no script may touch through `tw.fs`.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::Context;
use tw_gateway::{Endpoint, OwnPaths, ServersFile};
use tw_secrets::VarlockSource;

use crate::cli::Paths;

pub(crate) fn own_paths(
    paths: &Paths,
    servers: &ServersFile,
    varlock: Option<&VarlockSource>,
) -> anyhow::Result<OwnPaths> {
    let mut files = vec![std::env::current_exe().context("cannot tell where toolweir itself is")?];
    let mut env_directories = Vec::new();
    let search = std::env::var_os("PATH").unwrap_or_default();
    if let Some(varlock) = varlock {
        files.extend(candidates(&varlock.bin, &search, &varlock.dir));
        env_directories.push(varlock.dir.clone());
    }
    let mut programs = Vec::new();
    for server in servers.servers.values() {
        let Endpoint::Stdio(server) = &server.endpoint else {
            continue;
        };
        let search = server
            .env
            .get("PATH")
            .map_or(search.as_os_str(), OsStr::new);
        programs.extend(candidates(&server.command, search, Path::new("")));
        // The command may be an interpreter and the program one of its arguments.
        programs.extend(server.args.iter().flat_map(|arg| named_in(arg)));
    }
    Ok(OwnPaths {
        directories: vec![paths.config.clone(), paths.data.clone()],
        files,
        env_directories,
        programs,
    })
}

/// The programs an argument may name: all of it, or what follows a `=` as in `--require=<path>`.
/// A relative path that leads to no file is far more likely another kind of word.
fn named_in(arg: &str) -> impl Iterator<Item = PathBuf> {
    std::iter::successors(Some(arg), |rest| Some(rest.split_once('=')?.1))
        .map(PathBuf::from)
        .filter(|path| path.is_file() || path.is_absolute() && is_missing(path))
}

fn is_missing(path: &Path) -> bool {
    let kind = path.metadata().map_err(|err| err.kind());
    matches!(kind, Err(ErrorKind::NotFound | ErrorKind::NotADirectory))
}

/// The files that running `command` in `dir` resolves to, or would once they exist.
fn candidates(command: &str, search: &OsStr, dir: &Path) -> Vec<PathBuf> {
    if command.contains('/') {
        return vec![dir.join(command)];
    }
    std::env::split_paths(search)
        .map(|directory| dir.join(directory).join(command))
        .filter(|path| path.is_file() || is_missing(path))
        .collect()
}
