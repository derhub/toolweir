//! `tw.fs`: reading and writing text files as calls of the gateway. What the binding
//! declares:
//!
//! - Grant: a `[fs.root.<name>]` table in the user's policy.
//! - Effect: Read for a read, Write for a write. A write is told by its `contents`.
//! - Replay: the recorded contents or outcome; the file is not touched.
//! - Undo: none for a read. A write saves what it replaces before it changes anything, and
//!   its undo puts that back if the file still holds what the write left.
//!
//! A path is resolved under its root through `cap-std`, and only the directory handle that
//! gave is used from there on, so neither `..` nor a symlink leads out. The files tw itself
//! runs on are refused under every name, because they are compared by identity, and before
//! they are opened: closing any handle to the open database would drop the locks this process
//! holds on it.
//!
//! A root may come to lead to another directory. An approval, a write made again, and an undo
//! hold only for the directory the log names.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use cap_fs_ext::{
    AccessType, DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt, OpenOptionsSyncExt,
};
use cap_primitives::fs::AccessModes;
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions, Permissions};
use serde_json::{Map, Value, json};
use tw_model::{
    Body, Class, Decision, EffectEvent, EffectKey, FilePath, Replaced, Resolver, RootName, RunId,
    SchemaHash, Target, UnknownCause,
};
use tw_policy::Annotations;
use tw_store::{Appended, Epoch};
use tw_upstream::CallReply;

use crate::failpoint::{self, Failpoint};
use crate::invoke::{Admitted, Intent, IssuedCall, Route};
use crate::resolve::still_unknown;
use crate::{
    CallRequest, Delivered, Gateway, GatewayError, LEASE_MARGIN, RunHandle, Settlement, now,
};

/// Most bytes a file read, written, or replaced may hold. JSON escaping makes at most six
/// times as much of it, which still fits what a script may exchange with the host.
const MAX_CONTENTS: usize = 1 << 20;

/// The rule a call is refused by.
type Rule = &'static str;
const NO_DIRECTORY: Rule = "fs:no_directory";
const UNREADABLE: Rule = "fs:unreadable";
const NOT_A_FILE: Rule = "fs:not_a_file";
const ROOT_UNAVAILABLE: Rule = "fs:root_unavailable";
pub(crate) const ROOT_CHANGED: Rule = "fs:root_changed";

/// Most symlinks followed from the last name of a path.
const MAX_LINKS: usize = 40;

/// Where tw keeps its database, keys, and policy, and the binary itself. `tw.fs` never
/// touches them, whatever root policy grants.
#[derive(Debug, Clone, Default)]
pub struct OwnPaths {
    /// Refused with everything below them, also what does not exist yet.
    pub directories: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
}

/// Device and inode.
type Id = (u64, u64);

/// A file as one run knows it, however its path is written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum FileId {
    Existing(Id),
    /// A name in a directory that has no such file.
    New(Id, OsString),
}

/// The directory a path leads to and the name in it. The name may be missing, but is no
/// longer a symlink when it was one.
struct Spot {
    dir: Dir,
    name: OsString,
}

struct Held {
    id: Id,
    text: String,
    permissions: Permissions,
}

/// What is at a path now.
struct Found {
    /// The one looked in, as [`Gateway::directory`] gives it.
    directory: PathBuf,
    /// `None` when its directory does not exist, which only a read gets to see.
    spot: Option<Spot>,
    file: Option<FileId>,
    held: Option<Held>,
}

/// Why a file was not changed, or may have been.
enum PutError {
    Unchanged(String),
    Unsure,
}

/// The contents a write is to leave, with `None` for no file; `None` for a read.
fn written(args: &Map<String, Value>) -> Option<Option<&str>> {
    args.get("contents").map(Value::as_str)
}

fn class_of(args: &Map<String, Value>) -> Class {
    match written(args) {
        Some(_) => Class::Write,
        None => Class::Read,
    }
}

impl Found {
    fn text(&self) -> Option<&str> {
        self.held.as_ref().map(|held| held.text.as_str())
    }
}

impl Gateway {
    /// [`Self::admit`] for a file.
    pub(crate) fn admit_file(
        &self,
        root: &RootName,
        path: &FilePath,
        args: &Map<String, Value>,
    ) -> Result<Admitted<'_>, Rule> {
        let policy = self.policy.root(root).ok_or("fs:unknown_root")?;
        let class = class_of(args);
        let decision = match class {
            Class::Read => policy.read,
            Class::Write => policy.write,
        };
        if decision == Decision::Deny {
            return Err("policy:deny");
        }
        let found = self.look(root, path, args)?;
        Ok(Admitted {
            directory: Some(found.directory),
            route: Route::File,
            schema: SchemaHash::UNLISTED,
            annotations: Annotations::default(),
            class,
            decision,
            slot: None,
        })
    }

    /// Where `root` leads now, symlinks resolved.
    fn directory(&self, root: &RootName) -> Result<PathBuf, Rule> {
        let policy = self.policy.root(root).ok_or("fs:unknown_root")?;
        std::fs::canonicalize(&policy.path)
            .ok()
            // The log could not hold another one.
            .filter(|directory| directory.to_str().is_some())
            .ok_or(ROOT_UNAVAILABLE)
    }

    /// [`Self::find`], unless the call must not go on with what is there. Both what the
    /// file holds and what is written to it are logged, so neither may hold a secret.
    fn look(
        &self,
        root: &RootName,
        path: &FilePath,
        args: &Map<String, Value>,
    ) -> Result<Found, Rule> {
        let new = written(args);
        let directory = self.directory(root)?;
        let expected = args.get("directory");
        if expected.is_some_and(|expected| expected.as_str() != directory.to_str()) {
            return Err(ROOT_CHANGED);
        }
        let found = self.find(directory, path)?;
        if new.is_some() && found.spot.is_none() {
            return Err(NO_DIRECTORY);
        }
        let new = new.flatten();
        if new.is_some_and(|new| new.len() > MAX_CONTENTS) {
            return Err("fs:too_large");
        }
        let scrubber = self.scrubber.borrow();
        let mut texts = found.text().into_iter().chain(new);
        if texts.any(|text| scrubber.found_in_json(&Value::from(text))) {
            return Err("fs:secret");
        }
        // Replacing a file would otherwise work even where writing to it does not.
        if let (Some(_), Some(spot), Some(held)) = (written(args), &found.spot, &found.held)
            && (held.permissions.readonly() || !spot.is_writable())
        {
            return Err("fs:read_only");
        }
        Ok(found)
    }

    fn find(&self, directory: PathBuf, path: &FilePath) -> Result<Found, Rule> {
        let spot = match locate(&directory, path.as_str()) {
            Err(NO_DIRECTORY) => {
                return Ok(Found {
                    directory,
                    spot: None,
                    file: None,
                    held: None,
                });
            }
            spot => spot?,
        };
        let there = spot.metadata()?;
        let linked = there.as_ref().is_some_and(|file| file.nlink() > 1);
        let own = own_ids(&self.own, linked).map_err(|_| UNREADABLE)?;
        // Nothing before this may open the file.
        let is_own_file = there.as_ref().is_some_and(|file| own.contains(&id(file)));
        if is_own_file || spot.below_any(&own).map_err(|_| UNREADABLE)? {
            return Err("fs:own_file");
        }
        let file = match &there {
            Some(file) => FileId::Existing(id(file)),
            None => FileId::New(
                id(&spot.dir.dir_metadata().map_err(|_| UNREADABLE)?),
                spot.name.clone(),
            ),
        };
        let held = there.map(|there| spot.read(&there)).transpose()?;
        Ok(Found {
            directory,
            spot: Some(spot),
            file: Some(file),
            held,
        })
    }

    /// Does the admitted call: everything about the file is checked again, because asking
    /// the user took time.
    pub(crate) fn touch(
        &self,
        run: &RunHandle,
        issued: &IssuedCall,
        intent: Intent,
    ) -> Result<Settlement, GatewayError> {
        let Target::Fs { root, path } = &issued.target else {
            return self.deny(run, issued, UNREADABLE);
        };
        let mut found = match self.look(root, path, &issued.args) {
            Ok(found) => found,
            Err(rule) => return self.deny(run, issued, rule),
        };
        if intent.directory.as_ref() != Some(&found.directory) {
            return self.deny(run, issued, ROOT_CHANGED);
        }
        let expected = issued.args.get("expected");
        if expected.is_some_and(|expected| expected.as_str() != found.text()) {
            return self.deny(run, issued, "fs:changed");
        }
        let drafts = run.drafts.borrow();
        if let Some(draft) = found.file.as_ref().and_then(|file| drafts.get(file)) {
            // Only a dry run has drafts, and it gets here only to read.
            return self.finish_read(&run.run, run.epoch, &intent, Some(draft));
        }
        drop(drafts);
        let (effect, content) = (intent.effect, intent.content);
        match self.apply(&run.run, run.epoch, intent, &mut found)? {
            Some(settled) => Ok(settled),
            None => self.blocked(run, issued, &effect, &content),
        }
    }

    /// Logs the intent, with what a write replaces sealed before it, then reads or changes
    /// the file. `None` when the ledger refused the write.
    fn apply(
        &self,
        run: &RunId,
        epoch: Epoch,
        mut intent: Intent,
        found: &mut Found,
    ) -> Result<Option<Settlement>, GatewayError> {
        let (Some(new), Some(spot)) = (written(&intent.args), &found.spot) else {
            return self
                .finish_read(run, epoch, &intent, found.text())
                .map(Some);
        };
        intent.replaces = Some(match found.text() {
            Some(old) => {
                let blob = self.store.borrow_mut().put_blob(run, old.as_bytes())?;
                Replaced::Contents(blob)
            }
            None => Replaced::Nothing,
        });
        if !self.log_intent(run, epoch, &intent)? {
            return Ok(None);
        }
        let put = spot.put(new, found.held.as_ref(), &temporary_name(&intent.effect));
        failpoint::hit(Failpoint::SendReturned);
        match put {
            Ok(()) => {
                let result = Value::Null;
                let reply = CallReply {
                    is_error: false,
                    result,
                };
                self.complete(run, epoch, &intent, reply).map(Some)
            }
            Err(PutError::Unchanged(why)) => {
                let reason = format!("{} was not changed: {why}", intent.target);
                self.not_sent(run, epoch, &intent, reason, false).map(Some)
            }
            Err(PutError::Unsure) => {
                let (call, cause) = (intent.call, UnknownCause::TransportLost);
                let unknown = EffectEvent::Unknown {
                    call: call.clone(),
                    cause,
                };
                let at = self.append(run, epoch, Body::Effect(unknown))?;
                let delivered = Delivered::Unknown { call, cause };
                Ok(Some(Settlement { at, delivered }))
            }
        }
    }

    /// Records `text` as what the file holds; a missing file is a result as well.
    fn finish_read(
        &self,
        run: &RunId,
        epoch: Epoch,
        intent: &Intent,
        text: Option<&str>,
    ) -> Result<Settlement, GatewayError> {
        self.log_intent(run, epoch, intent)?;
        let result = match text {
            Some(text) => Value::from(text),
            None => json!({
                "code": "not_found",
                "message": format!("there is no {}", intent.target),
            }),
        };
        let reply = CallReply {
            is_error: text.is_none(),
            result,
        };
        self.complete(run, epoch, intent, reply)
    }

    /// False when the ledger holds the write already. Another run having written the same
    /// is no reason to hold a file write back, so there is no check for that.
    fn log_intent(&self, run: &RunId, epoch: Epoch, intent: &Intent) -> Result<bool, GatewayError> {
        let mut store = self.store.borrow_mut();
        let reverses = intent.reverses.as_ref().map(|(run, epoch)| (run, *epoch));
        for (run, epoch) in reverses.into_iter().chain([(run, epoch)]) {
            store.heartbeat(run, &self.owner, epoch, now(), LEASE_MARGIN)?;
        }
        let event = intent.event(None);
        let appended = match reverses {
            Some(reversed) => store.append_compensation(run, epoch, event, reversed)?,
            None => store.append(run, epoch, event)?,
        };
        drop(store);
        failpoint::hit(Failpoint::IntentCommitted);
        Ok(matches!(appended, Appended::Recorded(_)))
    }

    /// Makes a crashed read again where policy still allows it; `None` when it was not.
    pub(crate) fn read_again(
        &self,
        run: &RunId,
        epoch: Epoch,
        intent: Intent,
    ) -> Result<Option<Delivered>, GatewayError> {
        let Target::Fs { root, path } = &intent.target else {
            return Ok(None);
        };
        if intent.class != Class::Read || self.seed_scrubber().is_err() {
            return Ok(None);
        }
        let allowed = self
            .admit_file(root, path, &intent.args)
            .is_ok_and(|admitted| admitted.decision == Decision::Allow);
        let Ok(found) = self.look(root, path, &intent.args) else {
            return Ok(None);
        };
        if !allowed || intent.directory.as_ref() != Some(&found.directory) {
            return Ok(None);
        }
        let settled = self.finish_read(run, epoch, &intent, found.text())?;
        Ok(Some(settled.delivered))
    }

    /// Settles an unknown write as done when the file holds what it was to leave. Anything
    /// else proves nothing: the file may have been changed since.
    pub(crate) fn settle_file(
        &self,
        run: &RunId,
        intent: &Intent,
    ) -> Result<Option<Delivered>, GatewayError> {
        let Some(epoch) = self.claim(run)? else {
            return Ok(None);
        };
        let settle = || {
            let events = self.store.borrow().read_run(run)?;
            if still_unknown(&events, intent).is_none() || !self.reached_file(intent) {
                return Ok(None);
            }
            let (call, result) = (intent.call.clone(), Value::Null);
            self.resolve_done(run, epoch, &call, &result, Resolver::Probe)?;
            Ok(Some(Delivered::Ok { call, result }))
        };
        let settled = settle();
        self.give_up(run, epoch, settled)
    }

    /// Whether the file is as the unknown write `intent` was to leave it. Looked at where the
    /// write was made, wherever its root leads now, and what a process that died before its
    /// rename left there is removed.
    pub(crate) fn reached_file(&self, intent: &Intent) -> bool {
        let (Target::Fs { path, .. }, Some(new), Some(directory)) =
            (&intent.target, written(&intent.args), &intent.directory)
        else {
            return false;
        };
        let Ok(found) = self.find(directory.clone(), path) else {
            return false;
        };
        let Some(spot) = &found.spot else {
            return false;
        };
        // There is mostly none.
        let _ = spot.dir.remove_file(temporary_name(&intent.effect));
        found.text() == new
    }

    /// The write that puts back what `intent` replaced, or why there is none.
    pub(crate) fn file_undo(
        &self,
        run: &RunId,
        intent: &Intent,
    ) -> Result<Result<CallRequest, &'static str>, GatewayError> {
        const GONE: &str = "the contents it replaced are no longer stored";
        let old = match intent.replaces {
            None => return Ok(Err(GONE)),
            Some(Replaced::Nothing) => Value::Null,
            Some(Replaced::Contents(blob)) => match self.blob_bytes(run, blob) {
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(old) => Value::from(old),
                    Err(_) => return Ok(Err(GONE)),
                },
                Err(GatewayError::ShreddedBlob { .. }) => return Ok(Err(GONE)),
                Err(err) => return Err(err),
            },
        };
        let Some(directory) = intent.directory.as_ref().and_then(|dir| dir.to_str()) else {
            return Ok(Err("the directory it was made in is not recorded"));
        };
        let left = intent.args.get("contents").cloned().unwrap_or_default();
        Ok(Ok(CallRequest {
            target: intent.target.clone(),
            args: Map::from_iter([
                ("contents".to_owned(), old),
                ("expected".to_owned(), left),
                ("directory".to_owned(), Value::from(directory)),
            ]),
            label: None,
        }))
    }

    /// Remembers what a write the dry run held back would have left, for its later reads.
    pub(crate) fn draft(&self, run: &RunHandle, target: &Target, args: &Map<String, Value>) {
        let (Target::Fs { root, path }, Some(Some(new))) = (target, written(args)) else {
            return;
        };
        // Without a file identity the write itself was refused.
        if let Ok(Found {
            file: Some(file), ..
        }) = self
            .directory(root)
            .and_then(|directory| self.find(directory, path))
        {
            run.drafts.borrow_mut().insert(file, new.to_owned());
        }
    }
}

impl Spot {
    /// `None` when there is no such name.
    fn metadata(&self) -> Result<Option<Metadata>, Rule> {
        match self.dir.symlink_metadata(&self.name) {
            Ok(found) if found.is_file() => Ok(Some(found)),
            Ok(_) => Err(NOT_A_FILE),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(refusal(&err)),
        }
    }

    /// Whether the system lets this process write to the file: mode bits alone say nothing
    /// about access lists and immutable flags.
    fn is_writable(&self) -> bool {
        let write = AccessType::Access(AccessModes {
            readable: false,
            writable: true,
            executable: false,
        });
        self.dir.access(&self.name, write).is_ok()
    }

    /// Whether the directory is one of `own` or below one.
    fn below_any(&self, own: &HashSet<Id>) -> io::Result<bool> {
        let mut dir = self.dir.try_clone()?;
        let mut at = id(&dir.dir_metadata()?);
        loop {
            if own.contains(&at) {
                return Ok(true);
            }
            dir = dir.open_parent_dir(ambient_authority())?;
            let above = id(&dir.dir_metadata()?);
            if above == at {
                return Ok(false);
            }
            at = above;
        }
    }

    /// The contents of the file `there` was asked of.
    fn read(&self, there: &Metadata) -> Result<Held, Rule> {
        let mut options = OpenOptions::new();
        // Should the name have become a symlink or a pipe since, this neither follows nor
        // waits for it.
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let unreadable = |err: io::Error| refusal(&err);
        let file = self
            .dir
            .open_with(&self.name, &options)
            .map_err(unreadable)?;
        let opened = file.metadata().map_err(unreadable)?;
        if id(&opened) != id(there) {
            // Whatever took its place was not checked and may be the database, so it is
            // never closed.
            std::mem::forget(file);
            return Err(UNREADABLE);
        }
        let mut bytes = Vec::new();
        let limit = MAX_CONTENTS as u64 + 1;
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?;
        if bytes.len() > MAX_CONTENTS {
            return Err("fs:too_large");
        }
        Ok(Held {
            id: id(&opened),
            text: String::from_utf8(bytes).map_err(|_| "fs:not_text")?,
            permissions: opened.permissions(),
        })
    }

    /// Makes the file hold `new`, or removes it for `None`, if it still holds `old`. Another
    /// program that changes it after that check, before the rename, loses its change.
    fn put(&self, new: Option<&str>, old: Option<&Held>, temporary: &str) -> Result<(), PutError> {
        let changed = match new {
            Some(new) => {
                let prepared = self
                    .prepare(new, old, temporary)
                    .map_err(|err| err.to_string())
                    .and_then(|()| self.check_holds(old));
                if let Err(why) = prepared {
                    // Whatever is left of it was never at the path.
                    let _ = self.dir.remove_file(temporary);
                    return Err(PutError::Unchanged(why));
                }
                self.dir.rename(temporary, &self.dir, &self.name)
            }
            None => {
                self.check_holds(old).map_err(PutError::Unchanged)?;
                self.dir.remove_file(&self.name)
            }
        };
        let Err(err) = changed else {
            return Ok(());
        };
        let _ = self.dir.remove_file(temporary);
        Err(match self.check_holds(old) {
            Ok(()) => PutError::Unchanged(err.to_string()),
            Err(_) => PutError::Unsure,
        })
    }

    /// Writes `new` to `temporary` with the permissions of `old`.
    fn prepare(&self, new: &str, old: Option<&Held>, temporary: &str) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = self.dir.open_with(temporary, &options)?;
        if let Some(old) = old {
            file.set_permissions(old.permissions.clone())?;
        }
        file.write_all(new.as_bytes())?;
        file.sync_all()
    }

    fn check_holds(&self, old: Option<&Held>) -> Result<(), String> {
        let changed = || "another program changed it meanwhile".to_owned();
        let unreadable = |rule| format!("it can no longer be read ({rule})");
        let there = self.metadata().map_err(unreadable)?;
        // Another file was not checked to be none of tw's own, so it is not opened.
        if there.as_ref().map(id) != old.map(|old| old.id) {
            return Err(changed());
        }
        let now = there.map(|there| self.read(&there)).transpose();
        let now = now.map_err(unreadable)?;
        if now.map(|now| now.text).as_deref() == old.map(|old| old.text.as_str()) {
            return Ok(());
        }
        Err(changed())
    }
}

/// Resolves `path` under `root`, symlinks included. Its last name may be missing, unless a
/// symlink led to it. Only directories are opened, never what the last name stands for: that
/// may be a file of tw itself, or a pipe, which would wait for its other end.
fn locate(root: &Path, path: &str) -> Result<Spot, Rule> {
    let root = Dir::open_ambient_dir(root, ambient_authority()).map_err(|_| ROOT_UNAVAILABLE)?;
    let mut path = PathBuf::from(path);
    for followed in 0..=MAX_LINKS {
        let refuse = |err: io::Error| match refusal(&err) {
            NO_DIRECTORY if followed > 0 => NOT_A_FILE,
            rule => rule,
        };
        let (parent, name) = split(&path)?;
        let dir = root.open_dir(parent).map_err(refuse)?;
        match dir.symlink_metadata(name) {
            Ok(found) if found.is_symlink() => {
                path = parent.join(dir.read_link_contents(name).map_err(refuse)?);
            }
            Err(err) if followed > 0 || err.kind() != ErrorKind::NotFound => {
                return Err(refuse(err));
            }
            _ => {
                let name = name.to_owned();
                return Ok(Spot { dir, name });
            }
        }
    }
    Err(UNREADABLE)
}

fn split(path: &Path) -> Result<(&Path, &std::ffi::OsStr), Rule> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(NOT_A_FILE);
    };
    if parent.as_os_str().is_empty() {
        return Ok((Path::new("."), name));
    }
    Ok((parent, name))
}

/// The rule for a path that could not be resolved. `cap-std` reports one that leads out of
/// the root as an error of its own, without the code of the system.
fn refusal(err: &io::Error) -> Rule {
    match err.kind() {
        ErrorKind::PermissionDenied if err.raw_os_error().is_none() => "fs:outside_root",
        ErrorKind::NotFound | ErrorKind::NotADirectory => NO_DIRECTORY,
        _ => UNREADABLE,
    }
}

fn id(metadata: &Metadata) -> Id {
    (metadata.dev(), metadata.ino())
}

/// The identities of the own paths and of all that is directly in the directories, behind a
/// symlink too. What does not exist has none. `deep` adds what is further below, which only
/// a file with several names can be: any other is found by the directories it is in.
fn own_ids(own: &OwnPaths, deep: bool) -> io::Result<HashSet<Id>> {
    let mut paths: Vec<PathBuf> = own.files.clone();
    let mut directories = own.directories.clone();
    while let Some(directory) = directories.pop() {
        match std::fs::read_dir(&directory) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    if deep && entry.file_type()?.is_dir() {
                        directories.push(entry.path());
                    }
                    paths.push(entry.path());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        paths.push(directory);
    }
    let mut ids = HashSet::new();
    for path in paths {
        match std::fs::metadata(path) {
            Ok(found) => {
                ids.insert(id(&Metadata::from_just_metadata(found)));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(ids)
}

/// Fixed by the effect key, so what a crash left behind can be found again.
fn temporary_name(effect: &EffectKey) -> String {
    let hex: String = effect.as_bytes()[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(".tw-{hex}.tmp")
}
