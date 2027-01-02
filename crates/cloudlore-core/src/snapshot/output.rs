//! Writes in the output folder, and replaces it, without deleting anything of the user.

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use rusqlite::Connection;

use super::error::{WriteError, at};
use super::{DATABASE, MARKER};
use crate::folder::{Contents, GITIGNORE, IGNORES, Look, UNFINISHED, is_free};

/// Fails if writing to `out` would delete anything that cloudlore did not write.
pub fn check_output_folder(out: &Path) -> Result<(), WriteError> {
    let out = &*clean(out)?;
    // Fails for a path without a name, such as `.`.
    sibling(out, "new")?;
    check(out, Look::Full)
}

pub(super) fn check(out: &Path, look: Look) -> Result<(), WriteError> {
    refuse_inside(out)?;
    refuse_disk(out)?;
    inspect(out, out, look).map(|_| ())
}

/// Without a slash or a dot at the end. With one, the system follows a link, and the same folder
/// would get another lock.
fn clean(out: &Path) -> Result<PathBuf, WriteError> {
    if is_home(out) {
        return Err(WriteError::Home(out.to_owned()));
    }
    Ok(out.components().collect())
}

/// The same place without `..`. Such a path can lead through the copy itself, as in `out/../out`, and
/// then it leads nowhere while the copy is replaced. The folder that holds the copy has to exist.
fn without_way_back(out: &Path) -> Result<PathBuf, WriteError> {
    let (Some(parent), Some(name)) = (out.parent(), out.file_name()) else {
        return Err(WriteError::BadFolder(out.to_owned()));
    };
    if !parent.components().any(|part| part == Component::ParentDir) {
        return Ok(out.to_owned());
    }
    let parent = fs::canonicalize(parent).map_err(at(parent))?;
    Ok(parent.join(name))
}

/// Whether a path starts with `~` or `~name`, which only a shell understands.
pub fn is_home(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().starts_with(b"~")
}

/// Only a rename on the same disk puts a copy in place in one step.
fn refuse_disk(out: &Path) -> Result<(), WriteError> {
    let above = match out.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        None => return Err(WriteError::BadFolder(out.to_owned())),
    };
    let (Ok(info), Ok(above)) = (fs::symlink_metadata(out), fs::metadata(above)) else {
        // One that is not there yet. If it is something else, making the folder says so.
        return Ok(());
    };
    if info.is_dir() && info.dev() != above.dev() {
        return Err(WriteError::OwnDisk(out.to_owned()));
    }
    Ok(())
}

/// A copy in a copy would be a foreign folder for the next sync of the outer one.
fn refuse_inside(out: &Path) -> Result<(), WriteError> {
    if is_inside_copy(out) {
        return Err(WriteError::InsideCopy(out.to_owned()));
    }
    Ok(())
}

/// Whether a file or folder at `path` would be in a copy that cloudlore made.
pub fn is_inside_copy(path: &Path) -> bool {
    // The folders above may not be there yet, and the path can go through links.
    let mut above = path.ancestors().skip(1).map(|folder| {
        let is_here = folder.as_os_str().is_empty();
        if is_here { Path::new(".") } else { folder }
    });
    let above = above.find_map(|folder| fs::canonicalize(folder).ok());
    above.is_some_and(|folder| folder.ancestors().any(is_copy))
}

/// Whether cloudlore made this folder.
pub fn is_copy(folder: &Path) -> bool {
    folder.join(MARKER).is_file()
}

/// Where the copy of this folder is while a sync replaces it, or after one that was killed there.
pub(crate) fn moved_away(folder: &Path) -> Option<PathBuf> {
    let old = sibling(&clean(folder).ok()?, "old").ok()?;
    (is_own(&old) && old.join(DATABASE).is_file()).then_some(old)
}

/// The same as `is_copy`, but not for a link to such a folder. Following that would delete what it points to.
fn is_own(folder: &Path) -> bool {
    fs::symlink_metadata(folder).is_ok_and(|info| info.is_dir()) && is_copy(folder)
}

/// What is in a folder that is about to be deleted. Fails if anything of it is not ours. Errors say
/// `shown`, because that is where the user finds it.
fn inspect(folder: &Path, shown: &Path, look: Look) -> Result<Contents, WriteError> {
    // Not a word about what else is in a folder of the user.
    if !is_free(folder).map_err(at(shown))? && !is_own(folder) {
        return Err(WriteError::NotOurs(shown.to_owned()));
    }
    let contents = Contents::of(folder, look).map_err(at(shown))?;
    match contents.foreign() {
        None => Ok(contents),
        Some(names) => Err(WriteError::Foreign {
            path: shown.to_owned(),
            names,
        }),
    }
}

/// The output folder, ready to be replaced. Nobody else can write to it as long as this exists.
pub struct Output {
    pub(super) out: PathBuf,
    /// The new copy, next to `out`, so that moving it into place is a rename on the same disk.
    pub(super) new: PathBuf,
    pub(super) old: PathBuf,
    _lock: Lock,
}

/// The system lets go of the lock when the process ends, however it ends.
struct Lock {
    path: PathBuf,
    _file: File,
}

impl Output {
    /// Finds out whether the folder can be written, so call this before asking AWS anything. Also
    /// cleans up after a sync that was killed.
    pub fn open(out: &Path) -> Result<Self, WriteError> {
        let out = &*clean(out)?;
        sibling(out, "new")?;
        refuse_inside(out)?;
        refuse_disk(out)?;
        if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(at(parent))?;
        }
        let out = &*without_way_back(out)?;
        let (new, old) = (sibling(out, "new")?, sibling(out, "old")?);
        let lock = Lock::take(sibling(out, "lock")?, out)?;
        if is_free(out).map_err(at(out))? && is_own(&old) && old.join(DATABASE).is_file() {
            // Killed after moving the old copy away, and before the new one was in place.
            let nothing = Contents::of(out, Look::Full).and_then(|rest| rest.delete());
            nothing.map_err(at(out))?;
            move_copy(&old, out).map_err(at(out))?;
        }
        check_output_folder(out)?;
        for left in [&new, &old] {
            let contents = inspect(left, left, Look::Full)?;
            contents.delete().map_err(at(left))?;
        }
        make_dir(&new)?;
        // Only now, because this deletes the new folder when it goes away.
        let output = Self {
            out: out.to_owned(),
            new,
            old,
            _lock: lock,
        };
        make_file(&output.new.join(MARKER), UNFINISHED)?;
        make_file(&output.new.join(GITIGNORE), IGNORES)?;
        // SQLite takes only about 500 characters, and it is better to know that before reading a
        // whole account.
        let db = output.new.join(DATABASE);
        make_file(&db, "")?;
        Connection::open(&db)?;
        fs::remove_file(&db).map_err(at(&db))?;
        Ok(output)
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        // Best effort. The next sync cleans up what is left.
        let _ = Contents::of(&self.new, Look::Full).and_then(|contents| contents.delete());
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Lock {
    fn take(path: PathBuf, out: &Path) -> Result<Self, WriteError> {
        let file = lock_file(&path, out)?;
        Ok(Self { path, _file: file })
    }
}

fn lock_file(path: &Path, out: &Path) -> Result<File, WriteError> {
    // Such as a pipe or a link.
    let is_odd = |info: io::Result<fs::Metadata>| info.is_ok_and(|info| !info.is_file());
    loop {
        if is_odd(fs::symlink_metadata(path)) {
            return Err(WriteError::NotOurs(path.to_owned()));
        }
        let file = OpenOptions::new()
            // Opening a pipe only to write would wait until someone reads.
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(at(path))?;
        if is_odd(file.metadata()) {
            return Err(WriteError::NotOurs(path.to_owned()));
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(WriteError::Busy(out.to_owned())),
            Err(TryLockError::Error(error)) => return Err(at(path)(error)),
        }
        // Ours is always empty. Someone else's stays.
        let info = file.metadata().map_err(at(path))?;
        if info.len() > 0 {
            return Err(WriteError::NotOurs(path.to_owned()));
        }
        // Another sync may have deleted this file just before we locked it.
        let ours = info.ino();
        if fs::metadata(path).is_ok_and(|now| now.ino() == ours) {
            return Ok(file);
        }
    }
}

/// Moves a copy, also if the user made it read-only. macOS 15 refuses to move such a folder.
fn move_copy(from: &Path, to: &Path) -> io::Result<()> {
    let refused = match fs::rename(from, to) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => error,
        result => return result,
    };
    let info = fs::symlink_metadata(from)?;
    // Never behind a link. If the folder is not read-only, something else is in the way.
    if !info.is_dir() || info.mode() & 0o200 != 0 {
        return Err(refused);
    }
    fs::set_permissions(from, Permissions::from_mode(info.mode() | 0o200))?;
    let moved = fs::rename(from, to);
    let place = if moved.is_ok() { to } else { from };
    fs::set_permissions(place, info.permissions())?;
    moved
}

pub(super) fn swap(new: &Path, old: &Path, out: &Path) -> Result<(), WriteError> {
    let replaces = fs::symlink_metadata(out).is_ok();
    if replaces {
        move_copy(out, old).map_err(at(out))?;
    }
    if let Err(error) = move_copy(new, out) {
        if replaces {
            move_copy(old, out).map_err(at(old))?;
        }
        return Err(at(out)(error));
    }
    // Someone can have put a file there until now. Nothing of it was deleted yet.
    match inspect(old, out, Look::Full) {
        Ok(contents) => contents.delete().map_err(|source| WriteError::OldCopy {
            path: old.to_owned(),
            source,
        }),
        Err(error) => {
            move_copy(out, new).map_err(at(out))?;
            move_copy(old, out).map_err(at(old))?;
            Err(error)
        }
    }
}

fn sibling(out: &Path, label: &str) -> Result<PathBuf, WriteError> {
    let name = out
        .file_name()
        .ok_or_else(|| WriteError::BadFolder(out.to_owned()))?;
    let mut sibling = OsString::from(".");
    sibling.push(name);
    sibling.push(format!(".{label}"));
    Ok(out.with_file_name(sibling))
}

/// Creates one folder that only the user can read. Fails if it is already there, because then its
/// permissions are not ours.
fn make_dir(path: &Path) -> Result<(), WriteError> {
    DirBuilder::new().mode(0o700).create(path).map_err(at(path))
}

pub(super) fn make_dirs(path: &Path) -> Result<(), WriteError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(at(path))
}

/// Waits until a file is on the disk. Some network drives cannot do that, and work without it.
pub(super) fn flush(path: &Path) -> Result<(), WriteError> {
    use io::ErrorKind::{InvalidInput, Unsupported};
    match File::open(path).and_then(|file| file.sync_all()) {
        Err(error) if matches!(error.kind(), InvalidInput | Unsupported) => Ok(()),
        result => result.map_err(at(path)),
    }
}

pub(super) fn make_file(path: &Path, content: &str) -> Result<(), WriteError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .map_err(at(path))
}
