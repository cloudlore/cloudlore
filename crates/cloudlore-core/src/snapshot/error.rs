//! Why a copy cannot be written.

use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::ask::shown_error;

/// Why a folder cannot hold a copy, or why writing one stopped.
#[derive(Debug, Error)]
pub enum WriteError {
    /// The system refused to read, make or move something.
    #[error("cannot write to {path}: {source}", path = path.display())]
    File {
        /// The file or folder that the system refused.
        path: PathBuf,
        /// What the system said.
        source: io::Error,
    },
    /// SQLite refused, for example because two resources have the same ID.
    #[error("cannot write the database: {}", shown_error(.0))]
    Database(#[from] rusqlite::Error),
    /// cloudlore did not make this folder or lock file, so it stays as it is.
    #[error(
        "{path} already exists and was not made by cloudlore. Choose another folder with --out.",
        path = .0.display()
    )]
    NotOurs(PathBuf),
    /// The folder is a copy, but not everything in it is from a sync.
    #[error(
        "{path} has files that cloudlore did not write, or that someone changed since: {names}. A \
         sync replaces this folder, so it would delete them. Move them to another folder first, or \
         delete them if nobody needs them. If nothing in there is yours, such as after a formatter \
         changed every file, delete the whole folder. Then `diff` has nothing to compare with.",
        path = path.display()
    )]
    Foreign {
        /// The folder that has them.
        path: PathBuf,
        /// The first of these files, for the message.
        names: String,
    },
    /// The next sync of the outer copy would take this one for files of the user.
    #[error(
        "{path} would be inside a copy that cloudlore made. Go to the folder that holds that copy, \
         or choose another one with --out.",
        path = .0.display()
    )]
    InsideCopy(PathBuf),
    /// Some calls did not work now, and the copy before has their answers.
    #[error(
        "{calls} worked last time but not now, so the earlier copy in {path} was kept. \
         {hint}To replace it anyway, delete that folder first.",
        path = path.display()
    )]
    WorseThanBefore {
        /// The first of these calls, for the message.
        calls: String,
        /// What else can help, with a space at the end. Can be empty.
        hint: &'static str,
        /// The folder of the copy that was kept.
        path: PathBuf,
    },
    /// The database of the copy before is locked or cannot be opened right now.
    #[error(
        "some calls did not work, and the earlier copy in {path} cannot be read right now, so \
         nobody can tell which one is better. It was kept: {}. If this does not go away, delete \
         that folder first. Then the next sync makes a new copy.",
        shown_error(source),
        path = path.display()
    )]
    EarlierCopy {
        /// The folder of the copy that was kept.
        path: PathBuf,
        /// Why its database cannot be read.
        source: rusqlite::Error,
    },
    /// Such as `.`, `..` or `/`.
    #[error(
        "{path} has no name of its own, and a sync makes and replaces the whole folder. Give the name \
         of a folder with --out, such as {}.",
        .0.join("cloudlore").display(),
        path = .0.display()
    )]
    BadFolder(PathBuf),
    /// See [`is_home`](crate::is_home).
    #[error(
        "{path} starts with ~, which your shell did not replace with your home folder. Write the \
         whole path.",
        path = .0.display()
    )]
    Home(PathBuf),
    /// Only a rename on the same disk puts a copy in place in one step.
    #[error(
        "{path} is a disk or a mounted folder of its own, so a finished copy cannot be moved there. \
         Choose a folder inside it with --out.",
        path = .0.display()
    )]
    OwnDisk(PathBuf),
    /// Another process holds the lock of this folder.
    #[error("another sync is writing to {path}", path = .0.display())]
    Busy(PathBuf),
    /// The sync worked. Only the folder with the copy before is left.
    #[error("the new copy is in place, but the one before it could not be deleted from {path}: {source}",
        path = path.display())]
    OldCopy {
        /// Where the copy before is now.
        path: PathBuf,
        /// What the system said.
        source: io::Error,
    },
}

pub(super) fn at(path: &Path) -> impl FnOnce(io::Error) -> WriteError + '_ {
    move |source| WriteError::File {
        path: path.to_owned(),
        source,
    }
}
