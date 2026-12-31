//! Whether the copy that is there already is worth more than the new one.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

use rusqlite::ErrorCode;

use super::error::WriteError;
use super::{DATABASE, MAX_LOST, Snapshot};
use crate::{CoverageRow, Reach, SafeResource, Status, database};

impl Snapshot {
    /// A bulk call that fails would make its resources disappear from the copy. If the earlier copy
    /// has more, it is worth more than this one.
    ///
    /// Returns what is worth a note, or nothing if the earlier copy cannot be read. If its database is damaged, no command can use it, so nothing is lost with it.
    /// If something only holds the database right now, it stays.
    pub(super) fn check_not_worse(&self, out: &Path) -> Result<Option<database::Lost>, WriteError> {
        let failed: Vec<&CoverageRow> = self
            .coverage
            .iter()
            .filter(|row| match row.reach {
                Reach::One => is_refused(row) || is_failed(row),
                Reach::Few => false,
                _ => !row.status.is_complete(),
            })
            .collect();
        let db = out.join(DATABASE);
        if failed.is_empty() || !db.is_file() {
            return Ok(db.is_file().then(database::Lost::default));
        }
        let now: HashMap<&str, &SafeResource> = self
            .resources
            .iter()
            .map(|resource| (resource.id(), resource))
            .collect();
        // Otherwise there is only something to note.
        let can_block = failed
            .iter()
            .any(|row| row.reach != Reach::One || is_refused(row));
        let mut found = match database::lost(&db, &failed, &now, &self.coverage) {
            Err(source) if can_block && is_passing(&source) => {
                let path = out.to_owned();
                return Err(WriteError::EarlierCopy { path, source });
            }
            Err(_) => return Ok(None),
            Ok(lost) => lost,
        };
        let mut lost = std::mem::take(&mut found.calls);
        lost.sort();
        lost.dedup();
        if lost.is_empty() {
            return Ok(Some(found));
        }
        let more = lost.len().saturating_sub(MAX_LOST);
        lost.truncate(MAX_LOST);
        let mut calls = lost.join(", ");
        if more > 0 {
            let _ = write!(calls, " and {more} more");
        }
        let is_one = self.meta.get("region").is_none_or(|all| !all.contains(','));
        Err(WriteError::WorseThanBefore {
            calls,
            hint: if is_one {
                ""
            } else {
                "If one of the regions is switched off, name the others with --region. "
            },
            path: out.to_owned(),
        })
    }
}

/// Whether AWS refused the call, or the login that made it.
pub(crate) fn is_refused(row: &CoverageRow) -> bool {
    // A service that does not take a login which works elsewhere. `cloudlore-aws` words it like this.
    let is_login = || row.reason.as_str().contains(" refused this login (");
    row.status == Status::Denied || row.status == Status::Failed && is_login()
}

/// Whether there was no answer at all, for another reason.
fn is_failed(row: &CoverageRow) -> bool {
    matches!(row.status, Status::Failed | Status::Blocked) && !is_refused(row)
}

/// Whether reading a database can work later, so that this says nothing about what is in it.
fn is_passing(error: &rusqlite::Error) -> bool {
    use ErrorCode::{
        CannotOpen, DatabaseBusy, DatabaseLocked, FileLockingProtocolFailed, OperationInterrupted,
        OutOfMemory, PermissionDenied, SystemIoFailure,
    };
    matches!(
        error.sqlite_error_code(),
        Some(
            CannotOpen
                | DatabaseBusy
                | DatabaseLocked
                | FileLockingProtocolFailed
                | OperationInterrupted
                | OutOfMemory
                | PermissionDenied
                | SystemIoFailure
        )
    )
}
