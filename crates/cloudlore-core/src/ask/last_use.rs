//! When AWS says that each role was last used.

use std::collections::HashMap;

use super::{AskError, Copy, Resource};
use crate::markdown::value;

/// A role that was not used for this long is worth a look.
pub(super) const LONG_UNUSED_DAYS: i64 = 90;

pub(super) struct LastUsed {
    /// Nothing if AWS recorded no use.
    day: Option<String>,
    pub(super) is_long_ago: bool,
}

impl LastUsed {
    pub(super) fn when(&self) -> String {
        match &self.day {
            Some(day) => format!("last used {}", value(day)),
            None => "no use recorded".to_owned(),
        }
    }
}

impl Copy {
    /// When a role was last used. Empty for everything else.
    pub(super) fn last_use(&self, resource: &Resource) -> Result<String, AskError> {
        if resource.full_kind() != "iam/role" {
            return Ok(String::new());
        }
        Ok(match self.last_used()?.get(&resource.id) {
            Some(LastUsed { day: Some(day), .. }) => {
                format!("AWS says that this role was last used on {}.\n", value(day))
            }
            Some(_) => "AWS has no use of this role recorded.\n".to_owned(),
            None => "When this role was last used is not known.\n".to_owned(),
        })
    }

    /// When each role was last used, by ID. A role that AWS gave no details for is left out.
    pub(super) fn last_used(&self) -> Result<HashMap<String, LastUsed>, AskError> {
        let mut query = self.db.prepare(
            "SELECT id, substr(used, 1, 10),
                 julianday(synced) - julianday(coalesce(used, made)) > ?1
             FROM (
                 SELECT id, (SELECT value FROM meta WHERE key = 'synced_at') AS synced,
                     json_extract(config, '$.GetAccountAuthorizationDetails.CreateDate') AS made,
                     json_extract(config,
                         '$.GetAccountAuthorizationDetails.RoleLastUsed.LastUsedDate') AS used
                 FROM resources WHERE service = 'iam' AND type = 'role'
                 AND json_type(config, '$.GetAccountAuthorizationDetails') = 'object'
             )",
        )?;
        let rows = query.query_map([LONG_UNUSED_DAYS], |row| {
            let day: Option<String> = row.get(1)?;
            let is_long_ago = row.get::<_, Option<bool>>(2)?.unwrap_or(false);
            Ok((row.get(0)?, LastUsed { day, is_long_ago }))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
