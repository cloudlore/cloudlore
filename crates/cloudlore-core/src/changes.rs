//! What is different from the copy before.

mod calls;
mod compare;
mod fields;
mod items;
mod rules;
#[cfg(test)]
mod tests;
mod texts;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Row};
use serde_json::{Map, Value};

use crate::database::open_earlier;
use crate::snapshot::{DATABASE, MARKER};
use crate::{Hider, RawResource, Snapshot};

use calls::Calls;
use compare::Compare;
pub use rules::{FieldRules, KindRules, LiveIfNamed};

/// Under this name, the tags of the earlier copy go through the hider.
const TAGS: &str = "tags";
/// The name in `config` for the answer of `tag:GetResources` about one resource. API Gateway has a
/// call that is also named `GetResources`, and that one returns the paths of an API.
pub const BULK_TAGS: &str = "tag:GetResources";
/// The entry in `meta` with [`Hider::rules`].
pub const HIDING: &str = "hiding_rules";
/// Instead of a time, if the earlier copy cannot be read.
pub(crate) const UNKNOWN: &str = "an unknown time";

/// The differences between two copies of the same account.
pub struct Changes {
    /// When the earlier copy was made.
    pub(crate) since: String,
    pub(crate) rows: Vec<Change>,
    pub(crate) notes: Vec<String>,
}

pub(crate) struct Change {
    pub(crate) what: What,
    pub(crate) id: String,
    pub(crate) region: String,
    pub(crate) service: String,
    pub(crate) kind: String,
    pub(crate) name: String,
    /// Only for a change. The path in `config`, or `tags.<key>`.
    pub(crate) field: Option<String>,
    pub(crate) before: Option<String>,
    pub(crate) after: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum What {
    Added,
    /// It is new in the copy, but a call that finds it did not work before.
    MaybeAdded,
    Gone,
    MaybeGone,
    Changed,
}

impl What {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::MaybeAdded => "maybe added",
            Self::Gone => "gone",
            Self::MaybeGone => "maybe gone",
            Self::Changed => "changed",
        }
    }
}

impl Changes {
    /// Compares with the copy in `out`. Nothing if there is none, or if it is of another account.
    ///
    /// An earlier version may have hidden less, so its settings go through `hider` again.
    pub fn since(
        out: &Path,
        now: &Snapshot,
        hider: &Hider,
        rules: &FieldRules,
    ) -> rusqlite::Result<Option<Self>> {
        let file = out.join(DATABASE);
        if !out.join(MARKER).is_file() || !file.is_file() {
            return Ok(None);
        }
        let db = open_earlier(&file)?;
        let meta = |key: &str| -> rusqlite::Result<Option<String>> {
            let sql = "SELECT value FROM meta WHERE key = ?1";
            db.query_row(sql, [key], |row| row.get(0)).optional()
        };
        if meta("account")?.as_ref() != now.meta.get("account") {
            return Ok(None);
        }
        let mut notes = Vec::new();
        let is_other_version =
            meta("cloudlore_version")?.as_ref() != now.meta.get("cloudlore_version");
        if is_other_version {
            notes.push(
                "Another version of cloudlore made the copy before, so some changes can come from \
                 that."
                    .to_owned(),
            );
        }
        let since = meta("synced_at")?.unwrap_or_default();
        let before = hider.resources(resources(&db)?);
        let calls_before = Calls::of_copy(&db)?;
        let mut compare = Compare::new(calls_before, Calls::of_snapshot(now), rules, hider);
        compare.hid_differently = meta(HIDING)?.as_ref() != now.meta.get(HIDING);
        compare.all(&before, &now.resources);
        notes.extend(compare.notes());
        Ok(Some(Self {
            since,
            rows: compare.rows,
            notes,
        }))
    }

    /// If the earlier copy cannot be read.
    pub fn unknown() -> Self {
        Self {
            since: UNKNOWN.to_owned(),
            rows: Vec::new(),
            notes: vec!["The copy before could not be read, so nothing was compared.".to_owned()],
        }
    }

    /// One line, such as `2 added, 1 gone, 3 changed`. Nothing if there are none.
    pub fn summary(&self) -> Option<String> {
        // Otherwise it looks as if nothing changed.
        if self.since == UNKNOWN {
            return Some("not compared, because it could not be read".to_owned());
        }
        summary(
            self.rows
                .iter()
                .map(|row| (row.what.text(), row.id.as_str())),
        )
    }
}

/// Counts resources, not fields.
pub(crate) fn summary<'a>(rows: impl Iterator<Item = (&'a str, &'a str)>) -> Option<String> {
    let mut ids: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (what, id) in rows {
        ids.entry(what).or_default().insert(id);
    }
    let order = [
        What::Added,
        What::MaybeAdded,
        What::Gone,
        What::MaybeGone,
        What::Changed,
    ];
    let parts: Vec<String> = order
        .iter()
        .filter_map(|what| Some(format!("{} {}", ids.get(what.text())?.len(), what.text())))
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn resources(db: &Connection) -> rusqlite::Result<Vec<RawResource>> {
    let mut query = db.prepare(
        "SELECT account, region, service, type, name, arn, tags, config, id FROM resources
         ORDER BY id",
    )?;
    // Settings that cannot be read must not look as if there were none.
    let object =
        |row: &Row<'_>, column: usize| match serde_json::from_str(&row.get::<_, String>(column)?) {
            Ok(Value::Object(map)) => Ok(map),
            Ok(Value::Null) => Ok(Map::new()),
            _ => Err(rusqlite::Error::InvalidColumnType(
                column,
                "JSON".to_owned(),
                Type::Text,
            )),
        };
    let rows = query.query_map([], |row| {
        Ok(RawResource {
            account: row.get(0)?,
            region: row.get(1)?,
            service: row.get(2)?,
            kind: row.get(3)?,
            name: row.get(4)?,
            arn: row.get(5)?,
            unique_id: Some(row.get(8)?),
            config: with_tags(object(row, 7)?, Value::Object(object(row, 6)?)),
            tags_path: Some(TAGS.to_owned()),
            links: Vec::new(),
            summary: Vec::new(),
        })
    })?;
    rows.collect()
}

fn with_tags(mut config: Map<String, Value>, tags: Value) -> Map<String, Value> {
    config.insert(TAGS.to_owned(), tags);
    config
}
