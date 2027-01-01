//! How old the copy is and what it is missing.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{AskError, Copy, MAX_FEW};
use crate::database::{COMPARED, NOT_ASKED};
use crate::markdown::{cut, value};
use crate::snapshot::{
    NO_TAG_CALL, NO_TAG_CALL_EITHER, not_found_note, not_read_in, places, strings_in,
};

impl Copy {
    pub(super) fn is_incomplete(&self) -> rusqlite::Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM coverage
            WHERE status IN ('denied', 'failed', 'partial', 'blocked'))";
        self.db.query_row(sql, [], |row| row.get(0))
    }

    /// What `--only` left out.
    pub(super) fn left_out_services(&self) -> rusqlite::Result<Vec<String>> {
        Ok(strings_in(self.meta(NOT_ASKED)?.as_deref()))
    }

    pub(super) fn services(&self) -> Result<String, AskError> {
        Ok(self.service_names()?.join(", "))
    }

    fn service_names(&self) -> Result<Vec<String>, AskError> {
        // `tag` only helps to read the tags of the others.
        let sql = "SELECT DISTINCT service FROM coverage WHERE service != 'tag'
            UNION SELECT service FROM resources";
        let mut query = self.db.prepare(sql)?;
        let rows = query.query_map([], |row| row.get::<_, String>(0))?;
        let names: Vec<String> = rows.collect::<rusqlite::Result<_>>()?;
        Ok(names.iter().map(|name| value(name)).collect())
    }

    /// Whether the call that lists everything with tags did not work. The tags themselves were then
    /// read in another way.
    pub(crate) fn has_no_tag_call(&self) -> rusqlite::Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM coverage WHERE service = 'tag' AND status != 'ok')";
        self.db.query_row(sql, [], |row| row.get(0))
    }

    /// How old the copy is and what is missing. Ends every answer.
    pub(crate) fn footer(&self) -> Result<String, AskError> {
        let (synced_at, hours): (String, Option<i64>) = self.db.query_row(
            "SELECT value, cast((julianday('now') - julianday(value)) * 24 AS INTEGER)
             FROM meta WHERE key = 'synced_at'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let age = match hours {
            Some(hours @ 48..) => format!("{} days ago", hours / 24),
            Some(hours @ 0..) => format!("{hours} hours ago"),
            _ => "age unknown".to_owned(),
        };
        let account = self.meta("account")?;
        let account = account.map_or_else(String::new, |id| format!(" account {}", value(&id)));
        let mut text = format!(
            "Copied from AWS{account} at {} ({age}). ",
            value(&synced_at)
        );
        let gaps = self.gap_names()?;
        let places = self.places_read()?;
        let no_tags = self.has_no_tag_call()?;
        let (except, comma) = if no_tags {
            (NO_TAG_CALL, ",")
        } else {
            ("", "")
        };
        let services = self.service_names()?;
        let left_out = self.left_out_services()?;
        let left_out: Vec<String> = left_out.iter().map(|name| value(name)).collect();
        if gaps.is_empty() {
            if services.len() > MAX_FEW && !left_out.is_empty() {
                let _ = write!(
                    text,
                    "Every planned call worked{except}, but ONLY for {} services in {places}. NOT read: \
                     {}. Other regions, and types that cloudlore does not read, are unknown.",
                    services.len(),
                    left_out.join(", ")
                );
            } else if services.len() > MAX_FEW {
                let _ = write!(
                    text,
                    "Every planned call worked{except}{comma} for {} services in {places}. Other regions and \
                     services, and types that cloudlore does not read, are unknown.",
                    services.len()
                );
            } else {
                let _ = write!(
                    text,
                    "Every planned call worked{except}, but ONLY for {} in {places}. Other services and \
                     regions, and types that cloudlore does not read, are unknown.",
                    services.join(", ")
                );
            }
        } else {
            let _ = write!(
                text,
                "INCOMPLETE in {places}, so something can exist without being here: {}",
                gaps.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
            );
            if gaps.len() > 10 {
                let _ = write!(text, " and {} more", gaps.len() - 10);
            }
            text.push('.');
            if no_tags {
                text.push_str(NO_TAG_CALL_EITHER);
            }
            if !left_out.is_empty() {
                let _ = if services.len() > MAX_FEW {
                    write!(text, " NOT read: {}.", left_out.join(", "))
                } else {
                    write!(text, " ONLY {} were read.", services.join(", "))
                };
            }
        }
        text.push_str(&not_found_note(self.meta("not_found")?.as_deref()));
        if let Some(note) = self.meta(COMPARED)? {
            let _ = write!(text, " {}", self.own_text(&note));
        }
        self.write_not_read(&mut text)?;
        text.push('\n');
        Ok(text)
    }

    /// The calls that did not work, each with its status.
    fn gap_names(&self) -> rusqlite::Result<Vec<String>> {
        let mut query = self.db.prepare(
            // With several regions, also in which one.
            "SELECT service, call, status, iif(region != 'global' AND instr(
                 (SELECT value FROM meta WHERE key = 'region'), ','), region, '')
             FROM coverage
             WHERE status NOT IN ('ok', 'not_set', 'skipped', 'not_supported', 'left_behind')
             GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4",
        )?;
        let rows = query.query_map([], |row| {
            let part = |column| row.get::<_, String>(column).map(|text| value(&text));
            let place: Option<String> = row.get(3)?;
            let place = place.filter(|place| !place.is_empty());
            let place = place.map_or_else(String::new, |place| format!(" in {}", value(&place)));
            Ok(format!("{}:{} {}{place}", part(0)?, part(1)?, part(2)?))
        })?;
        rows.collect()
    }

    /// The regions of this copy, in words.
    fn places_read(&self) -> rusqlite::Result<String> {
        let region = self.meta("region")?;
        let sql = "SELECT DISTINCT region FROM coverage WHERE region != ''";
        let mut query = self.db.prepare(sql)?;
        let rows = query.query_map([], |row| row.get::<_, String>(0))?;
        let regions: BTreeSet<String> = rows.collect::<rusqlite::Result<_>>()?;
        Ok(places(
            region.as_deref(),
            regions.iter().map(String::as_str),
        ))
    }

    /// Adds the types that the account has and cloudlore does not read, if there are any.
    fn write_not_read(&self, text: &mut String) -> rusqlite::Result<()> {
        let not_read = not_read_in(self.meta("not_read")?.as_deref());
        if !not_read.is_empty() {
            let shown = not_read.iter().take(MAX_FEW);
            let shown = shown.map(|(kind, count)| format!("{} {count}", value(&cut(kind, 100))));
            let shown = shown.collect::<Vec<_>>().join(", ");
            let _ = write!(text, " Also there, but not read: {shown}");
            if not_read.len() > MAX_FEW {
                let more = not_read.len() - MAX_FEW;
                let _ = write!(text, " and {more} more, see COVERAGE.md");
            }
        }
        Ok(())
    }
}
