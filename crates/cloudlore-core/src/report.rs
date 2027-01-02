//! What a copy says about itself: what is missing, and what is new since the copy before.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::ask::{self, AskError, Copy, Watch};
use crate::changes::{UNKNOWN, What, summary};
use crate::coverage::NOT_COLLECTED;
use crate::database::{CHANGES_NOTES, CHANGES_SINCE, COMPARED};
use crate::markdown::{cut, cut_at_difference, value};
use crate::snapshot::{NO_TAG_CALL, TAG_SERVICE, not_found_in, not_read_in, strings_in};

/// More than this are only counted.
const MAX_RESOURCES: usize = 100;
const MAX_FIELDS: usize = 20;
const MAX_NAMES: usize = 5;
const MAX_VALUE: usize = 120;

/// Service, region, call, status and reason.
type Gap = [String; 5];

// Writing to a String cannot fail, so the results of `write!` are ignored below.
impl Copy {
    /// What is not in this copy, and why.
    pub fn coverage(&self) -> Result<String, AskError> {
        let _watch = Watch::answer()?;
        let mut text = String::new();
        let mut gaps: BTreeMap<Gap, Vec<String>> = BTreeMap::new();
        let mut query = self.db().prepare(
            "SELECT service, region, call, status, reason, parent FROM coverage
             WHERE status IN ('denied', 'failed', 'partial', 'blocked') ORDER BY 1, 2, 3, 4, 5, 6",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let gap = [
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ];
            let parents = gaps.entry(gap).or_default();
            parents.extend(row.get::<_, Option<String>>(5)?);
        }
        // `cloudlore sync` counts each resource.
        let count: usize = gaps.values().map(|parents| parents.len().max(1)).sum();
        let _ = if count == gaps.len() {
            writeln!(text, "## Did not work ({count})")
        } else {
            writeln!(text, "## Did not work ({count}, in {} lines)", gaps.len())
        };
        if gaps.is_empty() {
            let except = if self.has_no_tag_call()? {
                NO_TAG_CALL
            } else {
                ""
            };
            let _ = writeln!(text, "Nothing. Every planned call worked{except}.");
        }
        for ([service, region, call, status, reason], parents) in &gaps {
            let _ = write!(
                text,
                "- {}:{} in {}: {}",
                value(service),
                value(call),
                value(region),
                value(status)
            );
            if !reason.is_empty() {
                let _ = write!(text, ", {}", self.own_text(reason));
            }
            text.push_str(&for_names(parents));
        }
        self.left_out(&mut text)?;
        let _ = write!(text, "\n{}", self.footer()?);
        Ok(text)
    }

    fn left_out(&self, text: &mut String) -> Result<(), AskError> {
        // What was not asked on purpose. The reason is the same in every region.
        let mut query = self.db().prepare(
            "SELECT DISTINCT service, call, reason, status = 'left_behind', coalesce(parent, '')
             FROM coverage WHERE status = 'skipped' OR status = 'left_behind' ORDER BY 1, 2, 3, 5",
        )?;
        let mut rows = query.query([])?;
        let (mut skipped, mut behind) = (String::new(), String::new());
        let mut tags = String::new();
        // One line for each call and reason, with the resources that it is about.
        let mut lines: Vec<(bool, [String; 3], Vec<String>)> = Vec::new();
        while let Some(row) = rows.next()? {
            let what = [row.get(0)?, row.get(1)?, row.get(2)?];
            let is_behind: bool = row.get(3)?;
            let parent: String = row.get(4)?;
            let parent = Some(parent).filter(|parent| !parent.is_empty());
            match lines
                .iter_mut()
                .rev()
                .take(2)
                .find(|line| line.0 == is_behind && line.1 == what)
            {
                Some((.., parents)) => parents.extend(parent),
                None => lines.push((is_behind, what, parent.into_iter().collect())),
            }
        }
        for (is_behind, [service, call, reason], mut parents) in lines {
            // The same one can be in several regions.
            parents.dedup();
            // Nobody left this one out. It is no gap, because there is another way to the tags.
            let is_tags = service == TAG_SERVICE;
            let list = match (is_behind, is_tags) {
                (true, _) => &mut behind,
                (false, true) => &mut tags,
                (false, false) => &mut skipped,
            };
            let reason = self.own_text(&reason);
            let _ = write!(list, "- {}:{}: {reason}", value(&service), value(&call));
            if !parents.is_empty() {
                let mut names = String::new();
                ask::list(
                    &mut names,
                    parents.iter().map(|one| value(one)),
                    ask::MAX_FEW,
                );
                let stop = if reason.ends_with('.') { "" } else { "." };
                let _ = write!(list, "{stop} This is about {}.", names.trim_end());
            }
            list.push('\n');
        }
        let not_read = bullets(
            not_read_in(self.meta("not_read")?.as_deref())
                .iter()
                .map(|(kind, count)| format!("{} {count}", value(&cut(kind, MAX_VALUE)))),
        );
        let not_found = bullets(
            not_found_in(self.meta("not_found")?.as_deref())
                .iter()
                .map(|arn| value(arn)),
        );
        let services = bullets(
            strings_in(self.meta(crate::database::NOT_ASKED)?.as_deref())
                .iter()
                .map(|name| value(name)),
        );
        for (title, list) in [
            ("Services that `--only` left out", services),
            (
                "Did not work, but nothing in this copy is missing for it",
                tags,
            ),
            ("Left out on purpose", skipped),
            ("Belongs to something that was deleted", behind),
            ("Types that AWS lists and cloudlore does not read", not_read),
            ("Listed by AWS, but not in this copy", not_found),
        ] {
            if !list.is_empty() {
                let _ = write!(text, "\n## {title}\n{list}");
            }
        }
        // In every region the same. There are many, so the file has them.
        let sql = "SELECT count(DISTINCT service || ':' || call) FROM coverage
            WHERE status = 'not_supported' AND instr(reason, ?1) = 1";
        let count: i64 = self
            .db()
            .query_row(sql, [NOT_COLLECTED], |row| row.get(0))?;
        if count > 0 {
            let _ = writeln!(
                text,
                "\n## Not collected ({count})\nCalls that would show more of the account. \
                 COVERAGE.md in the copy lists them, with what each would show."
            );
        }
        Ok(())
    }

    /// What is different from the copy before this one.
    pub fn diff(&self) -> Result<String, AskError> {
        let _watch = Watch::answer()?;
        let Some(since) = self.meta(CHANGES_SINCE)? else {
            // The note is about a copy before this one, so there was one.
            let why = if self.meta(COMPARED)?.is_some() {
                "Nothing was compared, because the copy before this one could not be read, or was \
                 of another account."
            } else {
                "There is nothing to compare with. This is the first copy in this folder, or the \
                 one before was of another account."
            };
            return Ok(format!(
                "{why} The next sync compares.\n\n{}",
                self.footer()?
            ));
        };
        let mut query = self.db().prepare(
            "SELECT change, id, service || '/' || type || '/' || name, field, before, after
             FROM changes ORDER BY service, type, name, id, rowid",
        )?;
        let mut rows = query.query([])?;
        // By kind of change, then the resources in order, with their fields.
        let mut all: BTreeMap<String, Vec<(String, String, Vec<String>)>> = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let (id, label): (String, String) = (row.get(1)?, row.get(2)?);
            let resources = all.entry(row.get(0)?).or_default();
            if resources.last().is_none_or(|(last, ..)| *last != id) {
                resources.push((id, label, Vec::new()));
            }
            let field: Option<String> = row.get(3)?;
            if let (Some(field), Some((.., fields))) = (field, resources.last_mut()) {
                let show = |text: Option<String>| match text {
                    Some(text) if text.is_empty() => "empty".to_owned(),
                    Some(text) => value(&cut(&text, MAX_VALUE + 6)),
                    None => "nothing".to_owned(),
                };
                let (old, new) = match (row.get(4)?, row.get(5)?) {
                    (Some(old), Some(new)) => {
                        let (old, new): (String, String) = (old, new);
                        let (old, new) = cut_at_difference(&old, &new, MAX_VALUE);
                        (Some(old), Some(new))
                    }
                    one => one,
                };
                let (old, new) = (show(old), show(new));
                fields.push(format!("{}: {old} -> {new}", value(&field)));
            }
        }
        let counted = all.iter().flat_map(|(what, resources)| {
            resources
                .iter()
                .map(|(id, ..)| (what.as_str(), id.as_str()))
        });
        let mut text = format!(
            "Since the copy of {}: {}.\n",
            value(&since),
            match summary(counted) {
                _ if since == UNKNOWN => "nothing was compared".to_owned(),
                Some(changes) => changes,
                None => "no changes".to_owned(),
            }
        );
        for (what, title) in [
            (What::Added, "Added"),
            (
                What::MaybeAdded,
                "Maybe added. A call that finds these did not work before",
            ),
            (What::Gone, "Gone"),
            (
                What::MaybeGone,
                "Maybe gone. A call that finds these did not work now",
            ),
            (What::Changed, "Changed"),
        ] {
            let Some(resources) = all.get(what.text()) else {
                continue;
            };
            let _ = writeln!(text, "\n## {title} ({})", resources.len());
            for (id, label, fields) in resources.iter().take(MAX_RESOURCES) {
                let _ = writeln!(text, "- {}, {}", value(label), value(id));
                for field in fields.iter().take(MAX_FIELDS) {
                    let _ = writeln!(text, "  - {field}");
                }
                more(&mut text, "  ", fields.len(), MAX_FIELDS);
            }
            more(&mut text, "", resources.len(), MAX_RESOURCES);
        }
        text.push('\n');
        for note in strings_in(self.meta(CHANGES_NOTES)?.as_deref()) {
            let _ = writeln!(text, "{}", self.own_text(&note));
        }
        text.push_str(
            "A hidden value that changed does not show here, and neither does another order in \
             most lists.\n\n",
        );
        Ok(text + &self.footer()?)
    }
}

fn more(text: &mut String, indent: &str, count: usize, max: usize) {
    if count > max {
        let _ = writeln!(
            text,
            "{indent}- and {} more, see the table `changes` with `cloudlore sql`",
            count - max
        );
    }
}

fn for_names(names: &[String]) -> String {
    let shown: Vec<String> = names
        .iter()
        .take(MAX_NAMES)
        .map(|name| value(name))
        .collect();
    match (shown.is_empty(), names.len().saturating_sub(MAX_NAMES)) {
        (true, _) => "\n".to_owned(),
        (_, 0) => format!(", for {}\n", shown.join(", ")),
        (_, more) => format!(", for {} and {more} more\n", shown.join(", ")),
    }
}

fn bullets(lines: impl Iterator<Item = String>) -> String {
    lines.fold(String::new(), |mut all, line| {
        let _ = writeln!(all, "- {line}");
        all
    })
}
