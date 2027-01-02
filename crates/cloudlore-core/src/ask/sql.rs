//! Runs a query of the user, which can only read, and says what its rows leave out.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::params;
use serde_json::Value;

use super::patterns::is_indirect;
use super::text::{cell, json, list};
use super::types::service_in;
use super::{AskError, Copy, MAX_FEW, MAX_TIME, MAX_WHO, POLICY_KINDS, Watch};
use crate::markdown::{cut, value};
use crate::on_its_own::OUTSIDE;
use crate::pages;

const MAX_ROWS: usize = 200;
const MAX_CELL: usize = 2000;
const MAX_OUTPUT: usize = 40_000;
/// One value that a query makes.
const MAX_BYTES: i32 = 10_000_000;
/// All memory of a query.
const MAX_MEMORY: i64 = 500_000_000;

impl Copy {
    /// Runs one query that can only read. Without one, says what can be asked.
    pub fn sql(mut self, query: Option<&str>) -> Result<String, AskError> {
        let Some(sql) = query.map(str::trim).filter(|sql| !sql.is_empty()) else {
            return Ok(format!("{}\n{}", pages::database_guide(), self.footer()?));
        };
        // A little later than SQLite itself, which can still say it for most queries.
        let _watch = Watch::start(
            MAX_TIME + Duration::from_secs(1),
            AskError::TooSlow.to_string(),
        )?;
        let footer = self.unseen_in_sql(sql)? + &self.footer()?;
        self.db.pragma_update(None, "hard_heap_limit", MAX_MEMORY)?;
        // A large sort would else go to a file, which has no limit.
        self.db.pragma_update(None, "temp_store", "MEMORY")?;
        self.db.authorizer(Some(only_reading))?;
        self.db.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_BYTES)?;
        let start = Instant::now();
        let handler = move || start.elapsed() > MAX_TIME;
        self.db.progress_handler(10_000, Some(handler))?;
        let error = |error: rusqlite::Error| match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::OperationInterrupted) => AskError::TooSlow,
            _ => AskError::Query(error),
        };
        let mut query = self.db.prepare(sql).map_err(error)?;
        let columns: Vec<String> = query.column_names().map(value).collect();
        let mut out = columns.join(" | ") + "\n";
        let mut rows = query.query(params![]).map_err(error)?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(error)? {
            if count == MAX_ROWS || out.len() > MAX_OUTPUT {
                let _ = writeln!(
                    out,
                    "Only the first {count} rows. Narrow the query for more."
                );
                return Ok(out + &footer);
            }
            count += 1;
            let mut cells = Vec::with_capacity(columns.len());
            for column in 0..columns.len() {
                cells.push(match cell(row.get_ref(column).map_err(error)?) {
                    // JSON stays readable. Other texts cannot pass for two cells or lines.
                    Value::String(text) => match serde_json::from_str::<Value>(&text) {
                        Ok(inner @ (Value::Object(_) | Value::Array(_))) => {
                            cut(&json(&inner), MAX_CELL).into_owned()
                        }
                        _ => value(&cut(&text, MAX_CELL)),
                    },
                    other => other.to_string(),
                });
            }
            let _ = writeln!(out, "{}", cells.join(" | "));
        }
        let _ = writeln!(out, "{count} row{}", if count == 1 { "" } else { "s" });
        Ok(out + &footer)
    }

    /// A setting that nobody could read is `null` in the database, as if it was not set.
    fn unread_in_sql(&self, sql: &str) -> Result<String, AskError> {
        let words: HashSet<&str> = sql.split(|c: char| !c.is_alphanumeric()).collect();
        // A query for the answer of one call shows no other.
        let mut calls = self
            .gaps
            .types()
            .into_iter()
            .flat_map(BTreeMap::values)
            .flatten();
        let mut names_call = calls.any(|call| words.contains(call.as_str()));
        let (is_about_config, is_about_tags) = (has_config(sql), has_word(sql, "tags"));
        let is_quoted = |name: &str| sql.contains(&format!("'{name}'"));
        let is_type_named =
            |kind: &str| is_quoted(kind) || kind.split('/').nth(1).is_some_and(is_quoted);
        let here = self.counts()?;
        let types = || self.gaps.types().into_iter().flatten();
        let known = || types().map(|(kind, _)| kind).chain(here.keys());
        let has_type = known().any(|kind| is_type_named(kind));
        let has_service = known().any(|kind| is_quoted(service_in(kind)));
        let is_asked = |kind: &str| {
            // Without resources, there is no `null` to explain.
            here.contains_key(kind)
                && match (has_type, has_service) {
                    (true, _) => is_type_named(kind),
                    (false, true) => is_quoted(service_in(kind)),
                    (false, false) => true,
                }
        };
        let asked: Vec<_> = types().filter(|(kind, _)| is_asked(kind)).collect();
        let mut query = self.db.prepare(
            "SELECT service, call, status, count(DISTINCT parent) FROM coverage
             WHERE status IN ('denied', 'failed', 'partial', 'blocked')
             GROUP BY 1, 2, 3 ORDER BY 1, 2, 3",
        )?;
        let mut rows = query.query([])?;
        let mut all = Vec::new();
        while let Some(row) = rows.next()? {
            let (service, call): (String, String) = (row.get(0)?, row.get(1)?);
            let is_null = |(kind, calls): &(&String, &Vec<String>)| {
                // Some answers have the tags among the settings, or the call for all types has them.
                let has_tag_call = calls.iter().any(|call| call.contains("Tag"));
                let can_have_tags = is_about_tags && (!has_tag_call || call.contains("Tag"));
                let is_its_call = service_in(kind) == service && calls.contains(&call);
                is_its_call && (is_about_config || can_have_tags)
                    || service == "tag" && is_about_tags && !has_tag_call
            };
            let is_named = words.contains(call.as_str());
            names_call |= is_named;
            if !(is_named || asked.iter().any(is_null)) {
                continue;
            }
            let status = value(&row.get::<_, String>(2)?);
            let whom = match row.get(3)? {
                0 => String::new(),
                1 => " for 1 resource".to_owned(),
                count => format!(" for {count} resources"),
            };
            let what = format!("{}:{} {status}{whom}", value(&service), value(&call));
            all.push((is_named, what));
        }
        if names_call {
            all.retain(|(is_named, _)| *is_named);
        }
        if all.is_empty() {
            return Ok(String::new());
        }
        let mut text = "NOT READ, so null can also mean unknown: ".to_owned();
        let is_broad = !has_type && !has_service;
        let max = if is_broad { MAX_WHO } else { MAX_FEW };
        list(&mut text, all.into_iter().map(|(_, what)| what), max);
        Ok(text)
    }

    /// Whoever asks the links in SQL gets no row where something uses a resource unseen.
    fn unseen_in_sql(&self, sql: &str) -> Result<String, AskError> {
        let mut text = self.unread_in_sql(sql)?;
        let sql = sql.to_lowercase();
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let words: HashSet<&str> = sql.split(|c| !is_word(c)).collect();
        let has = |names: &[&str]| names.iter().any(|name| words.contains(name));
        let is_about_links = has(&["links", "connections", "access", "policy_arns"]);
        // `unused` has these policies in `maybe_used_by`.
        if is_about_links {
            text.push_str(&self.named_indirectly()?);
        }
        let is_about_use = has(&["unused", "not_used"]);
        if is_about_use {
            let _ = writeln!(text, "{OUTSIDE}");
        }
        let kinds: BTreeSet<&str> = self.unseen.rows().map(|(kind, _)| kind).collect();
        if !is_about_links && !is_about_use || kinds.is_empty() {
            return Ok(text);
        }
        let kinds = if kinds.contains("*") {
            "any type".to_owned()
        } else {
            // In quotes, because `service` and `group` are also words of SQL.
            let is_named = |kind: &str| sql.contains(&format!("'{kind}'"));
            let has_type =
                |kind: &&&str| is_named(kind) || kind.split('/').nth(1).is_some_and(is_named);
            let has_service = |kind: &&&str| is_named(service_in(kind));
            let mut first: Vec<&str> = kinds.iter().filter(has_type).copied().collect();
            if first.is_empty() {
                first = kinds.iter().filter(has_service).copied().collect();
            }
            let more = kinds.len() - first.len();
            let mut names = String::new();
            if first.is_empty() {
                list(&mut names, kinds.into_iter().map(value), MAX_FEW);
            } else {
                list(&mut names, first.into_iter().map(value), MAX_FEW);
                if more > 0 {
                    names = format!("{} and {more} more types", names.trim_end());
                }
            }
            names.trim_end().to_owned()
        };
        let place = if self.unseen.has_no_table {
            "entry `use_not_read` in `meta`"
        } else {
            "table `use_not_read`"
        };
        let _ = writeln!(
            text,
            "Not all use is read for {kinds}. The {place} says why."
        );
        Ok(text)
    }

    /// The things in policies that lead to a resource of which this copy does not know the name.
    fn named_indirectly(&self) -> Result<String, AskError> {
        let sql = format!(
            "SELECT DISTINCT to_ref FROM links WHERE to_id IS NULL AND kind IN {POLICY_KINDS}
             ORDER BY 1"
        );
        let mut query = self.db.prepare(&sql)?;
        let rows = query.query_map([], |row| row.get::<_, String>(0))?;
        let mut all: Vec<String> = rows.collect::<rusqlite::Result<_>>()?;
        all.retain(|to_ref| is_indirect(to_ref));
        if all.is_empty() {
            return Ok(String::new());
        }
        let mut names = String::new();
        list(
            &mut names,
            all.iter().map(|to| value(&cut(to, 300))),
            MAX_FEW,
        );
        Ok(format!(
            "Policies name these, and this copy does not have what is behind them, so a query by \
             resource misses them: {}. `cloudlore used-by` shows them for each resource that they \
             can lead to.\n",
            names.trim_end()
        ))
    }
}

/// Whether a query shows the settings or tags of resources, by name or with all columns.
fn has_config(sql: &str) -> bool {
    let sql = sql.to_lowercase();
    // Not `count(*)` or a product.
    let is_all = |(at, _): (usize, &str)| {
        let before = sql[..at].trim_end();
        ["select", "distinct", ",", "."]
            .iter()
            .any(|end| before.ends_with(end))
    };
    has_word(&sql, "config") || has_word(&sql, "resources") && sql.match_indices('*').any(is_all)
}

fn has_word(sql: &str, name: &str) -> bool {
    sql.split(|c: char| !c.is_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case(name))
}

/// `query_only` and the read-only file already stop changes to the copy. This also stops reading
/// or writing any other file.
fn only_reading(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Recursive => {
            Authorization::Allow
        }
        AuthAction::Function { function_name }
            if !function_name.eq_ignore_ascii_case("load_extension") =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}
