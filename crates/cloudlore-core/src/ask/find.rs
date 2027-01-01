//! The answer to `find`: resources by name, type, tag or setting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::Value;

use super::by_name::short_name;
use super::text::{Groups, cell, json, left_out, list};
use super::types::is_only_type;
use super::{
    AskError, Copy, MAX_LINES, MAX_LIST, MAX_NAMES, MAX_VALUE, MAX_WHO, Resource, Watch,
    check_length,
};
use crate::hide::HIDDEN;
use crate::markdown::{cut, value};

/// Different values of one setting that are worth showing.
const MAX_VALUES: usize = 5;

impl Copy {
    /// Resources by name, type, tag or setting. Without a text, what the copy has.
    pub fn find(&self, text: Option<&str>) -> Result<String, AskError> {
        let _watch = Watch::answer()?;
        let wanted = text.unwrap_or_default().trim();
        check_length([wanted].into_iter())?;
        let mut out = String::new();
        if wanted.is_empty() {
            self.overview(&mut out)?;
        } else {
            let kinds = self.of_types(|kind| is_only_type(wanted, kind), "1")?;
            if kinds.is_empty() {
                let other = self.other_name(wanted)?.map(|(_, note)| note);
                match &other {
                    Some(note) => out.push_str(note),
                    None => self.why_absent(&mut out, wanted, false)?,
                }
                if !self.search(&mut out, wanted)? && other.is_none() {
                    self.not_found(&mut out, wanted)?;
                }
            } else {
                self.unread(&mut out, wanted, false)?;
                for same in kinds.chunk_by(|a, b| (&a.service, &a.kind) == (&b.service, &b.kind)) {
                    self.whole_type(&mut out, same)?;
                }
                let named = self.resources("lower(name) = lower(?1)", wanted)?;
                if !named.is_empty() {
                    let _ = write!(out, "Also called {}: ", value(wanted));
                    list(&mut out, named.iter().map(Resource::label), MAX_NAMES);
                }
            }
        }
        out.push_str(&self.footer()?);
        Ok(out)
    }

    pub(super) fn overview(&self, out: &mut String) -> Result<(), AskError> {
        let found = self.counts()?;
        out.push_str("Resources of each type:\n");
        for (kind, count) in &found {
            let _ = writeln!(out, "- {} {count}", value(kind));
        }
        let read = self.gaps.types().into_iter().flat_map(BTreeMap::keys);
        let none: Vec<&String> = read.filter(|kind| !found.contains_key(*kind)).collect();
        // Of a service with a gap, nobody knows.
        let is_gap = |kind: &&String| self.gaps.may_miss(kind);
        let (unsure, none): (Vec<_>, Vec<_>) = none.into_iter().partition(is_gap);
        let (listed, none) = self.listed_by_aws(none)?;
        for (title, kinds) in [
            ("Read, but there are none", none),
            (
                "None found, but some calls to the service did not work",
                unsure,
            ),
            ("None found, but AWS lists some", listed),
        ] {
            if !kinds.is_empty() {
                let _ = write!(out, "{title}: ");
                list(out, kinds.iter().map(|kind| value(kind)), MAX_NAMES);
            }
        }
        let _ = writeln!(out, "Services in this copy: {}", self.services()?);
        Ok(())
    }

    /// The names of a type, and how often each setting has which value.
    fn whole_type(&self, out: &mut String, all: &[Resource]) -> Result<(), AskError> {
        let Some(first) = all.first() else {
            return Ok(());
        };
        let kind = value(&format!("{}/{}", first.service, first.kind));
        let _ = writeln!(out, "## {kind} ({})", all.len());
        list(out, all.iter().map(short_name), MAX_LIST);
        let mut settings: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        for resource in all {
            let mut found = BTreeSet::new();
            let (_, config) = self.config(resource)?;
            each_setting(&config, &mut "$".to_owned(), &mut |path, value| {
                found.insert((path.to_owned(), json(value)));
            });
            for (path, value) in found {
                let same = settings.entry(path).or_default().entry(value);
                same.or_default().push(short_name(resource));
            }
        }
        out.push_str("Settings in `config`, as value xhow many have it (and who, if few):\n");
        for (path, values) in settings.iter().take(2 * MAX_LINES) {
            let shown = if values.len() > MAX_VALUES {
                let example = values.keys().next().map_or("", String::as_str);
                let example = cut(example, MAX_VALUE);
                format!("{} different, such as {example}", values.len())
            } else {
                let each = values.iter().map(|(value, who)| {
                    let mut text = format!("{} x{}", cut(value, MAX_VALUE), who.len());
                    if who.len() <= MAX_WHO && who.len() < all.len() {
                        let _ = write!(text, " ({})", who.join(", "));
                    }
                    text
                });
                each.collect::<Vec<_>>().join(", ")
            };
            let _ = writeln!(out, "- {}: {shown}", value(path));
        }
        left_out(out, settings.len(), 2 * MAX_LINES);
        Ok(())
    }

    /// Says whether it found anything.
    fn search(&self, out: &mut String, wanted: &str) -> Result<bool, AskError> {
        let named = self.resources(
            "instr(lower(name), lower(?1)) OR instr(lower(id), lower(?1)) \
             OR instr(lower(service || '/' || type || '/' || name), lower(?1))",
            wanted,
        )?;
        if !named.is_empty() {
            let _ = writeln!(out, "By name or ARN ({}):", named.len());
            list(out, named.iter().map(Resource::label), MAX_LIST);
        }
        // A setting by its name or its value, which can be a whole list or object.
        let mut query = self.db.prepare(
            "SELECT r.id, t.fullkey, t.value FROM resources r, json_tree(r.config) t
             WHERE (instr(lower(t.atom), lower(?1)) OR instr(lower(t.key), lower(?1)))
             -- Its own name and ARN say nothing new. The names of AWS calls are not settings.
             AND coalesce(t.atom, '') NOT IN (r.name, r.id) AND NOT (t.path = '$' AND t.type IN ('object', 'array')) ORDER BY r.service, r.type, r.name, t.id",
        )?;
        let mut groups = Groups::default();
        let mut rows = query.query([wanted])?;
        while let Some(row) = rows.next()? {
            let Some(resource) = self.by_id(&row.get::<_, String>(0)?)? else {
                continue;
            };
            let atom = match cell(row.get_ref(2)?) {
                // Lists and objects arrive as text.
                Value::String(text) if text.starts_with(['{', '[']) => {
                    json(&serde_json::from_str(&text).unwrap_or(Value::String(text)))
                }
                other => json(&other),
            };
            let path = value(&row.get::<_, String>(1)?);
            groups.add(format!("{path} = {}", cut(&atom, 300)), resource.label());
        }
        if !groups.is_empty() {
            out.push_str("In settings and tags:\n");
            groups.write(out);
        }
        let hidden = self.has_hidden()?;
        if hidden > 0 {
            let _ = writeln!(
                out,
                "Not searched: hidden values, such as those of environment variables and DNS records. \
                 {hidden} resources have some, shown as `{HIDDEN}`."
            );
        }
        Ok(!named.is_empty() || !groups.is_empty())
    }

    /// How many resources have a hidden value.
    fn has_hidden(&self) -> rusqlite::Result<i64> {
        let sql = "SELECT count(*) FROM resources WHERE instr(config, ?1) OR instr(tags, ?1)";
        self.db.query_row(sql, [HIDDEN], |row| row.get(0))
    }
}

/// Every single value in `config`, with its path. All items of a list have the same path.
fn each_setting(config: &Value, path: &mut String, found: &mut dyn FnMut(&str, &Value)) {
    let length = path.len();
    match config {
        Value::Object(map) if !map.is_empty() => {
            for (name, inner) in map {
                path.push('.');
                path.push_str(name);
                each_setting(inner, path, found);
                path.truncate(length);
            }
        }
        Value::Array(list) if !list.is_empty() => {
            path.push_str("[]");
            for inner in list {
                each_setting(inner, path, found);
            }
            path.truncate(length);
        }
        single => found(path, single),
    }
}
