//! Writes lists, groups of lines and JSON for the answers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rusqlite::types::ValueRef;
use serde_json::Value;

use super::{MAX_LINES, MAX_NAMES};
use crate::markdown::is_invisible;

/// Lines that say the same about several resources, in the order they were found.
#[derive(Default)]
pub(super) struct Groups {
    order: Vec<String>,
    names: BTreeMap<String, (Vec<String>, BTreeSet<String>)>,
}

impl Groups {
    pub(super) const fn new() -> Self {
        Self {
            order: Vec::new(),
            names: BTreeMap::new(),
        }
    }

    pub(super) fn add(&mut self, what: String, name: String) {
        let (list, seen) = self.names.entry(what.clone()).or_default();
        if list.is_empty() {
            self.order.push(what);
        }
        // There can be thousands, so this does not search the list.
        if seen.insert(name.clone()) {
            list.push(name);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub(super) fn write(&self, text: &mut String) {
        for what in self.order.iter().take(MAX_LINES) {
            let names = self.names.get(what).map(|(list, _)| list.as_slice());
            let _ = write!(text, "- {what}: ");
            list(text, names.unwrap_or_default().iter().cloned(), MAX_NAMES);
        }
        left_out(text, self.order.len(), MAX_LINES);
    }
}

/// JSON in one line, without characters that a person cannot see.
pub(super) fn json(value: &Value) -> String {
    let text = value.to_string();
    text.chars()
        .map(|c| {
            if c.is_control() || is_invisible(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

pub(super) fn cell(cell: ValueRef<'_>) -> Value {
    match cell {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(number) => number.into(),
        ValueRef::Real(number) => number.into(),
        ValueRef::Text(text) => String::from_utf8_lossy(text).into(),
        ValueRef::Blob(bytes) => format!("{} bytes", bytes.len()).into(),
    }
}

pub(crate) fn list(text: &mut String, names: impl Iterator<Item = String>, max: usize) {
    let names: Vec<String> = names.collect();
    let shown = names.iter().take(max).cloned().collect::<Vec<_>>();
    text.push_str(&shown.join(", "));
    if names.len() > max {
        let _ = write!(text, " and {} more", names.len() - max);
    }
    text.push('\n');
}

/// A title and its lines, which end with a new line. Nothing if there are none.
pub(super) fn write_lines(text: &mut String, title: &str, lines: &[String]) {
    if !lines.is_empty() {
        let _ = writeln!(text, "{title}");
        for line in lines.iter().take(MAX_LINES) {
            let _ = write!(text, "- {line}");
        }
        left_out(text, lines.len(), MAX_LINES);
    }
}

pub(super) fn left_out(text: &mut String, all: usize, max: usize) {
    if all > max {
        let _ = writeln!(
            text,
            "- {} more lines left out. Get them with `cloudlore sql`.",
            all - max
        );
    }
}
