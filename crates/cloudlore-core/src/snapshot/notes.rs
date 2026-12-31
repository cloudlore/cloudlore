//! Sentences about a copy, and the lists in `meta` that they come from.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;

use super::MAX_LOST;
use crate::markdown;

/// How many types a note about the copy before names.
const MAX_SHRUNK: usize = 10;

/// The types that the account has and cloudlore does not read, with how many of each. Older copies
/// do not know, and neither does one where that call failed.
pub(crate) fn not_read_in(text: Option<&str>) -> BTreeMap<String, u64> {
    let all = text.and_then(|text| serde_json::from_str(text).ok());
    let Some(Value::Object(all)) = all else {
        return BTreeMap::new();
    };
    all.into_iter()
        .filter_map(|(kind, count)| Some((kind, count.as_u64().filter(|count| *count > 0)?)))
        .collect()
}

/// The ARNs that AWS lists and that are not in the copy, though cloudlore reads their types.
pub(crate) fn not_found_in(text: Option<&str>) -> Vec<String> {
    strings_in(text)
}

/// A sentence that says how many there are. Empty if there are none.
pub(crate) fn not_found_note(text: Option<&str>) -> String {
    let all = not_found_in(text);
    // The last one can be `and 12 more`.
    let more = |last: &String| {
        let count = last.strip_prefix("and ")?.strip_suffix(" more")?;
        count.parse::<usize>().ok()
    };
    let count = match all.last().and_then(more) {
        Some(more) => all.len() - 1 + more,
        None => all.len(),
    };
    let what = match count {
        0 => return String::new(),
        1 => "1 more resource that is",
        _ => &format!("{count} more resources that are"),
    };
    format!(
        " AWS lists {what} not in this copy, see COVERAGE.md. They may be deleted recently, or \
         cloudlore missed them."
    )
}

/// A sentence that names the types that shrank a lot.
pub(super) fn shrunk_note(all: &[String]) -> Option<String> {
    let mut shown = all
        .iter()
        .take(MAX_SHRUNK)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if all.len() > MAX_SHRUNK {
        let _ = write!(shown, " and {} more types", all.len() - MAX_SHRUNK);
    }
    (!all.is_empty()).then(|| {
        format!(
            "Far fewer than in the copy before this one: {shown}. They may be deleted, or AWS left \
             them out."
        )
    })
}

/// `what` says what happened to these calls.
pub(super) fn gone_note(what: &str, all: &[String]) -> Option<String> {
    let shown = all.iter().take(MAX_LOST).cloned().collect::<Vec<_>>();
    let more = if all.len() > MAX_LOST {
        format!(" and {} more", all.len() - MAX_LOST)
    } else {
        String::new()
    };
    (!all.is_empty()).then(|| {
        format!(
            "The copy before this one had answers {what} now: {}{more}.",
            shown.join(", ")
        )
    })
}

/// A list of texts in `meta`.
pub(crate) fn strings_in(text: Option<&str>) -> Vec<String> {
    let all = text.and_then(|text| serde_json::from_str(text).ok());
    let Some(Value::Array(all)) = all else {
        return Vec::new();
    };
    let arns = all.iter().filter_map(Value::as_str);
    arns.map(str::to_owned).collect()
}

/// Where a sync looked. `region` can be several, separated by commas. A bucket can be in another
/// region, but nothing else there was read.
pub(crate) fn places<'a>(region: Option<&str>, called: impl Iterator<Item = &'a str>) -> String {
    let mut called: Vec<&str> = called
        .filter(|place| !place.is_empty() && (region.is_none() || *place == "global"))
        .collect();
    called.extend(region.iter().flat_map(|all| all.split(',')));
    // The regions first.
    called.sort_by_key(|place| (*place == "global", *place));
    called.dedup();
    let mut called: Vec<String> = called.into_iter().map(markdown::value).collect();
    match (called.pop(), called.join(", ")) {
        (None, _) => "an unknown region".to_owned(),
        (Some(only), before) if before.is_empty() => only,
        (Some(last), before) => format!("{before} and {last}"),
    }
}
