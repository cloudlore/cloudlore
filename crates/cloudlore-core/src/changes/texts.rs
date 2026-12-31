//! How a value that changed is written down.

use serde_json::Value;

use crate::markdown::{cut_at_difference, spelled_out, value};

/// The rest of a longer value is left out.
pub(super) const MAX_VALUE: usize = 300;
/// `diff` shows this much of it.
pub(super) const SHOWN: usize = 120;
/// Items of a list in a value that is too long.
const MAX_LIST: usize = 2;

/// As `diff` shows it, apart from the escapes.
pub(super) fn plain(value: &Value) -> String {
    match value {
        // These are its own words for no value.
        Value::String(text) if text != "nothing" && text != "empty" => text.clone(),
        other => other.to_string(),
    }
}

/// A value that only one of the copies has. If it is long, its short fields come first, so that a
/// policy statement with many actions still shows its effect and who it is for.
pub(super) fn alone(value: &Value) -> String {
    let is_long = |text: &str, max: usize| text.chars().nth(max).is_some();
    let text = plain(value);
    if !is_long(&text, SHOWN) || value.is_string() {
        return text;
    }
    let text = short_first(value, usize::MAX);
    if is_long(&text, MAX_VALUE) {
        short_first(value, MAX_LIST)
    } else {
        text
    }
}

/// As JSON with the short fields first, and with only the first `max` items of each list.
fn short_first(value: &Value, max: usize) -> String {
    match value {
        Value::Array(items) => {
            let mut shown: Vec<String> = items
                .iter()
                .take(max)
                .map(|item| short_first(item, max))
                .collect();
            let more = items.len().saturating_sub(max);
            if more > 0 {
                shown.push(format!("\"and {more} more\""));
            }
            format!("[{}]", shown.join(","))
        }
        Value::Object(fields) => {
            let mut fields: Vec<(&String, &Value)> = fields.iter().collect();
            fields.sort_by_key(|(_, value)| value.to_string().len());
            let field = |(name, value): (&String, &Value)| {
                format!("{}:{}", Value::from(name.as_str()), short_first(value, max))
            };
            let fields: Vec<String> = fields.into_iter().map(field).collect();
            format!("{{{}}}", fields.join(","))
        }
        other => other.to_string(),
    }
}

/// Two different values as texts that also look different in `diff`.
pub(super) fn both(old: &Value, new: &Value) -> (String, String) {
    let (mut before, mut after) = (plain(old), plain(new));
    // Such as a number that is a text now.
    if before == after {
        (before, after) = (old.to_string(), new.to_string());
    }
    let (before, after) = cut_at_difference(&before, &after, MAX_VALUE);
    let shown = cut_at_difference(&before, &after, SHOWN);
    if value(&shown.0) == value(&shown.1) {
        // Only characters differ that `value` shows as others.
        (spelled_out(&before), spelled_out(&after))
    } else {
        (before, after)
    }
}
