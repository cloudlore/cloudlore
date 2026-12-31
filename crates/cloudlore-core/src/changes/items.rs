//! What says which item of a list is which.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::hide::HIDDEN;

/// Items of a list in something new or gone that get a line each.
const MAX_LINES: usize = 20;
/// Fields that say which item of a list changed, and characters of each.
const MAX_KEPT: usize = 4;
const MAX_KEPT_TEXT: usize = 60;

/// Whether a value is a list whose items need a line each, or has one that is not in a list itself.
/// Many items stay in one line, or they would push out everything else that changed.
pub(super) fn has_list(value: &Value) -> bool {
    match value {
        Value::Array(items) => (2..=MAX_LINES).contains(&items.len()),
        Value::Object(fields) => fields.values().any(has_list),
        _ => false,
    }
}

/// Whether `one` is a list with one item or none, if `list` has the others. XML writes it like that,
/// and so do policies, such as `"Action": "s3:Get*"`.
pub(super) fn is_list_of(one: &Value, list: &[Value]) -> bool {
    let is_none = one.is_null() || one.as_str() == Some("");
    let all = |is: fn(&Value) -> bool| (is(one) || is_none) && list.iter().all(is);
    !list.is_empty() && (all(Value::is_object) || all(Value::is_string))
}

/// See [`is_list_of`].
pub(super) fn items(one: &Value) -> &[Value] {
    if one.is_null() || one.as_str() == Some("") {
        &[]
    } else {
        std::slice::from_ref(one)
    }
}

/// The short fields of an item, as a name and a text. Of a list of texts, the first one and how many
/// there are, such as the actions of a policy.
fn short_fields(item: &Value) -> impl Iterator<Item = (&String, String)> {
    let fields = item.as_object().into_iter().flatten();
    fields.filter_map(|(name, value)| {
        let text = match value {
            Value::String(text) if !text.is_empty() && text != HIDDEN => text.clone(),
            Value::Number(_) | Value::Bool(_) => value.to_string(),
            Value::Array(all) if all.iter().all(Value::is_string) => {
                let first = all.first()?.as_str().filter(|text| *text != HIDDEN)?;
                match all.len() - 1 {
                    0 => first.to_owned(),
                    more => format!("{first} and {more} more"),
                }
            }
            _ => return None,
        };
        (text.len() <= MAX_KEPT_TEXT).then_some((name, text))
    })
}

/// How many of the items have each short field with the same value.
pub(super) fn common_fields<'a>(
    items: impl Iterator<Item = &'a Value>,
) -> HashMap<(&'a String, String), usize> {
    let mut all = HashMap::new();
    for field in items.flat_map(short_fields) {
        *all.entry(field).or_default() += 1;
    }
    all
}

/// What stayed the same in an item without an ID, such as `fromPort=22 toPort=22 ipProtocol=tcp`.
/// Without this, nobody could tell which rule changed. What only few items have comes first.
pub(super) fn kept(old: &Value, new: &Value, common: &HashMap<(&String, String), usize>) -> String {
    let mut fields: Vec<(&String, String)> = short_fields(old)
        .filter(|(name, _)| new.get(*name) == old.get(*name) && !common.is_empty())
        .collect();
    fields.sort_by_key(|field| (common.get(field).copied(), field.0.clone()));
    let fields = fields.iter().take(MAX_KEPT);
    let fields: Vec<String> = fields
        .map(|(name, text)| format!("{name}={text}"))
        .collect();
    fields.join(" ")
}

/// Whether two items with different IDs have at least as many fields with the same value as others.
pub(super) fn are_mostly_the_same(old: &Value, new: &Value) -> bool {
    let (Some(old), Some(new)) = (old.as_object(), new.as_object()) else {
        return false;
    };
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    let same = names
        .iter()
        .filter(|name| old.get(**name) == new.get(**name));
    let same = same.count();
    same > 0 && same * 2 >= names.len()
}

/// A field that tells the items of both lists apart, such as `Sid` or `GroupId`.
pub(super) fn identity(before: &[Value], after: &[Value]) -> Option<String> {
    let first = before.first().or(after.first())?.as_object()?;
    let ends = ["id", "arn", "name", "key"];
    let is_name = |name: &&String| {
        let lower = name.to_lowercase();
        ends.iter().any(|end| lower.ends_with(end))
    };
    let tells_apart = |name: &&String, all: &[Value]| {
        let ids: Option<HashSet<&str>> = all.iter().map(|item| item.get(*name)?.as_str()).collect();
        ids.is_some_and(|ids| ids.len() == all.len())
    };
    let mut names = first.keys().filter(is_name);
    names
        .find(|name| tells_apart(name, before) && tells_apart(name, after))
        .cloned()
}
