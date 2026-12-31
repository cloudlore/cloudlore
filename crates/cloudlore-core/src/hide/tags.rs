//! Tags: hiding the ones with the name of a secret, and turning a list of them into a map.

use serde_json::{Map, Value};

use super::{HIDDEN, Hider};
use crate::path::values_at;

impl Hider {
    pub(super) fn hide_named_tags(&self, tags: &mut Value) {
        let Value::Object(tags) = tags else { return };
        // This can be a map of tags too, so a value that is not there must not be added.
        if let Some((name, value)) = pair(tags)
            && let Some(item) = tags.get(value)
            && self.is_secret_in(name, item)
            && !names_kms_key(name, item)
        {
            tags.insert(value.to_owned(), HIDDEN.into());
        }
        // Also for a pair, because it may be a map of tags after all.
        for (name, value) in tags.iter_mut() {
            if self.is_secret_in(name, value) && !names_kms_key(name, value) {
                *value = HIDDEN.into();
            }
        }
    }
}

/// Whether a tag such as `encryption-key` only says which KMS key something uses.
fn names_kms_key(tag: &str, value: &Value) -> bool {
    let Some(text) = value.as_str() else {
        return false;
    };
    let is_arn = text.starts_with("arn:aws") && text.split(':').nth(2) == Some("kms");
    tag.to_lowercase().ends_with("key")
        && (is_arn || text.starts_with("alias/"))
        && !text.contains(char::is_whitespace)
}

/// The tag's name, and the key that holds its value. Some services add more fields, such as the
/// resource the tag belongs to. Only for an item of a list: a map can have a tag called `Key`.
fn pair(tag: &Map<String, Value>) -> Option<(&str, &'static str)> {
    for (name, value) in [("Key", "Value"), ("key", "value"), ("TagKey", "TagValue")] {
        if (tag.contains_key(value) || tag.len() == 1)
            && let Some(Value::String(name)) = tag.get(name)
        {
            return Some((name, value));
        }
    }
    None
}

/// Some services return tags as a list of name and value pairs. Turns both ways into one map.
pub(super) fn tag_map(config: &Value, path: &str) -> Map<String, Value> {
    let (parents, field) = match path.rsplit_once('.') {
        Some((parents, field)) => (values_at(config, parents), field),
        None => (vec![config], path),
    };
    let mut all = Map::new();
    for tags in parents.into_iter().filter_map(|parent| parent.get(field)) {
        let (list, is_list) = match tags {
            Value::Array(list) => (list.as_slice(), true),
            // XML does not say that a single `<Tag>` is a list.
            one => (std::slice::from_ref(one), field == "Tag"),
        };
        for tag in list.iter().filter_map(Value::as_object) {
            match pair(tag).filter(|_| is_list) {
                Some((name, value)) => {
                    let value = tag.get(value).cloned().unwrap_or_else(|| "".into());
                    all.insert(name.to_owned(), value);
                }
                None => all.extend(tag.clone()),
            }
        }
    }
    all
}
