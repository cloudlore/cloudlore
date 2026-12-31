//! Finds values in answers, and fills them into templates.

use cloudlore_core::{Hider, values_at};
use serde_json::Value;

use crate::rules::Call;

/// `.` is the value itself.
fn at<'a>(value: &'a Value, path: &str) -> Vec<&'a Value> {
    if path == "." {
        vec![value]
    } else {
        values_at(value, path)
    }
}

pub(crate) fn text_at<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    let text = at(value, path).into_iter().next()?.as_str()?;
    (!text.is_empty()).then_some(text)
}

/// A friendlier name, mostly from a tag. Names are not hidden, so one with a secret in it is not
/// used.
pub(super) fn title<'a>(hider: &Hider, value: &'a Value, path: Option<&str>) -> Option<&'a str> {
    text_at(value, path?).filter(|title| hider.text(title).as_str() == *title)
}

pub(super) fn texts_at(value: &Value, paths: &[impl AsRef<str>]) -> Vec<String> {
    paths
        .iter()
        .flat_map(|path| at(value, path.as_ref()))
        .filter_map(|value| value.as_str())
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The items of a list. XML services write an empty list as an empty text.
pub(crate) fn items<'a>(answer: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut items = at(answer, path);
    items.retain(|item| item.as_str().is_none_or(|text| !text.trim().is_empty()));
    items
}

/// The ARN with the name of the parent in it, as in `service/<cluster>/<name>`. Nothing if it has one
/// already.
pub(super) fn with_parent(arn: &str, parent: &str) -> Option<String> {
    let (start, name) = arn
        .split_once('/')
        .filter(|(_, rest)| !rest.contains('/'))?;
    let parent = parent.rsplit('/').next()?;
    Some(format!("{start}/{parent}/{name}"))
}

/// Fills in each `{name}` once, so that a value with braces in it cannot add another one.
/// Returns nothing if one has no value.
pub(super) fn fill<'a>(template: &str, value: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    let mut parts = template.split('{');
    let mut filled = parts.next()?.to_owned();
    for part in parts {
        let (name, rest) = part.split_once('}')?;
        filled.push_str(value(name)?);
        filled.push_str(rest);
    }
    Some(filled)
}

pub(super) fn join_path(call: &Call, path: &str) -> String {
    format!("{}.{path}", call.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_filled_once() {
        let value = |name: &str| match name {
            "a" => Some("{b}"),
            "b" => Some("x"),
            _ => None,
        };
        assert_eq!(fill("arn:{a}/{b}/c", value).as_deref(), Some("arn:{b}/x/c"));
        assert_eq!(fill("arn:{a}/{missing}", value), None);
    }
}
