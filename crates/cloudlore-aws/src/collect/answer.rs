//! The answer to one call, put together from its pages.

use std::collections::BTreeMap;

use cloudlore_core::{Status, change_at, values_at};
use serde_json::{Map, Value};

use super::paths::items;
use crate::client::CallError;
use crate::rules::{Call, Service};

/// The merged pages of one call.
pub(super) struct Answer {
    pub(super) value: Value,
    pub(super) status: Status,
    pub(super) reason: String,
    /// Why there is no answer.
    pub(super) error: Option<CallError>,
    /// There may be more pages that nobody read.
    pub(super) is_cut_short: bool,
    /// Most of the JSON in it could not be read.
    pub(super) is_unclear: bool,
}

impl Answer {
    pub(super) fn is_gone(&self) -> bool {
        self.error.as_ref().is_some_and(CallError::is_gone)
    }

    /// Nothing more to ask, and nothing unreadable.
    pub(super) fn ended(value: Value, status: Status) -> Self {
        Self {
            value,
            status,
            reason: String::new(),
            error: None,
            is_cut_short: false,
            is_unclear: false,
        }
    }

    /// Keeps the pages before the one that did not work.
    pub(super) fn cut_short(value: Value, reason: String) -> Self {
        Self {
            value,
            status: Status::Partial,
            reason,
            error: None,
            is_cut_short: true,
            is_unclear: false,
        }
    }

    /// All pages were read. `opened` says for each path how much JSON could be read, and how much
    /// not.
    pub(super) fn all_pages(value: Value, opened: &BTreeMap<&str, (usize, usize)>) -> Self {
        let bad = opened.iter().filter(|(_, (_, bad))| *bad > 0);
        let bad: Vec<&str> = bad.map(|(path, _)| *path).collect();
        if bad.is_empty() {
            return Self::ended(value, Status::Ok);
        }
        Self {
            value,
            status: Status::Partial,
            reason: format!("could not be read: {}", bad.join(", ")),
            error: None,
            is_cut_short: false,
            // A single one can be odd, and says nothing about the others.
            is_unclear: opened.values().any(|(good, bad)| *bad > 1 && bad > good),
        }
    }

    /// Nobody sent this request. That says nothing about what it would have returned.
    pub(super) fn not_asked(service: &Service) -> Self {
        Self {
            value: Value::Null,
            status: Status::Failed,
            reason: format!(
                "not asked, because {} gave no answer to the requests before this one",
                service.name
            ),
            error: None,
            is_cut_short: true,
            is_unclear: false,
        }
    }
}

/// What is said about a resource that was deleted while we were reading.
pub(super) const GONE: &str = "AWS no longer finds it. It may have been deleted during the sync.";

/// Takes out of the answer what to ask for the next page. Nothing if this was the last one.
pub(crate) fn next_page(
    call: &Call,
    answer: &mut Value,
) -> Result<Option<Map<String, Value>>, &'static str> {
    let is_true = |value: &Value| *value == true || *value == "true";
    if let Some(path) = &call.has_more
        && values_at(answer, path).into_iter().any(is_true)
    {
        return Err("there is more, and cloudlore cannot ask for it");
    }
    let Some(paging) = &call.paging else {
        return Ok(None);
    };
    let more = paging.more.as_ref().and_then(|more| answer.get(more));
    let more = more.is_some_and(is_true);
    let mut take = |name: &String| answer.as_object_mut().and_then(|all| all.remove(name));
    match take(&paging.output) {
        Some(Value::String(token)) if !token.is_empty() => {
            let mut next = Map::new();
            for (name, output) in &paging.also {
                let value = take(output).filter(|value| value.as_str() != Some(""));
                next.extend(value.map(|value| (name.clone(), value)));
            }
            next.insert(paging.input.clone(), token.into());
            Ok(Some(next))
        }
        None | Some(Value::Null | Value::String(_)) if !more => Ok(None),
        _ => Err("the link to the next page could not be read"),
    }
}

pub(super) fn status(error: &CallError) -> Status {
    match error {
        CallError::Refused(_) => Status::Blocked,
        error if error.is_denied() => Status::Denied,
        _ => Status::Failed,
    }
}

/// Says so if one page of an answer has none of the lists that the plan reads, but something else
/// that we do not know. An empty list can be left out, and that alone does not mean anything. But a
/// list inside the items of another one is always there, such as the instances of a reservation.
pub(crate) fn no_list(call: &Call, answer: &Value) -> Option<String> {
    if call.lists.is_empty() {
        return None;
    }
    for (outer, inner) in &call.inner_lists {
        let mut outside = items(answer, outer).into_iter();
        if outside.any(|item| item.get(inner).is_none()) {
            return Some(format!("a part of the answer has no {outer}.{inner}"));
        }
    }
    let has = |name: &str| call.lists.iter().any(|list| list == name);
    let paging = call.paging.iter();
    let known = |name: &str| {
        has(name)
            || call.other_fields.iter().any(|other| other == name)
            || call.has_more.as_deref() == Some(name)
            || paging.clone().any(|paging| {
                paging.output == name
                    || paging.more.as_deref() == Some(name)
                    || paging.also.values().any(|other| other == name)
            })
            // EC2 always has this one.
            || name == "requestId"
    };
    let is_odd = match answer {
        // An empty element in XML
        Value::String(text) => !text.trim().is_empty(),
        // `.` is the answer itself.
        Value::Object(_) if has("") => false,
        Value::Object(fields) => {
            !call.lists.iter().any(|list| fields.contains_key(list))
                && fields.keys().any(|name| !known(name))
        }
        _ => true,
    };
    is_odd.then(|| format!("the answer has no {}", call.lists.join(" or ")))
}

/// Adds the lists of a later page to those of the pages before it, also those inside an object, such
/// as the tags that WAF returns. Returns false if the page is not one.
pub(super) fn merge(all: &mut Value, page: Value) -> bool {
    // XML writes a page without anything in it as an empty text.
    if is_blank(all) {
        *all = page;
        return true;
    }
    if is_blank(&page) {
        return true;
    }
    let (Value::Object(all), Value::Object(page)) = (all, page) else {
        return false;
    };
    for (name, value) in page {
        match (all.get_mut(&name), value) {
            (Some(Value::Array(list)), Value::Array(more)) => list.extend(more),
            (Some(Value::Array(_) | Value::Object(_)), value) if is_blank(&value) => {}
            (Some(inside @ Value::Object(_)), value @ Value::Object(_)) => {
                merge(inside, value);
            }
            (_, value) => {
                all.insert(name, value);
            }
        }
    }
    true
}

fn is_blank(value: &Value) -> bool {
    value.is_null() || value.as_str().is_some_and(|text| text.trim().is_empty())
}

/// Replaces JSON inside a string with the JSON itself, also if it is percent-encoded, as IAM
/// does. Returns how many texts were JSON and how many were not. A missing or empty field is fine.
pub(super) fn open_json(answer: &mut Value, path: &str) -> (usize, usize) {
    let (mut good, mut bad) = (0, 0);
    change_at(answer, path, &mut |value| {
        let Some(text) = value.as_str().filter(|text| !text.is_empty()) else {
            return;
        };
        let parsed = serde_json::from_str(text)
            .ok()
            .or_else(|| serde_json::from_slice(&percent_decode(text)?).ok())
            // API Gateway escapes the policy of an API once more, as in `{\"Statement\":1}`.
            .or_else(|| {
                let inner: String = serde_json::from_str(&format!("\"{text}\"")).ok()?;
                serde_json::from_str(&inner).ok()
            });
        match parsed {
            Some(parsed) => {
                *value = parsed;
                good += 1;
            }
            None => bad += 1,
        }
    });
    (good, bad)
}

fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = text.bytes();
    let mut decoded = Vec::with_capacity(text.len());
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            let value = digit(bytes.next()?)? * 16 + digit(bytes.next()?)?;
            u8::try_from(value).ok()?
        } else {
            byte
        });
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn opens_json_inside_text() {
        let mut answer =
            json!({"L": [{"D": "%7B%22a%22%3A%20%22b+c%22%7D"}, {"D": "{\"a\":1}"}, {}]});
        assert_eq!(open_json(&mut answer, "L.D").1, 0);
        assert_eq!(
            answer,
            json!({"L": [{"D": {"a": "b+c"}}, {"D": {"a": 1}}, {}]})
        );
        let mut answer = json!({"D": r#"{\"a\":\"b\\/c\"}"#});
        assert_eq!(open_json(&mut answer, "D").1, 0);
        assert_eq!(answer, json!({"D": {"a": "b/c"}}));
        for broken in ["%7", "%zz", "text", "{"] {
            assert_eq!(
                open_json(&mut json!({ "D": broken }), "D"),
                (0, 1),
                "{broken}"
            );
        }
    }

    #[test]
    fn an_answer_that_leaves_something_out_is_cut_short() {
        let call = |path: &str| Call {
            has_more: Some(path.to_owned()),
            lists: vec!["Names".to_owned()],
            ..Call::default()
        };
        let more = call("HasMore");
        for (value, works) in [
            (json!(true), false),
            (json!("true"), false),
            (json!(false), true),
            (Value::Null, true),
        ] {
            let mut answer = json!({"Names": [], "HasMore": value});
            assert_eq!(next_page(&more, &mut answer).is_ok(), works, "{answer}");
        }
        let mut answer = json!({"Stream": {"HasMore": true}});
        assert!(next_page(&call("Stream.HasMore"), &mut answer).is_err());
        assert!(next_page(&more, &mut answer).is_ok());
        // An empty list can be left out, and this field alone is not strange.
        assert_eq!(no_list(&more, &json!({"HasMore": false})), None);
        assert!(no_list(&more, &json!({"Other": false})).is_some());
    }

    /// One odd text says nothing about the others. But if most of them are odd, the answer is.
    #[test]
    fn an_answer_is_only_unclear_if_most_of_its_json_cannot_be_read() {
        for (good, bad, is_unclear) in [
            (0, 1, false),
            (0, 2, true),
            (1, 2, true),
            (2, 2, false),
            (3, 2, false),
        ] {
            let opened = BTreeMap::from([("Policy", (good, bad))]);
            let answer = Answer::all_pages(Value::Null, &opened);
            assert_eq!(answer.status, Status::Partial);
            assert_eq!(answer.is_unclear, is_unclear, "{good} good, {bad} bad");
        }
    }

    #[test]
    fn merges_pages() {
        let mut all = Value::Null;
        for page in [
            json!({"A": [1], "B": "", "C": "x"}),
            json!({"A": "\n  ", "B": [2], "C": "y"}),
            json!({"A": [3], "B": [4]}),
        ] {
            assert!(merge(&mut all, page));
        }
        assert!(merge(&mut all, json!("\n")));
        assert!(!merge(&mut all, json!("x")));
        assert_eq!(all, json!({"A": [1, 3], "B": [2, 4], "C": "y"}));
        let mut all = json!({"Info": {"Arn": "x", "Tags": [1]}});
        assert!(merge(&mut all, json!({"Info": {"Arn": "x", "Tags": []}})));
        assert!(merge(&mut all, json!({"Info": {"Arn": "x", "Tags": [2]}})));
        assert!(merge(&mut all, json!({"Info": null})));
        assert_eq!(all, json!({"Info": {"Arn": "x", "Tags": [1, 2]}}));
    }
}
