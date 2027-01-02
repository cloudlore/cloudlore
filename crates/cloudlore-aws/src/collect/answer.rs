//! The answer to one call, put together from its pages.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};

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
                "not asked, because the requests to {} before this one did not work",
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
    // XML writes a list with nothing in it as an empty text.
    let is_no_list = |list: &&String| {
        answer
            .get(list.as_str())
            .is_some_and(|list| !list.is_array() && !list.is_object() && !is_blank(list))
    };
    if let Some(list) = call.lists.iter().find(is_no_list) {
        return Some(format!("in the answer, {list} is no list"));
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

/// The pages of one answer, put together.
#[derive(Default)]
pub(super) struct Pages {
    pub(super) value: Value,
    /// By the path of a list, what each of its items hashes to. Only for lists with several pages.
    seen: HashMap<String, HashSet<u64>>,
}

impl Pages {
    /// Adds the lists of a later page to those of the pages before it, also those inside an object,
    /// such as the tags that WAF returns. If something is added in AWS while we read, an item can be
    /// on two pages, and the second one is left out.
    ///
    /// Returns false if the page is not one. What the pages before had stays.
    pub(super) fn add(&mut self, page: Value) -> bool {
        // XML writes a page without anything in it as an empty text.
        if is_blank(&self.value) {
            self.value = page;
            return true;
        }
        is_blank(&page) || merge(&mut self.value, page, "", &mut self.seen)
    }
}

fn merge(
    all: &mut Value,
    page: Value,
    path: &str,
    seen: &mut HashMap<String, HashSet<u64>>,
) -> bool {
    let (Value::Object(all), Value::Object(page)) = (all, page) else {
        return false;
    };
    let mut is_page = true;
    for (name, value) in page {
        let Some(known) = all.get_mut(&name) else {
            all.insert(name, value);
            continue;
        };
        let is_text = |value: &Value| !value.is_array() && !value.is_object();
        match (&mut *known, value) {
            (Value::Array(list), Value::Array(more)) => {
                let seen = seen.entry(format!("{path}.{name}"));
                add_new(list, more, seen.or_default());
            }
            (known, value) if is_blank(known) => *known = value,
            (Value::Array(_) | Value::Object(_), value) if is_blank(&value) => {}
            (known @ Value::Object(_), value @ Value::Object(_)) => {
                is_page &= merge(known, value, &format!("{path}.{name}"), seen);
            }
            (known, value) if is_text(known) && is_text(&value) => *known = value,
            // A list on one page and something else on the other.
            _ => is_page = false,
        }
    }
    is_page
}

/// Adds the items that no earlier page had. The same one twice on one page is none of our business.
fn add_new(list: &mut Vec<Value>, more: Vec<Value>, seen: &mut HashSet<u64>) {
    let hash = |item: &Value| {
        let mut hasher = DefaultHasher::new();
        item.hash(&mut hasher);
        hasher.finish()
    };
    if seen.is_empty() {
        seen.extend(list.iter().map(hash));
    }
    let before = list.len();
    let mut new = Vec::new();
    for item in more {
        let hash = hash(&item);
        // Two different ones can have the same hash.
        if seen.contains(&hash) && list.iter().take(before).any(|known| *known == item) {
            continue;
        }
        new.push(hash);
        list.push(item);
    }
    seen.extend(new);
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
        let mut all = Pages::default();
        for page in [
            json!({"A": [1], "B": "", "C": "x"}),
            json!({"A": "\n  ", "B": [2], "C": "y"}),
            json!({"A": [3], "B": [4]}),
        ] {
            assert!(all.add(page));
        }
        assert!(all.add(json!("\n")));
        assert!(!all.add(json!("x")));
        assert_eq!(all.value, json!({"A": [1, 3], "B": [2, 4], "C": "y"}));
        let mut all = Pages::default();
        for tags in [json!([1]), json!([]), json!([2])] {
            assert!(all.add(json!({"Info": {"Arn": "x", "Tags": tags}})));
        }
        assert!(all.add(json!({"Info": null})));
        assert_eq!(all.value, json!({"Info": {"Arn": "x", "Tags": [1, 2]}}));
    }

    /// A page with something odd must not remove what the pages before it had.
    #[test]
    fn a_list_is_never_replaced_by_something_else() {
        let first = json!({"A": [1], "In": {"B": [2]}, "Text": "x"});
        for odd in [
            json!({"A": "x"}),
            json!({"A": 7}),
            json!({"A": true}),
            json!({"A": {"a": 1}}),
            json!({"In": {"B": "x"}}),
            json!({"In": [3]}),
            json!({"Text": [3]}),
        ] {
            let mut all = Pages::default();
            assert!(all.add(first.clone()));
            assert!(!all.add(odd.clone()), "{odd}");
            assert_eq!(all.value, first, "{odd}");
        }
        let call = Call {
            lists: vec!["A".to_owned()],
            ..Call::default()
        };
        for odd in [json!("x"), json!(7), json!(true)] {
            assert!(no_list(&call, &json!({ "A": odd })).is_some(), "{odd}");
        }
        for fine in [json!([]), json!("\n "), Value::Null] {
            assert_eq!(no_list(&call, &json!({ "A": fine })), None, "{fine}");
        }
    }

    #[test]
    fn an_item_on_two_pages_is_there_once() {
        let mut all = Pages::default();
        for page in [json!([1, 1, 2]), json!([2, 3, 3]), json!([1, 4])] {
            assert!(all.add(json!({"A": page, "In": {"A": page}})));
        }
        // AWS returned two of them on one page, so there are two.
        let once = json!([1, 1, 2, 3, 3, 4]);
        assert_eq!(all.value, json!({"A": once, "In": {"A": once}}));
    }
}
