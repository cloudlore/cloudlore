//! Checks what the plan says about the service itself: its address, its name in signatures and the
//! format of its requests. With a mistake here, every call fails or goes to the wrong place.

use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};

use super::files::Plan;
use crate::model::{Format, Model};

pub fn problems(model: &Model, plan: &Plan) -> Vec<String> {
    let protocol = &plan.protocol;
    let root = &model.root;
    let mut found = Vec::new();
    let mut same = |what: &str, own: &str, expected: Option<&str>| {
        if let Some(expected) = expected.filter(|expected| *expected != own) {
            found.push(format!(
                "{what} is `{own}`, but the model says `{expected}`"
            ));
        }
    };
    same(
        "signing_name",
        &plan.signing_name,
        root.signing_name.as_deref(),
    );
    same("host", &plan.host, root.host.as_deref());
    let is_global = root.host.as_ref().map(|host| !host.contains("{region}"));
    same(
        "global",
        &plan.global.to_string(),
        is_global.map(|global| global.to_string()).as_deref(),
    );
    let (format, version, target) = match model.format {
        Format::AwsJson => ("aws_json", root.json_version, Some(root.target.as_str())),
        Format::AwsQuery => ("aws_query", root.version.as_deref(), None),
        Format::Ec2Query => ("ec2_query", root.version.as_deref(), None),
        Format::RestJson => ("rest_json", None, None),
        Format::RestXml => ("rest_xml", None, None),
    };
    same("format", &protocol.format, Some(format));
    let own = protocol.version.as_deref().unwrap_or("missing");
    same("version", own, version);
    let own = protocol.target.as_deref().unwrap_or("missing");
    same("target", own, target);
    found
}

/// Only the first rate with a call counts, and one for a call that nobody makes does nothing.
pub fn rates(plan: &Plan) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for call in plan.rate.iter().flat_map(|rate| &rate.calls) {
        if !seen.insert(call) {
            found.push(format!("[[rate]] {call} is there twice"));
        } else if !plan.entries().any(|entry| entry.call == *call) {
            found.push(format!("[[rate]] {call}: the plan does not call it"));
        }
    }
    found
}

/// A second plan is for what the service keeps in one place for all regions. The rest has to be the same:
/// the other checks look at both together, so they do not see what only one of them lacks.
pub fn part_problems(whole: &Table, part: &Table) -> Vec<String> {
    let text = |plan: &Table, name: &str| {
        let value = plan.get(name).and_then(Value::as_str);
        value.unwrap_or_default().to_string()
    };
    let host = text(whole, "host").replace("{region}", "us-east-1");
    let is_same = |name: &str| part.get(name) == whole.get(name);
    let settings = [
        ("host", text(part, "host") == host),
        ("global", part.get("global") == Some(&Value::Boolean(true))),
        ("signing_name", is_same("signing_name")),
        ("protocol", is_same("protocol")),
        // Both share the limits, by their place in this list.
        ("rate", is_same("rate")),
    ];
    let wrong = settings.into_iter().filter(|(_, is_right)| !is_right);
    let mut found: Vec<String> = wrong
        .map(|(what, _)| format!("{what} does not fit the first plan of this service"))
        .collect();
    let only_first = ["also", "version", "skip", "no_detail"];
    let misplaced = only_first.iter().filter(|name| part.contains_key(**name));
    found.extend(
        misplaced.map(|name| format!("[[{name}]] belongs in the first plan of this service")),
    );
    let (ours, theirs) = (requests(part), requests(whole));
    let differ = ours.symmetric_difference(&theirs);
    let differ: BTreeSet<_> = differ.map(|(call, kind, _)| (call, kind)).collect();
    found.extend(differ.into_iter().map(|(call, kind)| {
        format!("{call} for `{kind}` is not the same as in the first plan of this service")
    }));
    let (ours, theirs) = (sent_texts(part), sent_texts(whole));
    if ours == theirs {
        found.push("it asks for the same as the first plan of this service".to_string());
    }
    for (input, values) in &ours {
        let others = theirs.get(input).cloned().unwrap_or_default();
        if *values != others {
            found.extend(values.intersection(&others).map(|value| {
                format!("one plan of this service sends {input} = {value} everywhere, and the other only sometimes")
            }));
        }
    }
    let arns = |plan: &Table| -> BTreeSet<String> {
        let finds = finds(plan).into_iter();
        let arns = finds.filter_map(|find| find.get("arn_like")?.as_str().map(str::to_string));
        arns.map(|arn| arn.replace("{region}", "us-east-1"))
            .collect()
    };
    let (ours, theirs) = (arns(part), arns(whole));
    found.extend(
        ours.intersection(&theirs)
            .map(|arn| format!("arn_like {arn} is the same as in the first plan of this service")),
    );
    found
}

/// Every table in the lists of calls.
fn entries(plan: &Table) -> Vec<&Table> {
    let lists = ["list", "join", "detail", "limit"].into_iter();
    let lists = lists.filter_map(|name| plan.get(name)?.as_array());
    lists.flatten().filter_map(Value::as_table).collect()
}

/// What each entry finds, which is in the entry itself if it is only one type.
fn finds(plan: &Table) -> Vec<&Table> {
    let entries = entries(plan).into_iter();
    let all = entries.flat_map(|entry| match entry.get("find").and_then(Value::as_array) {
        Some(finds) => finds.iter().filter_map(Value::as_table).collect(),
        None => vec![entry],
    });
    all.collect()
}

/// The call, the types and everything else of each entry, except what makes the two plans differ: the
/// texts that are sent, the name for the answer and the ARNs.
fn requests(plan: &Table) -> BTreeSet<(String, String, String)> {
    let all = entries(plan).into_iter().map(|entry| {
        let mut entry = entry.clone();
        entry.remove("save_as");
        if let Some(Value::Table(input)) = entry.get_mut("input") {
            for (_, value) in input.iter_mut().filter(|(_, value)| value.is_str()) {
                *value = Value::String(String::new());
            }
        }
        let mut kinds = Vec::new();
        let mut finish = |find: &mut Table| {
            find.remove("arn");
            find.remove("arn_like");
            kinds.extend(find.get("type").and_then(Value::as_str).map(str::to_string));
        };
        finish(&mut entry);
        if let Some(Value::Array(finds)) = entry.get_mut("find") {
            for find in finds.iter_mut().filter_map(Value::as_table_mut) {
                finish(find);
            }
        }
        let call = entry
            .get("call")
            .and_then(Value::as_str)
            .unwrap_or_default();
        (call.to_string(), kinds.join(", "), entry.to_string())
    });
    all.collect()
}

/// The texts that the calls of a plan send, by input.
fn sent_texts(plan: &Table) -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in entries(plan) {
        let input = entry.get("input").and_then(Value::as_table);
        for (name, value) in input.into_iter().flatten() {
            if let Some(text) = value.as_str() {
                found
                    .entry(name.clone())
                    .or_default()
                    .insert(text.to_string());
            }
        }
    }
    found
}

/// A fixed region is wrong in every other one.
pub fn fixed_regions(plan: &Table) -> Vec<String> {
    if plan.get("global") == Some(&Value::Boolean(true)) {
        return Vec::new();
    }
    let mut found = Vec::new();
    for find in finds(plan) {
        let kind = find.get("type").and_then(Value::as_str).unwrap_or_default();
        let arns = ["arn", "arn_like"].into_iter();
        let mut arns = arns.filter_map(|name| find.get(name)?.as_str());
        let refs = find.get("refs").and_then(Value::as_array);
        let mut refs = refs.into_iter().flatten().filter_map(Value::as_str);
        for (is_fixed, place) in [
            (arns.any(has_region), "its ARN"),
            (refs.any(has_region), "refs"),
        ] {
            if is_fixed {
                found.push(format!(
                    "type `{kind}`: only a global plan can have a region in {place}"
                ));
            }
        }
    }
    found
}

/// Whether a text names a region, such as `us-east-1`.
pub fn has_region(text: &str) -> bool {
    text.split([':', '.', '/']).any(|part| {
        // The region can be at the end of a longer name.
        let parts: Vec<&str> = part.split('-').collect();
        let is_word =
            |word: &&str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase());
        (0..parts.len()).any(|start| match &parts[start..] {
            [area, middle @ .., number] => {
                area.len() == 2
                    && is_word(area)
                    && !middle.is_empty()
                    && middle.iter().all(is_word)
                    && number.parse::<u8>().is_ok()
            }
            _ => false,
        })
    })
}

/// Without these, the check above has nothing to compare.
pub fn warnings(model: &Model) -> Vec<String> {
    let root = &model.root;
    [
        ("signing name", root.signing_name.is_none()),
        ("address", root.host.is_none()),
        ("version", root.version.is_none()),
    ]
    .into_iter()
    .filter(|(_, is_missing)| *is_missing)
    .map(|(what, _)| format!("the model does not say its {what}, so nobody checks the plan's"))
    .collect()
}
