//! Checks what is sent: the route, the inputs, the paging and the error codes.

use std::collections::BTreeSet;

use super::call_of;
use super::files::{Entry, Fixes, Paging as PlanPaging, Plan, Rules};
use crate::answer::Answer;
use crate::model::{Call, Format, Model, Paging};

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    for entry in rules.plan.entries() {
        let Some(call) = call_of(model, &entry.call) else {
            continue;
        };
        let mut texts = Vec::new();
        texts.extend(route(model.format, call, entry.http.as_deref()));
        inputs(call, entry, &mut texts);
        not_set(call, entry, &mut texts);
        texts.extend(paging(model, &rules.plan, call, entry));
        texts.extend(more(model, &rules.plan, call, entry));
        // Wrong paging would show up here again.
        if texts.is_empty() {
            texts.extend(lists(model, &rules.plan, call, entry));
        }
        found.extend(texts.iter().map(|text| format!("{}: {text}", call.name)));
    }
    found
}

/// Things that may be right, so a person has to look at them.
pub fn warnings(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    for entry in rules.plan.entries() {
        let Some(call) = call_of(model, &entry.call) else {
            continue;
        };
        for code in &entry.not_set {
            if !call.errors.is_empty() && !call.errors.contains(code) {
                found.push(format!(
                    "{}: not_set: the model does not list the error {code}",
                    call.name
                ));
            }
        }
    }
    found
}

/// Parts of error codes that never mean "this is not set". Taking them for that would hide a gap.
const REAL_ERRORS: [&str; 14] = [
    "denied",
    "unauthorized",
    "notauthorized",
    "forbidden",
    "throttl",
    "toomanyrequests",
    "limitexceeded",
    "slowdown",
    "token",
    "signature",
    "credential",
    "internal",
    "unavailable",
    "validation",
];

fn not_set(call: &Call, entry: &Entry, found: &mut Vec<String>) {
    for code in &entry.not_set {
        let lower = code.to_lowercase();
        // `AccessDenied` stays wrong with an explanation.
        if REAL_ERRORS.iter().any(|part| lower.contains(part)) {
            found.push(format!(
                "not_set: {code} is a failure, and not a missing setting"
            ));
        }
        // With a code of its own for the setting, the general one is about the resource.
        let own = call.errors.iter().find(|other| {
            other.ends_with("NotFoundException") && *other != "ResourceNotFoundException"
        });
        if let Some(own) = own.filter(|_| code == "ResourceNotFoundException") {
            found.push(format!(
                "not_set: {code} means that the resource is gone, and {own} that it has no such setting"
            ));
        }
    }
}

/// Every code needs an explanation, because a wrong one hides a gap. Works without a model.
pub fn codes(service: &str, plan: &Plan, fixes: &Fixes) -> Vec<String> {
    let mut found = Vec::new();
    let mut used = BTreeSet::new();
    for entry in plan.entries() {
        let call = format!("{service}:{}", entry.call);
        for code in &entry.not_set {
            let own = (call.clone(), entry.save_as.as_ref(), code);
            let mut fixes = fixes.not_set.iter();
            if !fixes.any(|fix| (fix.call.clone(), fix.save_as.as_ref(), &fix.code) == own) {
                let name = entry.stored_as();
                found.push(format!(
                    "{name}: not_set: {code} is not explained in rules/fixes/inputs.toml"
                ));
            }
            used.insert(own);
        }
    }
    let own = format!("{service}:");
    for fix in fixes
        .not_set
        .iter()
        .filter(|fix| fix.call.starts_with(&own))
    {
        if !used.contains(&(fix.call.clone(), fix.save_as.as_ref(), &fix.code)) {
            found.push(format!(
                "rules/fixes/inputs.toml explains {} of {}, which the plan does not have",
                fix.code, fix.call
            ));
        }
    }
    found
}

/// Two answers under one name, of which only the last one would stay.
pub fn overwritten(plan: &Plan) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let entries = plan.join.iter().chain(&plan.detail);
    let twice = entries.filter(|entry| {
        let name = entry.stored_as();
        let mut kinds = entry.finds().iter().map(|find| (name, &find.kind));
        !kinds.all(|one| seen.insert(one))
    });
    let texts = twice.map(|entry| format!("{}: it is there twice, and needs save_as", entry.call));
    texts.collect()
}

/// Every input that the plan gives a value, without paging.
pub fn sent(entry: &Entry) -> BTreeSet<&str> {
    let batch = entry.batch.iter().map(|batch| &batch.input);
    entry
        .input
        .keys()
        .chain(entry.bind.keys())
        .chain(&entry.same)
        .chain(batch)
        .map(String::as_str)
        .collect()
}

fn inputs(call: &Call, entry: &Entry, found: &mut Vec<String>) {
    let sent = sent(entry);
    let paging = entry.paging.iter().flat_map(|paging| {
        std::iter::once(&paging.input)
            .chain(paging.also.keys())
            .map(String::as_str)
    });
    for name in sent.iter().copied().chain(paging).collect::<BTreeSet<_>>() {
        let mut known = call.inputs.iter();
        if !known.any(|input| input.wire_name.as_deref() == Some(name)) {
            found.push(format!("it has no input {name}"));
        }
    }
    for input in call.inputs.iter().filter(|input| input.required) {
        match input.wire_name.as_deref() {
            Some(name) if sent.contains(name) => {}
            Some(name) => found.push(format!("the required input {name} is missing")),
            None => found.push(format!(
                "the required input {} is a header, which cloudlore cannot send",
                input.name
            )),
        }
    }
}

fn route(format: Format, call: &Call, http: Option<&str>) -> Option<String> {
    let model = call
        .http
        .as_ref()
        .map(|(method, path)| format!("{method} {path}"));
    match (http, model) {
        (None, None) => None,
        (Some(_), None) if !format.is_rest() => {
            Some("`http` is only for REST services".to_string())
        }
        (Some(own), Some(model)) if same_route(own, &model) => None,
        (own, model) => Some(format!(
            "http is `{}`, but the model says `{}`",
            own.unwrap_or("missing"),
            model.as_deref().unwrap_or("nothing")
        )),
    }
}

/// Two differences do not matter. The model adds `x-id` to some routes, only to tell calls apart
/// in logs. And a slash at the end of the path.
fn same_route(own: &str, model: &str) -> bool {
    fn parts(route: &str) -> (&str, Vec<&str>) {
        let (path, question) = route.split_once('?').unwrap_or((route, ""));
        let mut question: Vec<&str> = question
            .split('&')
            .filter(|part| !part.is_empty() && !part.starts_with("x-id="))
            .collect();
        question.sort_unstable();
        (path.strip_suffix('/').unwrap_or(path), question)
    }
    parts(own) == parts(model)
}

fn paging(model: &Model, plan: &Plan, call: &Call, entry: &Entry) -> Option<String> {
    let body = entry.json_body.as_deref();
    let answer =
        Answer::new(model, call, [], body, &plan.protocol.lists).with_maps(&plan.protocol.maps);
    match (&call.paging, &entry.paging) {
        (Paging::Marked(input, output), None) => Some(format!(
            "it is paged by {input} and {output}, but the plan has no `paging`"
        )),
        (Paging::Marked(input, output), Some(own)) => {
            let input = call
                .inputs
                .iter()
                .find(|other| other.name == *input)
                .and_then(|input| input.wire_name.clone())
                .unwrap_or_else(|| input.clone());
            // The body itself has no name, so what is in it is at the top.
            let inside = answer
                .payload()
                .and_then(|(body, _)| output.strip_prefix(body)?.strip_prefix('.'));
            let output = answer.wire_name(inside.unwrap_or(output));
            let same = own.input == input && own.output == output;
            if same {
                return missing_field(&answer, own).or_else(|| ignored_next(&answer, own));
            }
            Some(format!(
                "paging uses {} and {}, but the model says {input} and {output}",
                own.input, own.output
            ))
        }
        // There is no token to go on with, and the plan notices if it would need one.
        (Paging::Unmarked(_), None) if entry.has_more.is_some() => None,
        // The model has the fields of paging, but does not mark them.
        (Paging::Unmarked(fields), None) => Some(format!(
            "it has {}, but the plan has no `paging`",
            fields.join(" and ")
        )),
        (_, Some(own)) => missing_field(&answer, own).or_else(|| ignored_next(&answer, own)),
        (_, None) => None,
    }
}

/// A field that says that the answer is not everything has to be read, or a gap stays silent.
fn more(model: &Model, plan: &Plan, call: &Call, entry: &Entry) -> Option<String> {
    let answer =
        Answer::new(model, call, [], None, &plan.protocol.lists).with_maps(&plan.protocol.maps);
    if let Some(path) = &entry.has_more
        && let Err(why) = answer.find(path)
    {
        return Some(format!("has_more: {why}"));
    }
    let paged = entry.paging.iter().flat_map(|paging| &paging.more);
    let used: Vec<&String> = paged.chain(&entry.has_more).collect();
    let mut left = None;
    answer.walk(&mut |parent, child| {
        let path = [parent, std::slice::from_ref(&child.name)]
            .concat()
            .join(".");
        let says_so = ["HasMore", "IsTruncated"]
            .iter()
            .any(|start| child.name.starts_with(start));
        if says_so && !used.contains(&&path) {
            left.get_or_insert(path);
        }
        parent.is_empty()
    });
    left.map(|path| format!("nothing reads {path}, which says that there is more"))
}

/// Without its list, an answer with a field that the plan does not know counts as one we cannot read.
/// So the plan has to know them all, and has to say where the list is.
fn lists(model: &Model, plan: &Plan, call: &Call, entry: &Entry) -> Vec<String> {
    let items = entry
        .finds()
        .iter()
        .filter_map(|find| find.items.as_deref());
    let lists: BTreeSet<&str> = items
        .filter_map(|path| path.split('.').next())
        .chain(entry.list.as_deref())
        .collect();
    if lists.is_empty() {
        let is_paged = entry.paging.is_some();
        return Vec::from_iter(is_paged.then(|| "it has pages, but no `list`".to_owned()));
    }
    // The answer itself is the item, or a document that the model does not describe.
    if lists.contains("") || entry.json_body.is_some() {
        return Vec::new();
    }
    let answer =
        Answer::new(model, call, [], None, &plan.protocol.lists).with_maps(&plan.protocol.maps);
    let mut fields = BTreeSet::new();
    answer.walk(&mut |parent, child| {
        if parent.is_empty() {
            fields.insert(child.name.clone());
        }
        false
    });
    if let Some(list) = entry.list.as_deref().filter(|list| !fields.contains(*list)) {
        return vec![format!("list: the answer has no {list} at the top")];
    }
    // Another check names a wrong path.
    if lists.iter().any(|list| !fields.contains(*list)) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    let paging = entry.paging.iter().flat_map(|paging| {
        std::iter::once(&paging.output)
            .chain(&paging.more)
            .chain(paging.also.values())
    });
    let paging = paging.chain(&entry.has_more);
    let mut known: BTreeSet<&str> = paging.map(String::as_str).chain(lists).collect();
    for other in &entry.other_fields {
        if !fields.contains(other) || !known.insert(other) {
            problems.push(format!("other_fields: {other} is not needed"));
        }
    }
    let missing = fields
        .iter()
        .filter(|field| !known.contains(field.as_str()));
    problems.extend(missing.map(|field| format!("{field} is missing in `other_fields`")));
    problems
}

fn missing_field(answer: &Answer<'_>, paging: &PlanPaging) -> Option<String> {
    std::iter::once(&paging.output)
        .chain(&paging.more)
        .chain(paging.also.values())
        // These are read by name, not as a path.
        .find(|name| name.contains('.') || answer.find(name).is_err())
        .map(|name| format!("paging: the answer has no field {name} at the top"))
}

/// Route 53 says in three fields where the next page starts. With only one of them, the next page
/// starts in the wrong place.
fn ignored_next(answer: &Answer<'_>, paging: &PlanPaging) -> Option<String> {
    let mut next = BTreeSet::new();
    answer.walk(&mut |parent, child| {
        if parent.is_empty() && child.name.to_lowercase().starts_with("next") {
            next.insert(child.name.clone());
        }
        false
    });
    let mut left = next.into_iter().filter(|name| {
        *name != paging.output && !{ paging.also.values() }.any(|other| other == name)
    });
    left.next()
        .map(|name| format!("paging: it does not use {name}"))
}
