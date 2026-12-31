//! Finds XML lists that the parser would not recognize. It only knows items called `member`, and
//! what the plan says under `lists` and `repeated`.

use std::collections::{BTreeMap, BTreeSet};

use super::answer_of;
use super::files::Rules;
use crate::answer::{DEFAULT_ITEM, Place, XML_FLATTENED, xml_name};
use crate::model::{Format, Model, Target};

/// The lists in the answers of the calls we make.
#[derive(Default)]
struct Seen {
    /// Name of the element and of its items, and a call that returns it
    lists: BTreeMap<(String, String), String>,
    /// Lists without an element around them
    repeated: BTreeMap<String, String>,
    /// Elements that are not lists, and the fields in them
    others: BTreeSet<(String, String)>,
    maps: BTreeSet<String>,
}

impl Seen {
    fn has(&self, list: &str, item: &str) -> bool {
        self.lists.contains_key(&(list.to_owned(), item.to_owned()))
    }
}

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    let protocol = &rules.plan.protocol;
    if !protocol.maps.is_empty() && model.format != Format::AwsQuery {
        found.push("`maps` is only used for aws_query".to_string());
    }
    if !matches!(model.format, Format::AwsQuery | Format::RestXml) {
        if !protocol.lists.is_empty() || !protocol.repeated.is_empty() {
            found.push("`lists` and `repeated` are not used for this format".to_string());
        }
        return found;
    }
    let seen = look(model, rules);
    for ((list, item), call) in &seen.lists {
        match protocol.lists.get(list) {
            Some(known) if known == item => {}
            // Another call uses the name in the plan, and only one fits. See `warnings`.
            Some(known) if seen.has(list, known) => {}
            None if item == DEFAULT_ITEM => {}
            Some(known) => found.push(format!(
                "lists: {list} says `{known}`, but its items in {call} are called `{item}`"
            )),
            None => found.push(format!(
                "lists: {list} = \"{item}\" is missing. {call} returns it"
            )),
        }
    }
    for (list, item) in &protocol.lists {
        if !seen.lists.keys().any(|(name, _)| name == list) {
            found.push(format!("lists: no call we make returns a list {list}"));
        }
        if seen.others.contains(&(list.clone(), item.clone())) {
            found.push(format!(
                "lists: {list} is also the name of an element that is not a list, but has a field `{item}`"
            ));
        }
    }
    for name in &protocol.maps {
        if !seen.maps.contains(name) {
            found.push(format!("maps: no call we make returns a map {name}"));
        }
    }
    for (name, call) in &seen.repeated {
        if !protocol.repeated.contains(name) {
            found.push(format!("repeated: {name} is missing. {call} returns it"));
        }
    }
    for name in &protocol.repeated {
        if !seen.repeated.contains_key(name) {
            found.push(format!(
                "repeated: no call we make returns a repeated {name}"
            ));
        }
    }
    found
}

/// Lists whose items have different names in different places. The plan can only name one, and
/// the others stay in the answer as one more step. The checks of the paths know that.
pub fn warnings(model: &Model, rules: &Rules) -> Vec<String> {
    let seen = look(model, rules);
    let protocol = &rules.plan.protocol;
    let mut found = Vec::new();
    for ((list, item), call) in &seen.lists {
        if let Some(known) = protocol.lists.get(list)
            && known != item
            && seen.has(list, known)
        {
            found.push(format!(
                "lists: {list} says `{known}`, but {call} also uses `{item}`, which stays in the path"
            ));
        }
    }
    found
}

fn look(model: &Model, rules: &Rules) -> Seen {
    let mut seen = Seen::default();
    // JSON has no such lists.
    let entries = rules.plan.entries().filter(|e| e.json_body.is_none());
    for entry in entries {
        let Some(answer) = answer_of(model, &rules.plan, entry) else {
            continue;
        };
        let mut lists: BTreeSet<Vec<String>> = BTreeSet::new();
        answer.walk(&mut |parent, child| {
            // Below a list, these are the fields of its items and not of the element itself.
            if let Some(name) = parent.last().filter(|_| !lists.contains(parent)) {
                seen.others.insert((name.clone(), child.name.clone()));
            }
            if matches!(child.place, Place::Map(_)) {
                seen.maps.insert(child.name.clone());
            }
            let mut name = child.name.clone();
            let mut member: Option<&Target> = child.member;
            while let Some(list) = member {
                let Some(items) = answer.items(&list.target) else {
                    break;
                };
                if list.traits.contains_key(XML_FLATTENED) {
                    seen.repeated.insert(name.clone(), entry.call.clone());
                } else {
                    lists.insert([parent, std::slice::from_ref(&child.name)].concat());
                    let item = xml_name(items).unwrap_or(DEFAULT_ITEM).to_string();
                    seen.lists.insert((name, item.clone()), entry.call.clone());
                    name = item;
                }
                member = Some(items);
            }
            true
        });
    }
    seen
}
