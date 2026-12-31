//! Looks for fields that a plan can forget without an error: tags, and texts that hold JSON.

use std::collections::BTreeSet;

use super::files::{Entry, Plan, Rules};
use super::{answer_of, call_of};
use crate::model::Model;

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = tags(&model.service, rules);
    for entry in rules.plan.entries() {
        found.extend(json(model, &rules.plan, entry));
        found.extend(not_tags(model, &rules.plan, entry));
    }
    found
}

/// Every type needs tags, or an explanation.
fn tags(service: &str, rules: &Rules) -> Vec<String> {
    let plan = &rules.plan;
    let others = plan.join.iter().chain(&plan.detail);
    let kinds = |entry: &Entry| -> Vec<String> {
        let finds = entry.finds().iter();
        // A call such as `DescribeTags` returns nothing else.
        let with = finds.filter(|find| find.tags.is_some());
        with.map(|find| find.kind.clone()).collect()
    };
    let tagged: BTreeSet<String> = plan.list.iter().chain(others).flat_map(kinds).collect();
    let found = plan.list.iter().flat_map(Entry::finds);
    let types: BTreeSet<&String> = found.map(|find| &find.kind).collect();
    let mut problems = Vec::new();
    for kind in &types {
        let name = format!("{service}/{kind}");
        let is_fixed = rules.fixes.no_tags.iter().any(|fix| fix.kind == name);
        if !is_fixed && !tagged.contains(*kind) {
            problems.push(format!(
                "type `{kind}` has no tags. Read them, or explain it in rules/fixes/inputs.toml"
            ));
        } else if is_fixed && tagged.contains(*kind) {
            problems.push(format!(
                "rules/fixes/inputs.toml says that {name} has no tags, but the plan reads them"
            ));
        }
    }
    let own = format!("{service}/");
    for fix in rules.fixes.arn.iter().chain(&rules.fixes.no_tags) {
        if let Some(kind) = fix.kind.strip_prefix(&own)
            && !types.contains(&kind.to_string())
        {
            problems.push(format!(
                "rules/fixes/inputs.toml explains {}, which the plan does not find",
                fix.kind
            ));
        }
    }
    problems
}

/// `tags` with the path of something else.
fn not_tags(model: &Model, plan: &Plan, entry: &Entry) -> Vec<String> {
    let mut found = Vec::new();
    let Some(answer) = answer_of(model, plan, entry) else {
        return found;
    };
    for find in entry.finds() {
        let Some(tags) = find.tags.as_deref() else {
            continue;
        };
        // `paths` reports a path that does not exist.
        let places = answer.find(&find.whole_path(tags)).unwrap_or_default();
        if !places.iter().all(|place| answer.is_tag(*place)) {
            found.push(format!(
                "{}: tags: {tags} has no keys and values",
                entry.call
            ));
        }
    }
    found
}

/// Texts with such a name that hold no JSON.
const NOT_JSON: [(&str, &str); 3] = [
    // The names of settings that AWS made
    ("DescribeListeners", "Listeners.SslPolicy"),
    ("DescribeListeners", "Listeners.AlpnPolicy"),
    // Encoded, and hidden in `rules/sensitive/ecs.toml`
    (
        "DescribeTaskDefinition",
        "taskDefinition.trustedExecutionConfiguration.attestationPolicy",
    ),
];

/// A policy that stays a text has no links, and nobody looks for secrets in its fields.
fn json(model: &Model, plan: &Plan, entry: &Entry) -> Vec<String> {
    let mut found = Vec::new();
    let Some(answer) = answer_of(model, plan, entry) else {
        return found;
    };
    let is_known = call_of(model, &entry.call).is_some() && entry.json_body.is_none();
    answer.walk(&mut |parent, child| {
        let name = child.name.to_lowercase();
        let path = [parent, std::slice::from_ref(&child.name)]
            .concat()
            .join(".");
        let is_json = ["policy", "document", "policytext", "eventpattern"]
            .iter()
            .any(|end| name.ends_with(end));
        if is_known
            && is_json
            && child.member.is_some()
            && answer.is_free_text(child.place)
            && !entry.json.contains(&path)
            && !NOT_JSON.contains(&(entry.call.as_str(), path.as_str()))
        {
            found.push(format!(
                "{}: {path} looks like JSON, and is not in `json`",
                entry.call
            ));
        }
        true
    });
    found
}
