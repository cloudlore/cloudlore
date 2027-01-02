//! Looks for inputs that decide how much a call returns. AWS leaves things out silently if one of
//! them is not sent, so `rules/fixes/inputs.toml` has to say why that is fine.

use std::collections::{BTreeMap, BTreeSet};

use toml::Value;

use super::files::{Entry, Fixes, InputFix, Plan, Rules};
use super::values::{enum_values, input, member};
use super::{NOT_CHECKED, call_of, inputs::sent};
use crate::model::{Call, Input, Model, Target};
use crate::policy::Policy;
use crate::{Error, chain, names};

/// Parts of a description that tell what happens without the input.
const DEFAULTS: [&str; 8] = [
    "by default",
    "don't specify values",
    "you omit",
    "you don't specify",
    "you do not specify",
    "not specified",
    "no policy name is specified",
    "default value is",
];
/// The same, if nothing is left out.
const EVERYTHING: [&str; 7] = [
    " are described",
    " are included in the response",
    " is returned",
    " can be returned",
    "returns all ",
    "no prefix filter",
    "are listed by",
];

/// Optional inputs that take the ID of a parent, and the call that lists it. Without `cluster`, ECS
/// only returns the services of the default cluster.
fn parents(model: &Model) -> Result<BTreeMap<(&str, &str), String>, Error> {
    let mut found = BTreeMap::new();
    // Without a read call there is nothing to plan, and `chain::plan` calls that an error.
    let mut calls = model.calls.iter();
    if !calls.any(|call| names::is_read_call(&call.name)) {
        return Ok(found);
    }
    for planned in chain::plan(model, &Policy::built_in()?)?.calls {
        let Some(call) = call_of(model, &planned.call.name) else {
            continue;
        };
        for (name, source) in planned.traps {
            let mut inputs = call.inputs.iter();
            let input = inputs.find(|input| input.name == name);
            if let Some(wire) = input.and_then(|input| input.wire_name.as_deref()) {
                found.insert((call.name.as_str(), wire), source.call);
            }
        }
    }
    Ok(found)
}

/// Entries for calls or inputs that do not exist, or without a reason.
pub fn unknown(fixes: &Fixes, models: &[Model]) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for fix in &fixes.input {
        if !seen.insert((&fix.call, &fix.input)) {
            found.push(format!(
                "rules/fixes/inputs.toml: {}, {} is there twice",
                fix.call, fix.input
            ));
        }
        let name = format!("rules/fixes/inputs.toml: {}, {}", fix.call, fix.input);
        let (service, call) = fix.call.split_once(':').unwrap_or_default();
        let model = models.iter().find(|model| model.service == service);
        let call = model.and_then(|model| call_of(model, call));
        if call.and_then(|call| input(call, &fix.input)).is_none() {
            found.push(format!("{name}: the models do not have it"));
        }
    }
    let inputs = fixes.input.iter().map(|fix| (&fix.call, &fix.reason));
    let codes = fixes.not_set.iter().map(|fix| (&fix.call, &fix.reason));
    let types = fixes.arn.iter().chain(&fixes.no_tags);
    let types = types.map(|fix| (&fix.kind, &fix.reason));
    for (what, reason) in inputs.chain(codes).chain(types) {
        let service = what.split([':', '/']).next().unwrap_or_default();
        let is_known = models.iter().any(|model| model.service == service);
        if !is_known && !NOT_CHECKED.contains(&service) {
            found.push(format!(
                "rules/fixes/inputs.toml: {what}: there is no such service"
            ));
        }
        if reason.trim().is_empty() {
            found.push(format!(
                "rules/fixes/inputs.toml: {what}: the reason is empty"
            ));
        }
    }
    found
}

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let plan = &rules.plan;
    let mut found = Vec::new();
    let mut calls: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for entry in plan.entries() {
        calls.entry(&entry.call).or_default().push(entry);
    }
    for limit in &plan.limit {
        if !calls.contains_key(limit.call.as_str()) {
            found.push(format!(
                "[[limit]] is about {}, which the plan does not call",
                limit.call
            ));
        }
    }
    let parents = match parents(model) {
        Ok(parents) => parents,
        Err(error) => {
            found.push(format!(
                "cannot look for inputs that name a parent: {error}"
            ));
            return found;
        }
    };
    for (name, entries) in &calls {
        let Some(call) = call_of(model, name) else {
            continue;
        };
        for input in &call.inputs {
            let Some(wire) = input.wire_name.as_deref() else {
                continue;
            };
            let parent = parents.get(&(call.name.as_str(), wire));
            let fix = fix(rules, model, name, wire);
            let mut texts = one_input(input, wire, parent, entries, fix);
            if let Some(fix) = fix {
                texts.extend(choices(model, call, entries, wire, fix));
                texts.extend(says_so(plan, name, fix));
            } else if input.required {
                texts.extend(forgotten_choices(model, call, entries, wire));
            }
            found.extend(texts.iter().map(|text| format!("{name}: {text}")));
        }
    }
    // Without the call, nobody looks at the explanation above.
    let own = format!("{}:", model.service);
    for fix in &rules.fixes.input {
        if let Some(call) = fix.call.strip_prefix(&own)
            && !calls.contains_key(call)
        {
            found.push(format!(
                "rules/fixes/inputs.toml explains {call}, which the plan does not call"
            ));
        }
    }
    found
}

/// Checks each entry for itself. A call can be made twice, and one that is right says nothing about
/// the other.
fn one_input(
    input: &Input,
    wire: &str,
    parent: Option<&String>,
    entries: &[&Entry],
    fix: Option<&InputFix>,
) -> Vec<String> {
    let mut found = Vec::new();
    let own = |entry: &Entry| {
        entry
            .input
            .get(wire)
            .filter(|value| !is_off(value))
            .cloned()
    };
    let (with, without): (Vec<&Entry>, Vec<&Entry>) = entries.iter().partition(|entry| {
        let value = entry.input.get(wire);
        value.map_or_else(|| sent(entry).contains(wire), |value| !is_off(value))
    });
    let values: Vec<Value> = with.iter().filter_map(|entry| own(entry)).collect();
    let is_open = (parent.is_some() || may_leave_out(input)) && !is_paging(entries, wire);
    if !input.required && parent.is_none() && !is_paging(entries, wire) {
        for path in with.iter().filter_map(|entry| bound(entry, wire)) {
            if fix.and_then(|fix| fix.binds.as_deref()) != Some(path) {
                found.push(format!(
                    "{wire} comes from `{path}`, and as a filter it can leave everything out. \
                     Explain it with `binds` in rules/fixes/inputs.toml"
                ));
            }
        }
    }
    let Some(fix) = fix else {
        if is_open && !without.is_empty() {
            let source = parent
                .map(|parent| format!("It takes an ID from {parent}. "))
                .unwrap_or_default();
            found.push(format!(
                "{wire} is not sent, and AWS may leave something out without it. \
                 {source}Send it, or explain it in rules/fixes/inputs.toml"
            ));
        }
        for value in values.iter().filter(|value| !is_harmless(input, value)) {
            found.push(format!(
                "{wire} is always {value}, which can leave something out. \
                 Explain it in rules/fixes/inputs.toml"
            ));
        }
        return found;
    };
    for value in values.iter().filter(|value| !fix.sends.contains(value)) {
        found.push(format!(
            "{wire} is {value}, and rules/fixes/inputs.toml does not say so"
        ));
    }
    for value in fix.sends.iter().filter(|value| !values.contains(value)) {
        found.push(format!(
            "{wire} has to be sent as {value}, see rules/fixes/inputs.toml"
        ));
    }
    let is_bound = with.iter().any(|entry| bound(entry, wire).is_some());
    let explains = fix.binds.is_some() && is_bound || is_open && !without.is_empty();
    if fix.sends.is_empty() && !explains || fix.binds.is_some() && !is_bound {
        found.push(format!(
            "rules/fixes/inputs.toml explains {wire}, but there is nothing to explain"
        ));
    }
    if !fix.sends.is_empty() && fix.also_without == without.is_empty() {
        found.push(if fix.also_without {
            format!("the call has to be made without {wire} too, see rules/fixes/inputs.toml")
        } else {
            format!("{wire} has to be sent every time, see rules/fixes/inputs.toml")
        });
    }
    found
}

/// Where a value comes from, if it is a different one for each resource.
fn bound<'a>(entry: &'a Entry, wire: &'a str) -> Option<&'a str> {
    let batch = entry.batch.iter().find(|batch| batch.input == wire);
    let same = entry.same.iter().find(|same| *same == wire);
    let path = entry.bind.get(wire).or(batch.map(|batch| &batch.path));
    path.or(same).map(String::as_str)
}

/// Asking for `false` is the same as not asking.
fn is_off(value: &Value) -> bool {
    value.as_bool() == Some(false)
}

/// Values that cannot leave anything out: the size of a page, and asking for more. An input that
/// has to be sent chooses what to ask about.
fn is_harmless(input: &Input, value: &Value) -> bool {
    let name = input.name.to_lowercase();
    input.required
        || is_page_size(&name) && value.is_integer()
        || name.starts_with("include") && value.is_bool()
}

fn is_page_size(name: &str) -> bool {
    ["max", "limit", "pagesize"]
        .iter()
        .any(|part| name.contains(part))
}

/// Compares the choices that nobody asks for with those in the explanation. So a new version of the
/// model that knows more choices is noticed.
fn choices(
    model: &Model,
    call: &Call,
    entries: &[&Entry],
    wire: &str,
    fix: &InputFix,
) -> Option<String> {
    let missing = values_left_out(model, call, entries, wire);
    let list = |all: &BTreeSet<String>| {
        if all.is_empty() {
            return "nothing".to_string();
        }
        all.iter().cloned().collect::<Vec<_>>().join(", ")
    };
    (missing != fix.skips).then(|| {
        format!(
            "{wire} leaves out {}, but rules/fixes/inputs.toml says {}",
            list(&missing),
            list(&fix.skips)
        )
    })
}

/// An input that AWS needs says what to ask about, such as the service whose scaling is listed. Each
/// choice that no entry sends is something that is missing from the copy.
fn forgotten_choices(model: &Model, call: &Call, entries: &[&Entry], wire: &str) -> Option<String> {
    let missing = values_left_out(model, call, entries, wire);
    (!missing.is_empty()).then(|| {
        let missing = missing.into_iter().collect::<Vec<_>>().join(", ");
        format!(
            "nobody asks for {wire} {missing}. Ask for it too, or explain it in rules/fixes/inputs.toml"
        )
    })
}

/// `COVERAGE.md` shows these to people, so an empty one hides a gap.
pub fn reasons(plan: &Plan) -> Vec<String> {
    let mut found = Vec::new();
    for (section, all) in [
        ("limit", &plan.limit),
        ("skip", &plan.skip),
        ("no_detail", &plan.no_detail),
    ] {
        for one in all.iter().filter(|one| one.reason.trim().is_empty()) {
            found.push(format!("[[{section}]] {}: the reason is empty", one.call));
        }
    }
    for entry in &plan.list {
        if let Some(off) = &entry.off {
            if off.reason.trim().is_empty() {
                found.push(format!("{}: off: the reason is empty", entry.call));
            }
            let mut details = plan.detail.iter();
            if !details.any(|detail| detail.call == off.call) {
                let call = &off.call;
                found.push(format!("{}: off: {call} is not a [[detail]]", entry.call));
            }
        }
    }
    let no_key = plan.join.iter().flat_map(Entry::finds);
    if no_key
        .filter_map(|find| find.no_key.as_ref())
        .any(|why| why.trim().is_empty())
    {
        found.push("no_key of a [[join]] is empty".to_string());
    }
    for find in plan.list.iter().flat_map(Entry::finds) {
        if find
            .leaves_out
            .as_ref()
            .is_some_and(|text| text.trim().is_empty())
        {
            found.push(format!("leaves_out of type `{}` is empty", find.kind));
        }
    }
    found
}

/// `unused` shows what may use a type, so one that does not exist hides that. `kinds` has all.
pub fn hidden_use(plan: &Plan, kinds: &BTreeSet<String>) -> Vec<String> {
    let mut found = Vec::new();
    // A copy has the same reason only once, so it can only say one thing about it.
    let mut said = BTreeMap::new();
    for (section, all) in [("limit", &plan.limit), ("skip", &plan.skip)] {
        for one in all {
            let name = format!("[[{section}]] {}", one.call);
            let Some(hides_use) = &one.hides_use else {
                if one.often || !one.about.is_empty() {
                    found.push(format!("{name}: about and often need hides_use"));
                }
                continue;
            };
            for kind in &one.about {
                let is_plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
                let has_form = kind.split('/').count() == 2
                    && kind
                        .split('/')
                        .all(|part| !part.is_empty() && part.chars().all(is_plain));
                if !has_form {
                    found.push(format!("{name}: about: {kind} is not a <service>/<type>"));
                } else if section == "limit" && !kinds.contains(kind) {
                    // A limit is about a call that the plan makes. What a [[skip]] is about may be
                    // in no copy.
                    found.push(format!("{name}: about: no plan finds a {kind}"));
                }
            }
            let what = (&one.about, one.often);
            let first = said.entry((&one.reason, hides_use)).or_insert(what);
            if *first != what {
                found.push(format!(
                    "{name}: about or often differ from another entry with this reason"
                ));
            }
            if hides_use.is_empty() {
                found.push(format!("{name}: hides_use is empty"));
            }
            let mut seen = BTreeSet::new();
            for kind in hides_use {
                if !kinds.contains(kind) {
                    found.push(format!("{name}: hides_use: no plan finds a {kind}"));
                }
                if !seen.insert(kind) {
                    found.push(format!("{name}: hides_use has {kind} twice"));
                }
            }
        }
    }
    found
}

fn fix<'a>(rules: &'a Rules, model: &Model, call: &str, input: &str) -> Option<&'a InputFix> {
    let call = format!("{}:{call}", model.service);
    let mut all = rules.fixes.input.iter();
    all.find(|fix| fix.call == call && fix.input == input)
}

fn says_so(plan: &Plan, call: &str, fix: &InputFix) -> Option<String> {
    let word = fix.leaves_out.as_ref()?;
    let limits = plan.limit.iter().filter(|limit| limit.call == call);
    let lists = plan.list.iter().filter(|entry| entry.call == call);
    let texts = limits.map(|limit| &limit.reason).chain(
        lists
            .flat_map(Entry::finds)
            .filter_map(|find| find.leaves_out.as_ref()),
    );
    let says_so = !word.is_empty() && { texts }.any(|text| text.contains(word));
    (!says_so).then(|| {
        format!(
            "without {} something is left out, so the plan needs a [[limit]] or leaves_out with `{word}`",
            fix.input
        )
    })
}

fn is_paging(entries: &[&Entry], wire: &str) -> bool {
    entries.iter().any(|entry| {
        let mut paging = entry.paging.iter();
        paging.any(|paging| paging.input == wire || paging.also.contains_key(wire))
    })
}

/// Whether the name or the description says that the answer depends on this input.
fn may_leave_out(input: &Input) -> bool {
    let name = input.name.as_str();
    let lower = name.to_lowercase();
    let text = plain(&input.documentation).to_lowercase();
    if names::is_token(name) || lower == "dryrun" {
        return false;
    }
    if is_page_size(&lower) {
        // SQS only returns pages if this is there.
        return text.contains("you must set");
    }
    let by_name = ["include", "show"]
        .iter()
        .any(|start| lower.starts_with(start))
        || ["Owner", "Scope", "Status"]
            .iter()
            .any(|part| name.contains(part))
        || ["PolicyName", "FunctionVersion", "Qualifier"].contains(&name);
    by_name
        || DEFAULTS.iter().any(|part| text.contains(part))
            && !EVERYTHING.iter().any(|part| text.contains(part))
}

/// Without the HTML and the line breaks.
fn plain(text: &str) -> String {
    let mut inside = false;
    let kept = text.chars().filter(|c| {
        let is_tag = inside || *c == '<';
        inside = is_tag && *c != '>';
        !is_tag
    });
    kept.collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The values of an enum that no entry sends for this input.
fn values_left_out(model: &Model, call: &Call, entries: &[&Entry], wire: &str) -> BTreeSet<String> {
    let Some(input) = input(call, wire) else {
        return BTreeSet::new();
    };
    let mut sent = BTreeMap::new();
    for value in entries.iter().filter_map(|entry| entry.input.get(wire)) {
        enums(model, &input.value, value, wire, &mut sent);
    }
    let mut missing = BTreeSet::new();
    for (path, (known, sent)) in sent {
        if sent.iter().any(|value| value.eq_ignore_ascii_case("all")) {
            continue;
        }
        let left = known.difference(&sent);
        let left = left.filter(|value| !value.eq_ignore_ascii_case("all"));
        missing.extend(left.map(|value| {
            if path == wire {
                (*value).to_string()
            } else {
                format!("{path} {value}")
            }
        }));
    }
    missing
}

/// For each enum in a value, what AWS knows and what is sent.
type Sent<'a> = BTreeMap<String, (BTreeSet<&'a str>, BTreeSet<&'a str>)>;

fn enums<'a>(
    model: &'a Model,
    target: &Target,
    value: &'a Value,
    path: &str,
    found: &mut Sent<'a>,
) {
    let Some(shape) = model.shapes.get(&target.target) else {
        return;
    };
    match value {
        Value::String(text) if shape.kind == "enum" => {
            let (known, sent) = found.entry(path.to_string()).or_default();
            known.extend(enum_values(shape));
            sent.insert(text);
        }
        Value::Array(items) => {
            for (member, item) in shape
                .member
                .iter()
                .flat_map(|m| items.iter().map(move |i| (m, i)))
            {
                enums(model, member, item, path, found);
            }
        }
        Value::Table(fields) => {
            for (name, value) in fields {
                if let Some(member) = member(shape, name) {
                    enums(model, member, value, &format!("{path}.{name}"), found);
                }
            }
        }
        _ => {}
    }
}
