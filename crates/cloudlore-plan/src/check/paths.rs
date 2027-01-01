//! Finds paths that lead nowhere. cloudlore would silently find nothing there.

use super::files::{Entry, Fields, Plan, Rules, TypedField};
use super::service::has_region;
use super::{answer_of, call_of};
use crate::answer::{ANY_DEPTH, Answer};
use crate::model::Model;

/// What the place at the end of a path must be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Anything,
    /// cloudlore ignores everything else there.
    Text,
}

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    for entry in rules.plan.entries() {
        check_answer(model, &rules.plan, entry, &mut found);
        check_sources(model, &rules.plan, entry, &mut found);
    }
    let mut rule = |place: &str, kind: Option<&str>, field: &str, want: Want| {
        let why = check_rule(model, &rules.plan, kind, field, want);
        found.extend(why.map(|why| format!("{place} {field}: {why}")));
    };
    for also in rules.plan.also.iter().filter(|a| !a.from.contains('/')) {
        rule("[[also]]", Some(&also.from), &also.field, Want::Text);
    }
    for one in &rules.plan.version {
        let field = format!("{}.{}", one.call, one.number);
        rule("[[version]]", Some(&one.kind), &field, Want::Anything);
    }
    for entry in &rules.plan.list {
        if let Some(off) = &entry.off {
            let field = format!("{}.{}", off.call, off.field);
            let place = format!("{}: off:", entry.call);
            rule(&place, entry.for_each.as_deref(), &field, Want::Text);
        }
    }
    for link in &rules.links.link {
        rule("links:", Some(&link.kind), &link.field, Want::Text);
        if let Some(when) = &link.when {
            rule("links: when", Some(&link.kind), when, Want::Anything);
        }
        if let Some(with) = &link.with {
            let field = format!("{}.{}", with.at, with.field);
            rule("links: with", Some(&link.kind), &field, Want::Text);
        }
        let parent = link.field.rsplit_once('.').map_or("", |(parent, _)| parent);
        for field in &link.detail {
            let field = format!("{parent}.{field}");
            rule("links: detail", Some(&link.kind), &field, Want::Anything);
        }
    }
    for summary in &rules.summary.summary {
        for field in &summary.fields {
            rule("summary:", Some(&summary.kind), field, Want::Anything);
        }
    }
    for keep in &rules.sensitive.keep {
        rule("sensitive: keep", None, &keep.field, Want::Anything);
    }
    for hide in &rules.sensitive.hide {
        rule(
            "sensitive: hide",
            Some(&hide.kind),
            &hide.field,
            Want::Anything,
        );
    }
    for hide in rules.sensitive.hide.iter().filter(|h| has_filter(&h.field)) {
        found.push(format!("sensitive: hide {}: {NO_FILTER}", hide.field));
    }
    for hide in &rules.sensitive.hide {
        let level = one_level(model, &rules.plan, &hide.kind, &hide.field);
        found.extend(level.map(|name| {
            format!(
                "sensitive: hide {}: `{name}` can have another one inside, so this needs `**`",
                hide.field
            )
        }));
    }
    for link in &rules.links.link {
        let why = wrong_target(link, rules.plan.global).or_else(|| no_parent(link, &rules.plan));
        found.extend(why.map(|why| format!("links: {}: {why}", link.field)));
    }
    found
}

/// What is wrong with how a link finds the other resource.
fn wrong_target(link: &TypedField, is_global: bool) -> Option<String> {
    let text = |why: &str| Some(why.to_string());
    if link.names.is_none() && !link.or_names.is_empty() {
        return text("or_names needs names");
    }
    if link.below && (link.names.is_some() || link.arn.is_some()) {
        return text("below looks for a ref, so names and arn do nothing");
    }
    if let Some(by) = &link.named_by {
        if link.names.is_none() {
            return text("named_by needs names");
        }
        if by.fields().next().is_none() {
            return text("named_by: the key has no field");
        }
    } else if link.names.is_some() && link.arn.is_some() {
        return text("names and arn cannot be together");
    }
    let or_arn = link.with.as_ref().and_then(|with| with.or_arn.as_deref());
    let mut arns = [link.arn.as_deref(), or_arn].into_iter().flatten();
    let is_arn = link.named_by.is_none();
    if let Some(why) = arns.find_map(|arn| wrong_arn(arn, is_arn, is_global)) {
        return Some(why);
    }
    // A field can also only say that something is on.
    let has_part = |arn: &String| arn.contains("{}") || arn.contains("{name}");
    if link.arn.as_ref().is_some_and(|arn| !has_part(arn)) {
        return text("the ARN has no {}");
    }
    let has_place = link.arn.as_ref().is_some_and(|arn| arn.contains("{with}"));
    let Some(with) = &link.with else {
        return has_place.then(|| "nothing gives a value for {with}".to_string());
    };
    let rest = link.field.strip_prefix(with.at.as_str());
    if !rest.is_some_and(|rest| rest.starts_with('.')) {
        return Some(format!("with: it does not start with {}", with.at));
    }
    if or_arn.is_some_and(|arn| !arn.contains("{}")) {
        return text("with: or_arn has no {}");
    }
    if or_arn.is_some_and(|arn| arn.contains("{with}")) {
        return text("with: or_arn is for when there is no {with}");
    }
    (!has_place).then(|| "with: the ARN has no {with}".to_string())
}

/// Only a link to its parent says what the parent of a resource is.
fn no_parent(link: &TypedField, plan: &Plan) -> Option<String> {
    let needs_one = link.arn.as_ref()?.contains("{parent}");
    let mut lists = plan.list.iter().filter(|list| list.parent_link.is_some());
    let has_one = lists.any(|list| list.finds().iter().any(|find| find.kind == link.kind));
    (needs_one && !has_one).then(|| "{parent}: no list for this type has a parent_link".to_string())
}

/// What is wrong with the template of an ARN, or of another text to look for. A wrong one never leads
/// anywhere.
fn wrong_arn(arn: &str, is_arn: bool, is_global: bool) -> Option<String> {
    for part in arn.split('{').skip(1) {
        let name = part.split('}').next().unwrap_or_default();
        if !["", "region", "account", "with", "name", "parent"].contains(&name) {
            return Some(format!("nothing gives a value for {{{name}}}"));
        }
    }
    if !is_arn {
        return None;
    }
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let ["arn", "aws", _, region, account, _] = parts.as_slice() else {
        return Some(format!("{arn} is not an ARN"));
    };
    if !["", "{account}"].contains(account) {
        return Some(format!("{arn} is not an ARN"));
    }
    match *region {
        "{region}" if is_global => Some("a global plan has no {region}".to_string()),
        "" | "{region}" => None,
        fixed if is_global && has_region(fixed) => None,
        _ => Some("an ARN needs {region}, not a fixed one".to_string()),
    }
}

/// The first step of a path after which the same type can come again, if the path goes on with a
/// name. Then it only reaches some of them.
fn one_level<'a>(model: &Model, plan: &Plan, kind: &str, field: &'a str) -> Option<&'a str> {
    let (call, rest) = field.split_once('.')?;
    let steps: Vec<&str> = rest.split('.').collect();
    for entry in plan.entries().filter(|entry| entry.stored_as() == call) {
        for fields in entry.finds().iter().filter(|fields| fields.kind == kind) {
            let Some(answer) = answer_of(model, plan, entry) else {
                continue;
            };
            for (at, next) in steps.iter().enumerate() {
                // First the item itself. The whole answer never comes again inside itself.
                let start = if at == 0 {
                    fields.whole_path(".")
                } else {
                    fields.whole_path(&steps[..at].join("."))
                };
                let places = answer.find(&start).unwrap_or_default();
                let is_deep = places
                    .into_iter()
                    .any(|place| answer.is_inside_itself(place));
                if is_deep && *next != ANY_DEPTH {
                    return Some(if at == 0 { call } else { steps[at - 1] });
                }
                if *next == ANY_DEPTH {
                    break;
                }
            }
        }
    }
    None
}

/// Checks a field of another service that `section` names, given that service's model and plan.
pub fn elsewhere(
    section: &str,
    model: &Model,
    plan: &Plan,
    kind: &str,
    field: &str,
) -> Option<String> {
    check_rule(model, plan, Some(kind), field, Want::Text)
        .map(|why| format!("[[{section}]] {field}: {why}"))
}

const NO_FILTER: &str = "a filter does not work here, so this would never match";

/// The code that changes values, and does not only read them, ignores filters.
fn has_filter(path: &str) -> bool {
    path.contains('[')
}

/// The paths of an entry that lead into its own answer.
fn check_answer(model: &Model, plan: &Plan, entry: &Entry, found: &mut Vec<String>) {
    let Some(answer) = answer_of(model, plan, entry) else {
        return;
    };
    let mut problem = |text: String| found.push(format!("{}: {text}", entry.call));
    if let Some(name) = &entry.json_body {
        match answer.payload() {
            Some((payload, _)) if payload == name => {}
            Some((payload, _)) => problem(format!(
                "json_body: the model calls the body `{payload}`, not `{name}`"
            )),
            None => problem("json_body: in the model, the body is not a single field".into()),
        }
    }
    for path in &entry.json {
        // The field itself must be a text, but it can be inside another JSON text.
        let others = entry.json.iter().filter(|other| *other != path);
        let others = others.map(String::as_str);
        if let Some(call) = call_of(model, &entry.call) {
            let body = entry.json_body.as_deref();
            let answer = Answer::new(model, call, others, body, &plan.protocol.lists)
                .with_maps(&plan.protocol.maps);
            if let Err(why) = check_path(&answer, path, Want::Text) {
                problem(format!("json: {why}"));
            }
        }
        if has_filter(path) {
            problem(format!("json {path}: {NO_FILTER}"));
        }
    }
    for fields in entry.finds() {
        if let Err(why) = check_items(&answer, fields) {
            problem(format!("items: {why}"));
            continue;
        }
        for (field, path, want) in paths(fields) {
            if let Err(why) = check_path(&answer, &path, want) {
                problem(format!("{field}: {why}"));
            }
        }
        if let Some(tags) = fields.tags.as_ref().filter(|tags| has_filter(tags)) {
            problem(format!("tags {tags}: {NO_FILTER}"));
        }
    }
}

/// The name of each field that holds a path, and that path from the start of the answer.
fn paths(fields: &Fields) -> Vec<(&'static str, String, Want)> {
    let arn = fields.arn.as_ref().filter(|arn| !arn.starts_with("arn:"));
    let texts = [
        ("key", fields.key.as_ref()),
        ("name", fields.name.as_ref()),
        ("arn", arn),
        ("owner", fields.owner.as_ref()),
        ("title", fields.title.as_ref()),
        ("region", fields.region.as_ref()),
    ];
    let texts = texts
        .into_iter()
        .filter_map(|(name, path)| Some((name, path?)))
        .chain(
            fields
                .refs
                .iter()
                .filter(|path| !path.contains('{'))
                .map(|path| ("refs", path)),
        );
    let texts = texts.chain(fields.left_behind.iter().map(|path| ("left_behind", path)));
    let texts = texts.map(|(name, path)| (name, fields.whole_path(path), Want::Text));
    let others = fields.tags.iter().map(|path| ("tags", path));
    let others = others.chain(fields.gaps.iter().map(|path| ("gaps", path)));
    let others = others.map(|(name, path)| (name, fields.whole_path(path), Want::Anything));
    // `.` for the whole answer
    texts
        .chain(others)
        .filter(|(_, path, _)| path != ".")
        .collect()
}

/// If the items are not there, every other path is wrong too. That is reported only once.
fn check_items(answer: &Answer<'_>, fields: &Fields) -> Result<(), String> {
    match fields.whole_path(".").as_str() {
        "." => Ok(()),
        items => check_path(answer, items, Want::Anything),
    }
}

fn check_path(answer: &Answer<'_>, path: &str, want: Want) -> Result<(), String> {
    let places = answer.find(path)?;
    if want == Want::Text && !places.iter().any(|place| answer.is_text(*place)) {
        return Err(format!("`{path}` is not a text"));
    }
    Ok(())
}

/// The inputs that come from resources that were found before.
fn check_sources(model: &Model, plan: &Plan, entry: &Entry, found: &mut Vec<String>) {
    let own = entry.finds().first().map(|fields| fields.kind.as_str());
    let own = own.filter(|_| !plan.list.iter().any(|list| std::ptr::eq(list, entry)));
    let mut problem = |text: String| found.push(format!("{}: {text}", entry.call));
    for kind in own.iter().copied().chain(entry.for_each.as_deref()) {
        if !plan.finds(kind) {
            problem(format!("no call finds resources of type `{kind}`"));
        }
    }
    let parent = entry.for_each.as_deref().or(own);
    let binds = entry.bind.iter().map(|(input, path)| (parent, input, path));
    let batch = entry.batch.iter().map(|b| (own, &b.input, &b.path));
    for (kind, input, path) in binds.chain(batch) {
        let Some(kind) = kind else {
            problem(format!("the input {input} has no resource to come from"));
            continue;
        };
        if let Some(first) = &entry.after {
            if let Err(why) = check_after(model, plan, entry, first, path) {
                problem(format!("input {input}, after {first}: {why}"));
            }
            continue;
        }
        // The resource's own ARN, which every type with an `arn` has.
        if path == "{name}" || path == "{arn}" && plan.has_arn(kind) {
            continue;
        }
        if let Err(why) = check_item(model, plan, kind, path) {
            problem(format!("input {input}, from type `{kind}`: {why}"));
        }
    }
    placeholders(plan, entry, &mut problem);
    for input in &entry.same {
        let known = plan
            .list
            .iter()
            .filter(|list| list.finds().iter().any(|f| Some(f.kind.as_str()) == own))
            .any(|list| list.bind.contains_key(input));
        if !known {
            problem(format!("same: no list call for this type binds {input}"));
        }
    }
}

/// Checks a path that starts at the answer of an earlier detail call for the same type.
fn check_after(
    model: &Model,
    plan: &Plan,
    entry: &Entry,
    first: &str,
    path: &str,
) -> Result<(), String> {
    let kind = |entry: &Entry| entry.finds().first().map(|fields| fields.kind.clone());
    let earlier = plan.detail.iter();
    let earlier = earlier.take_while(|other| !std::ptr::eq(*other, entry));
    let mut earlier = earlier.filter(|other| kind(other) == kind(entry));
    let source = earlier
        .find(|other| other.stored_as() == first)
        .ok_or("no earlier [[detail]] for this type has that name")?;
    // An unknown call is reported elsewhere.
    answer_of(model, plan, source).map_or(Ok(()), |answer| check_path(&answer, path, Want::Text))
}

/// An ARN template can only name what is known when the resource is found.
fn placeholders(plan: &Plan, entry: &Entry, problem: &mut dyn FnMut(String)) {
    if !plan.list.iter().any(|list| std::ptr::eq(list, entry)) {
        return;
    }
    let templates = entry
        .finds()
        .iter()
        .filter_map(|find| Some((find, find.arn.as_deref()?)));
    for (find, template) in templates.filter(|(_, arn)| arn.starts_with("arn:")) {
        for part in template.split('{').skip(1) {
            let name = part.split('}').next().unwrap_or_default();
            let known = ["region", "account", "owner", "name"].contains(&name);
            if !known && !entry.bind.contains_key(name) {
                problem(format!("arn: nothing gives a value for {{{name}}}"));
            }
            if name == "owner" && find.owner.is_none() {
                problem(format!("type `{}`: {{owner}} needs `owner`", find.kind));
            }
        }
    }
}

/// Checks a path that starts at the item of a list call.
fn check_item(model: &Model, plan: &Plan, kind: &str, path: &str) -> Result<(), String> {
    for list in &plan.list {
        for fields in list.finds().iter().filter(|fields| fields.kind == kind) {
            if let Some(answer) = answer_of(model, plan, list)
                && check_items(&answer, fields).is_ok()
            {
                check_path(&answer, &fields.whole_path(path), Want::Text)?;
            }
        }
    }
    // A resource that is only known by its ARN has no fields.
    if path != "." && plan.also.iter().any(|also| also.kind == kind) {
        return Err(format!(
            "[[also]] only gives an ARN, so there is no `{path}`"
        ));
    }
    Ok(())
}

/// Checks a field that starts with the name of a call, and then goes on in what the call
/// stores for a type. Without a type, any will do.
fn check_rule(
    model: &Model,
    plan: &Plan,
    kind: Option<&str>,
    field: &str,
    want: Want,
) -> Option<String> {
    let (name, rest) = field.split_once('.').unwrap_or((field, "."));
    let mut why = format!(
        "the plan has no call {name}{}",
        kind.map(|kind| format!(" for type `{kind}`"))
            .unwrap_or_default()
    );
    for entry in plan.entries().filter(|entry| entry.stored_as() == name) {
        for fields in entry.finds() {
            if kind.is_some_and(|kind| kind != fields.kind) {
                continue;
            }
            // Unknown calls are reported elsewhere.
            let answer = answer_of(model, plan, entry)?;
            let path = fields.whole_path(rest);
            if path == "." || check_items(&answer, fields).is_err() {
                return None;
            }
            match check_path(&answer, &path, want) {
                Ok(()) => return None,
                Err(error) => why = error,
            }
        }
    }
    Some(why)
}
