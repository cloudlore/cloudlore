//! The built-in link rules of every service, compared with `testdata/links.toml`.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// `{"a": {"b": value}}` for `a.b`, and `{"a": [{"x": "1", "b": value}]}` for `a[x=1].b`.
fn nested(path: &str, value: Value) -> Value {
    // A filter can have colons in it, but no dots.
    path.rsplit('.')
        .fold(value, |inner, step| match step.split_once('[') {
            None if step == "*" => json!({ "ANY": inner }),
            None if step == "**" => json!({ "ANY": { "DEEPER": inner } }),
            None => json!({ step: inner }),
            Some((name, filter)) => {
                let (key, wanted) = filter.trim_end_matches(']').split_once('=').unwrap();
                let mut item = inner.as_object().cloned().unwrap_or_default();
                item.insert(key.into(), wanted.into());
                json!({ name: [item] })
            }
        })
}

/// Adds the fields of `other` at the same places.
fn add(value: &mut Value, other: Value) {
    match (value, other) {
        (Value::Object(own), Value::Object(other)) => {
            for (key, field) in other {
                add(own.entry(key).or_insert(Value::Null), field);
            }
        }
        (Value::Array(own), Value::Array(other)) => {
            for (item, other) in own.iter_mut().zip(other) {
                add(item, other);
            }
        }
        // `nested` only makes a list for a step with a filter.
        (value @ Value::Object(_), Value::Array(other)) => {
            *value = json!([value.take()]);
            add(value, other.into());
        }
        (value, other) => *value = other,
    }
}

/// The list with this name, at any depth.
fn list_in<'a>(value: &'a mut Value, name: &str) -> Option<&'a mut Vec<Value>> {
    let fields = match value {
        Value::Object(map) => map
            .iter_mut()
            .map(|(key, one)| (key == name, one))
            .collect(),
        Value::Array(list) => list.iter_mut().map(|one| (false, one)).collect(),
        _ => Vec::new(),
    };
    fields.into_iter().find_map(|(is_it, one)| {
        if is_it && one.is_array() {
            one.as_array_mut()
        } else {
            list_in(one, name)
        }
    })
}

/// The rules of every service, and the real hiding.
pub(super) struct Real {
    rules: BTreeMap<String, Vec<LinkRule>>,
    with_parts: HashSet<String>,
    finder: Finder,
    hider: Hider,
}

impl Real {
    pub(super) fn new() -> Self {
        let plans: Vec<_> = crate::available_services()
            .into_iter()
            .flat_map(|name| crate::Plan::load(name).unwrap())
            .collect();
        let hidden = plans.iter().flat_map(crate::Plan::sensitive).cloned();
        let mut with_parts = HashSet::new();
        for plan in &plans {
            let finds = plan.list.iter().flat_map(|list| &list.find);
            for find in finds.filter(|find| find.has_parts) {
                with_parts.insert(format!("{}/{}", plan.service.name, find.kind));
            }
        }
        Self {
            with_parts,
            finder: Finder::new().unwrap(),
            hider: Hider::new(hidden.collect()).unwrap(),
            rules: plans
                .into_iter()
                .map(|plan| (plan.service.name, plan.links))
                .collect(),
        }
    }

    pub(super) fn sample(
        &self,
        id: &str,
        name: &str,
        arn: &str,
        refs: Vec<String>,
        config: Value,
    ) -> Found {
        let mut found = queue(name, config, &[]);
        let (service, kind) = id.split_once('/').unwrap();
        found.resource.service = service.into();
        found.resource.kind = kind.into();
        found.resource.arn = Some(arn.into());
        found.resource.account = "111122223333".into();
        found.refs = refs;
        found.has_parts = self.with_parts.contains(id);
        found
    }

    pub(super) fn connect(&self, all: &mut [Found]) {
        let rules = self.rules.iter();
        let rules = rules.map(|(name, rules)| (name.as_str(), rules.as_slice()));
        self.finder.connect(all, &rules.collect(), &self.hider);
    }
}

const OWN: &str = "arn:aws:own:us-east-1:111122223333:own/own";

/// One line of `testdata/links.toml`.
struct Line<'a> {
    own: &'a str,
    field: &'a str,
    kind: &'a str,
    reverse: bool,
    /// The other resource, and the key that the field has. Nothing if it is not collected.
    target: Option<(&'a str, &'a toml::Table, &'a str)>,
    /// What the link has if the other resource is not there
    text: String,
    more: toml::Table,
}

impl<'a> Line<'a> {
    fn new(own: &'a str, field: &'a str, line: &'a toml::Value, targets: &'a toml::Table) -> Self {
        let more = line.as_table().cloned().unwrap_or_default();
        let link = line.get("link").unwrap_or(line).as_str().unwrap();
        let reverse = link.contains(" <- ");
        let (kind, to) = link
            .split_once(if reverse { " <- " } else { " -> " })
            .unwrap();
        let other = line.get("target").and_then(toml::Value::as_table);
        let target = to.split_once(" by ").map(|(name, key)| {
            let known = || targets[name].as_table().unwrap();
            (name, other.unwrap_or_else(known), key)
        });
        let text = match target {
            Some((_, target, key)) => target[key].as_str().unwrap(),
            None if to == "itself" => OWN,
            None => to,
        };
        let value = more
            .get("value")
            .map_or("{}", |value| value.as_str().unwrap());
        let text = value.replace("{}", text);
        Self {
            own,
            field,
            kind,
            reverse,
            target,
            text,
            more,
        }
    }

    /// The links that start at one of the two, as (kind, other end, field, detail).
    fn links(
        &self,
        real: &Real,
        value: &str,
        with_target: bool,
        with_condition: bool,
    ) -> Vec<[String; 4]> {
        let (parent, last) = self.field.rsplit_once('.').unwrap();
        let mut item = json!({ last: value });
        if let Some(beside) = self.more.get("beside") {
            let beside = serde_json::to_value(beside).unwrap();
            let item = item.as_object_mut().unwrap();
            item.extend(beside.as_object().unwrap().clone());
        }
        let mut config = nested(parent, item);
        if let Some(other) = self.more.get("beside_list") {
            let step = parent.rsplit('.').next().unwrap();
            let name = step.split('[').next().unwrap();
            let list = list_in(&mut config, name).unwrap();
            list.push(serde_json::to_value(other).unwrap());
        }
        if let Some(path) = self.more.get("only_if").filter(|_| with_condition) {
            add(&mut config, nested(path.as_str().unwrap(), json!({})));
        }
        let mut own = real.sample(self.own, "own", OWN, Vec::new(), config);
        own.parent = self.more.get("parent").map(|parent| FoundLink {
            kind: "member_of".to_owned(),
            to_ref: parent.as_str().unwrap().to_owned(),
            source_field: String::new(),
            detail: String::new(),
            by_wildcard: false,
        });
        let mut all = vec![own];
        if let Some((kind, target, _)) = self.target.filter(|_| with_target) {
            let get = |key: &str| target[key].as_str().unwrap();
            let others = target
                .iter()
                .filter(|(key, _)| !["name", "arn"].contains(&key.as_str()));
            let refs = others
                .map(|(_, value)| value.as_str().unwrap().into())
                .collect();
            let settings = self.more.get("settings").cloned();
            let settings = settings.unwrap_or_else(|| toml::Table::new().into());
            let settings = serde_json::to_value(settings).unwrap();
            all.push(real.sample(kind, get("name"), get("arn"), refs, settings));
        }
        real.connect(&mut all);
        let from = if self.reverse && with_target {
            all.pop()
        } else {
            Some(all.remove(0))
        };
        let links = from.unwrap().resource.links.into_iter();
        links
            .map(|link| [link.kind, link.to_ref, link.source_field, link.detail])
            .collect()
    }

    fn check(&self, real: &Real, problems: &mut Vec<String>) {
        let name = format!("{} {} {}", self.own, self.field, self.kind);
        let detail = self
            .more
            .get("detail")
            .map_or("", |text| text.as_str().unwrap());
        let detail = detail.replace("{own}", OWN);
        let arn = self
            .target
            .map(|(_, target, _)| target["arn"].as_str().unwrap());
        let field = self.field.to_string();
        let expected = if self.reverse {
            [
                self.kind.into(),
                OWN.into(),
                format!("{field} of {OWN}"),
                detail,
            ]
        } else {
            [
                self.kind.into(),
                arn.unwrap_or(&self.text).into(),
                field,
                detail,
            ]
        };
        let mut must = |ok: bool, what: &str, found: &[[String; 4]]| {
            if !ok {
                problems.push(format!("{name}: {what}, found {found:?}"));
            }
        };
        let found = self.links(real, &self.text, true, true);
        must(found.contains(&expected), "the link is missing", &found);
        let others = self
            .more
            .get("others")
            .map_or(0, |count| count.as_integer().unwrap());
        let count = i64::try_from(found.len()).unwrap();
        must(count == 1 + others, "there are others", &found);
        if self.more.contains_key("only_if") {
            let found = self.links(real, &self.text, true, false);
            must(
                !found.contains(&expected),
                "it does not need its condition",
                &found,
            );
        }
        if let Some(ignored) = self.more.get("ignores") {
            let found = self.links(real, ignored.as_str().unwrap(), true, true);
            must(found.is_empty(), "nothing should be here", &found);
        }
        // A name that means nothing here is no link. Everything else is kept as it is.
        if self.target.is_some() {
            let found = self.links(real, &self.text, false, true);
            let kind = if self.reverse { "used_by" } else { self.kind };
            let is_there = found.iter().any(|link| link[0] == kind);
            let if_found = self.more.contains_key("if_found");
            must(
                is_there != if_found,
                "without the other resource it is wrong",
                &found,
            );
        }
    }
}

/// AWS's documentation shows the ARN of a role as the ID of an access entry. The stack made the
/// entry, and not the role.
#[test]
fn a_stack_contains_the_access_entry_and_not_its_role() {
    let real = Real::new();
    let role = "arn:aws:iam::1:role/dev";
    let entry = "arn:aws:eks:us-east-1:1:access-entry/prod/role/1/dev/a1";
    let stack = "arn:aws:cloudformation:us-east-1:1:stack/acc/1";
    for (id, has_entry, expected) in [
        (role, true, Some(entry)),
        (entry, true, Some(entry)),
        (role, false, None),
    ] {
        let resources = json!({"ListStackResources": {"StackResourceSummaries": [
            {"ResourceType": "AWS::EKS::AccessEntry", "PhysicalResourceId": id},
        ]}});
        let sample = |kind, name, arn, config| real.sample(kind, name, arn, Vec::new(), config);
        let mut all = vec![
            sample("cloudformation/stack", "acc", stack, resources),
            sample("iam/role", "dev", role, json!({})),
        ];
        if has_entry {
            all.push(sample("eks/access-entry", role, entry, json!({})));
        }
        real.connect(&mut all);
        let links = all.remove(0).resource.links.into_iter();
        let contained: Vec<String> = links
            .filter(|link| link.kind == "contains")
            .map(|link| link.to_ref)
            .collect();
        assert_eq!(contained, Vec::from_iter(expected), "{id}");
    }
}

/// What is wrong with the rules of `only`, or of every service.
fn wrong_links(real: &Real, only: Option<&str>) -> Vec<String> {
    let known: toml::Table = include_str!("../../../../../testdata/links.toml")
        .parse()
        .unwrap();
    let targets = known["targets"].as_table().unwrap();
    let mut problems = Vec::new();
    let mut lines = BTreeSet::new();
    let is_wanted = |service: &str| only.is_none_or(|only| only == service);
    for (own, fields) in known["links"].as_table().unwrap() {
        if !is_wanted(own.split('/').next().unwrap()) {
            continue;
        }
        for (field, line) in fields.as_table().unwrap() {
            let one = std::slice::from_ref(line);
            for line in line.as_array().map_or(one, Vec::as_slice) {
                let line = Line::new(own, field, line, targets);
                lines.insert(format!("{own} {field} {}", line.kind));
                line.check(real, &mut problems);
            }
        }
    }
    for (service, rules) in real.rules.iter().filter(|(name, _)| is_wanted(name)) {
        for rule in rules {
            let name = format!("{service}/{} {} {}", rule.resource, rule.field, rule.kind);
            if !lines.contains(&name) {
                problems.push(format!("{name}: it is not in testdata/links.toml"));
            }
        }
    }
    // Without a rule, some ARNs are still found as a mention.
    for line in lines {
        let (own, rest) = line.split_once(' ').unwrap();
        let (service, kind) = own.split_once('/').unwrap();
        let mut rules = real.rules[service].iter();
        if !rules.any(|r| r.resource == kind && format!("{} {}", r.field, r.kind) == rest) {
            problems.push(format!("{line}: there is no rule for it"));
        }
    }
    problems
}

#[test]
fn every_field_that_points_somewhere_gives_its_link() {
    let problems = wrong_links(&Real::new(), None);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The other ways to write a resource, such as its ID or address.
#[test]
fn every_type_is_known_by_its_other_names() {
    let known: toml::Table = include_str!("../../../../../testdata/links.toml")
        .parse()
        .unwrap();
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for service in crate::available_services() {
        for plan in crate::Plan::load(service).unwrap() {
            let finds = plan.list.iter().flat_map(|list| &list.find);
            let finds = finds.map(|find| (&find.kind, &find.refs));
            let joins = plan.join.iter().map(|join| (&join.kind, &join.refs));
            let details = plan
                .detail
                .iter()
                .map(|detail| (&detail.kind, &detail.refs));
            let all = finds.chain(joins).chain(details);
            for (kind, refs) in all.filter(|(_, refs)| !refs.is_empty()) {
                let own = format!("{}/{kind}", plan.service.name);
                found.entry(own).or_default().extend(refs.iter().cloned());
            }
        }
    }
    let known: BTreeMap<String, Vec<String>> = known["refs"].clone().try_into().unwrap();
    assert_eq!(found, known);
}
