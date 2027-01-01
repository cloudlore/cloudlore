//! Finds what resources point to. Runs before secrets are hidden, so that a reference inside a
//! hidden value is not lost.

mod arn;
mod index;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use cloudlore_core::{FoundLink, HIDDEN, Hider, RawResource, decode_base64, values_at};
use regex::Regex;
use serde_json::Value;

use crate::rules::{LinkRule, With};

use arn::{aws_host, innermost, is_wildcard_for, part_of, plain_start, shorten};
use index::{Index, Lookup};

/// What a link says if its name stands for several resources.
const SHARED_NAME: &str = "more than one has this name";

/// The region of services such as IAM.
pub(crate) const GLOBAL: &str = "global";

/// A resource, and the other values that point to it, such as an ID or an address.
pub(crate) struct Found {
    pub(crate) resource: RawResource,
    pub(crate) refs: Vec<String>,
    /// The link to the resource that this one was listed for.
    pub(crate) parent: Option<FoundLink>,
    /// Whether a longer ARN means something inside this resource.
    pub(crate) has_parts: bool,
}

pub(crate) struct Finder {
    arn: Regex,
    url: Regex,
    host: Regex,
    bucket: Regex,
    aws_address: Regex,
    id: Regex,
}

impl Finder {
    pub(crate) fn new() -> Result<Self, regex::Error> {
        // An edge of a word that only knows ASCII, because the other kind is far slower.
        Ok(Self {
            arn: Regex::new(
                r#"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9*-]*:[a-z0-9*-]*:(?:\$\{[^}"\\]*\}|[A-Za-z0-9_.+=@/:*?$%~!-])+"#,
            )?,
            url: Regex::new(r#"https?://[^\s"'\\,;|<>{}\[\]()]+"#)?,
            host: Regex::new(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")?,
            // The host, and the first two parts of the path
            aws_address: Regex::new(
                r"(?i)(?-u:\b)((?:[a-z0-9-]+\.)+amazonaws\.com)(?::[0-9]+)?(?:/([a-z0-9_.-]+))?(?:/([a-z0-9_.-]+))?",
            )?,
            // Such as `fs-0a1b2c3d4e5f60718`
            id: Regex::new(r"(?-u:\b)[a-z]{1,10}-[0-9a-f]{8,17}(?-u:\b)")?,
            bucket: Regex::new(r"(?-u:\b)s3[an]?://([a-z0-9][a-z0-9.-]+[a-z0-9])")?,
        })
    }

    /// Fills in the links of every resource. `rules` are per service. `hider` says what is a secret.
    pub(crate) fn connect(
        &self,
        all: &mut [Found],
        rules: &HashMap<&str, &[LinkRule]>,
        hider: &Hider,
    ) {
        let index = Index::new(all);
        // By the ID of the resource that a link starts from.
        let mut links: HashMap<String, Vec<FoundLink>> = HashMap::new();
        // Two fields can say the same thing. Holds the place in the list above.
        let mut seen = HashMap::new();
        for found in all.iter() {
            let service = found.resource.service.as_str();
            let rules = rules.get(service).copied().unwrap_or_default();
            let id = found.resource.id();
            let parent = found.parent.clone().map(|link| (id, link));
            let near = Lookup {
                index: &index,
                region: &found.resource.region,
            };
            let own = self.find(&found.resource, rules, near, hider);
            for (from, link) in parent.into_iter().chain(own) {
                let links = links.entry(from.clone()).or_default();
                // One allows some actions and the other all but some, so they stay apart.
                let all_but = link.detail.starts_with("NotAction: ");
                match seen.entry((from, link.kind.clone(), link.to_ref.clone(), all_but)) {
                    Entry::Vacant(new) => {
                        new.insert(links.len());
                        links.push(link);
                    }
                    // Two statements of a policy can allow different things.
                    Entry::Occupied(known) => {
                        let known = &mut links[*known.get()];
                        add_detail(known, &link.detail);
                        known.by_wildcard &= link.by_wildcard;
                    }
                }
            }
        }
        for found in all {
            found.resource.links = links.remove(&found.resource.id()).unwrap_or_default();
        }
    }

    /// The links that this resource knows about, each with the ID of where it starts. Most start
    /// at the resource itself.
    fn find(
        &self,
        resource: &RawResource,
        rules: &[LinkRule],
        index: Lookup<'_, '_>,
        hider: &Hider,
    ) -> Vec<(String, FoundLink)> {
        let config = Value::Object(resource.config.clone());
        // A link rule keeps what it finds, so it only sees this.
        let public = hider.config(resource);
        let mut here = public.clone();
        drop_other_accounts(&mut here, &resource.account);
        let mut found = OwnLinks::new(resource);
        for rule in rules.iter().filter(|r| r.resource == resource.kind) {
            let when = rule.when.as_ref();
            if when.is_some_and(|path| values_at(&public, path).is_empty()) {
                continue;
            }
            // Names and parts of ARNs are about this account.
            let is_part = rule.names.is_some() || rule.arn.is_some();
            for Part { text, detail, arn } in parts(if is_part { &here } else { &public }, rule) {
                let text = text.strip_prefix(rule.strip.as_str()).unwrap_or(text);
                let arn = arn.map(|arn| whole_arn(&arn, text, resource));
                if rule.ignore.iter().any(|ignored| ignored == text) {
                    found.ignored.insert(text);
                    continue;
                }
                if text.is_empty() || text.contains(HIDDEN) {
                    continue;
                }
                let mut is_shared = false;
                let targets = if let Some(kind) = &rule.names {
                    let kinds = || std::iter::once(kind).chain(&rule.or_names);
                    let named = |kind: &String| index.named(&resource.service, kind, text);
                    let found = kinds().map(named).find(|found| !found.is_empty());
                    is_shared = found.is_none()
                        && kinds().any(|kind| index.is_shared(&resource.service, kind, text));
                    found.unwrap_or_default()
                } else if let Some(arn) = &arn {
                    index.resolve(arn, false)
                } else {
                    index.resolve(text, rule.arns_only)
                };
                if rule.if_found && targets.is_empty() {
                    continue;
                }
                // Without the other resource, there is nothing the link could start from. Still,
                // something uses this one.
                let turned = rule.reverse && targets.is_empty();
                if rule.reverse && !turned {
                    found.add_reversed(rule, targets, &detail);
                    continue;
                }
                if is_shared {
                    found.add_shared(rule, text);
                    continue;
                }
                // The name of a service alone does not say in which cluster it is.
                let whole = arn.as_deref().filter(|_| rule.with.is_some());
                found.add(rule, whole.unwrap_or(text), targets, &detail, turned);
            }
        }
        self.add_mentions(&config, &public, index, &mut found);
        found.links
    }

    /// Weaker evidence: an ARN or an address anywhere else.
    fn add_mentions(
        &self,
        config: &Value,
        public: &Value,
        index: Lookup<'_, '_>,
        found: &mut OwnLinks<'_>,
    ) {
        each_text(
            config,
            Some(public),
            &mut Vec::new(),
            &mut |text, path, is_hidden| {
                if found.ignored.contains(text) {
                    return;
                }
                // User data is base64, and always hidden.
                let decoded = if is_hidden { from_base64(text) } else { None };
                let text = decoded.as_deref().unwrap_or(text);
                for (target, by_wildcard) in
                    self.mentions(text, path.last().unwrap_or(&""), is_hidden, index)
                {
                    let is_new = match found.known.get(&target) {
                        // The exact name says more than the wildcard did.
                        Some(only_by_wildcard) => *only_by_wildcard && !by_wildcard,
                        None => true,
                    };
                    if target != found.own && is_new {
                        let link = FoundLink {
                            kind: "mentions".to_owned(),
                            to_ref: target,
                            source_field: path.join("."),
                            detail: String::new(),
                            by_wildcard,
                        };
                        found.links.push((found.own.clone(), link));
                    }
                }
            },
        );
    }

    /// What `text` points to. If the text is hidden, only the ID of a collected resource or the
    /// start of an unknown one is returned, because the rest could be the secret.
    ///
    /// Also says whether only a wildcard leads there.
    fn mentions(
        &self,
        text: &str,
        setting: &str,
        is_hidden: bool,
        index: Lookup<'_, '_>,
    ) -> Vec<(String, bool)> {
        let mut found = Vec::new();
        let mut add = |targets: Vec<&str>, unknown: Option<String>, by: &str| {
            if targets.is_empty() {
                found.extend(unknown.map(|unknown| (unknown, false)));
            }
            let targets = targets.into_iter();
            found.extend(targets.map(|to| (to.to_owned(), is_wildcard_for(by, to))));
        };
        if is_hidden {
            add(index.named_in_settings(text, setting), None, "");
            for id in self.id.find_iter(text) {
                add(index.exact(id.as_str()).into_iter().collect(), None, "");
            }
        }
        for bucket in self.bucket.captures_iter(text) {
            let name = bucket.get(1).map_or("", |name| name.as_str());
            add(index.named("s3", "bucket", name), None, "");
        }
        for arn in self.arn.find_iter(text) {
            let longer = index.with_comma(text, arn.start(), arn.end());
            if !longer.is_empty() {
                add(longer, None, "");
                continue;
            }
            let arn = innermost(arn.as_str());
            // A full stop or colon at the end belongs to the sentence.
            let arn = arn.trim_end_matches(['.', ':']);
            let mut targets = index.resolve(arn, false);
            if is_hidden && targets.is_empty() {
                let (start, _) = plain_start(arn);
                targets = index.resolve(start.trim_end_matches(['.', ':']), false);
                add(targets, Some(shorten(arn)), arn);
            } else {
                add(targets, Some(arn.to_owned()), arn);
            }
        }
        for address in self.aws_address.captures_iter(text) {
            let part = |at| address.get(at).map_or("", |part| part.as_str());
            add(index.by_path([part(1), part(2), part(3)]), None, "");
        }
        for url in self.url.find_iter(text).map(|found| found.as_str()) {
            // What comes after the question mark can hold a signature.
            let start = url.split(['?', '#']).next().unwrap_or(url);
            let targets = index.resolve(start.trim_end_matches(['/', '.']), false);
            // The host or its first folder can be enough. Then the rest is not unknown.
            let is_known = self.aws_address.captures(start).is_some_and(|address| {
                let part = |at| address.get(at).map_or("", |part| part.as_str());
                let is_host = index.exact(part(1)).is_some();
                is_host || !index.by_path([part(1), part(2), part(3)]).is_empty()
            });
            let unknown = aws_host(url).filter(|_| !is_known).map(|host| {
                if is_hidden {
                    format!("https://{host}")
                } else {
                    start.to_owned()
                }
            });
            add(targets, unknown, "");
        }
        // Plain host names only count when they belong to something we collected.
        for host in self.host.find_iter(text) {
            add(index.exact(host.as_str()).into_iter().collect(), None, "");
        }
        found
    }
}

/// The links that one resource knows about, while they are collected.
struct OwnLinks<'a> {
    /// The ID of the resource.
    own: String,
    /// Each with the ID of where it starts.
    links: Vec<(String, FoundLink)>,
    /// What the rules found, and whether only a wildcard led there.
    known: HashMap<String, bool>,
    ignored: HashSet<&'a str>,
}

impl OwnLinks<'_> {
    fn new(resource: &RawResource) -> Self {
        Self {
            own: resource.id(),
            links: Vec::new(),
            known: HashMap::new(),
            ignored: HashSet::new(),
        }
    }

    /// Adds the links that start at the resources in the field and lead here.
    fn add_reversed(&mut self, rule: &LinkRule, targets: Vec<&str>, detail: &str) {
        for from in targets.into_iter().filter(|from| **from != self.own) {
            self.known.insert(from.to_owned(), false);
            let link = FoundLink {
                kind: rule.kind.clone(),
                to_ref: self.own.clone(),
                source_field: format!("{} of {}", rule.field, self.own),
                detail: detail.to_owned(),
                by_wildcard: false,
            };
            self.links.push((from.to_owned(), link));
        }
    }

    /// Adds a link to a name that several resources have. It is not gone, and a guess would be wrong.
    fn add_shared(&mut self, rule: &LinkRule, name: &str) {
        self.known.entry(name.to_owned()).or_insert(true);
        let link = FoundLink {
            kind: if rule.reverse { "used_by" } else { &rule.kind }.to_owned(),
            to_ref: name.to_owned(),
            source_field: rule.field.clone(),
            detail: SHARED_NAME.to_owned(),
            by_wildcard: true,
        };
        self.links.push((self.own.clone(), link));
    }

    /// Adds the links to `targets`, or to `text` itself if it names nothing that was collected.
    fn add(&mut self, rule: &LinkRule, text: &str, targets: Vec<&str>, detail: &str, turned: bool) {
        self.known.entry(text.to_owned()).or_insert(false);
        let targets = if targets.is_empty() {
            vec![text]
        } else {
            targets
        };
        // A policy can be about the user or role that has it, and that must not get lost.
        let is_policy = rule.arns_only;
        for target in targets
            .into_iter()
            .filter(|to| is_policy || **to != self.own)
        {
            let by_wildcard = is_wildcard_for(text, target);
            *self.known.entry(target.to_owned()).or_insert(true) &= by_wildcard;
            let mut detail = detail.to_owned();
            // An exception for a part is already in the detail, and would be turned around.
            let is_except = rule.kind.ends_with("_all_except");
            let part = part_of(text, target).filter(|_| is_policy && !is_except);
            if let Some(part) = part {
                // Without this, a rule for one folder would look like one for a bucket.
                detail = format!("{detail} only on {part}").trim_start().to_owned();
            }
            let link = FoundLink {
                kind: if turned { "used_by" } else { &rule.kind }.to_owned(),
                to_ref: target.to_owned(),
                source_field: rule.field.clone(),
                detail,
                by_wildcard,
            };
            self.links.push((self.own.clone(), link));
        }
    }
}

/// See `arn` of [`LinkRule`]. CloudFormation writes `|` where the ARN has a `/`.
fn whole_arn(template: &str, part: &str, from: &RawResource) -> String {
    let arn = template
        .replace("{region}", &from.region)
        .replace("{account}", &from.account);
    arn.replace("{}", &part.replace('|', "/"))
}

/// Removes everything about another account, such as the metric that an alarm watches there.
fn drop_other_accounts(value: &mut Value, own: &str) {
    let is_other = |value: &Value| {
        let account = value.get("AccountId").and_then(Value::as_str);
        account.is_some_and(|account| account != own)
    };
    match value {
        Value::Array(list) => {
            list.retain(|item| !is_other(item));
            for item in list {
                drop_other_accounts(item, own);
            }
        }
        Value::Object(map) => {
            map.retain(|_, item| !is_other(item));
            for item in map.values_mut() {
                drop_other_accounts(item, own);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// A text that a rule points to.
struct Part<'a> {
    text: &'a str,
    /// What the fields next to it say
    detail: String,
    /// The template of the ARN that it is a part of
    arn: Option<String>,
}

fn parts<'a>(config: &'a Value, rule: &LinkRule) -> Vec<Part<'a>> {
    let with_arn = |texts: Vec<(&'a str, String)>, arn: Option<&String>| {
        let texts = texts.into_iter();
        let parts = texts.map(|(text, detail)| Part {
            text,
            detail,
            arn: arn.cloned(),
        });
        parts.collect()
    };
    let Some(With { at, field, or_arn }) = &rule.with else {
        return with_arn(texts(config, &rule.field, rule), rule.arn.as_ref());
    };
    let Some(inner) = rule.field.strip_prefix(at.as_str()) else {
        return Vec::new();
    };
    let inner = inner.trim_start_matches('.');
    let both = values_at(config, at).into_iter().flat_map(|place| {
        let others = values_at(place, field);
        let other = others.first().and_then(|other| other.as_str());
        let arn = match (other, &rule.arn) {
            (Some(other), Some(arn)) => Some(arn.replace("{with}", other)),
            _ => or_arn.clone(),
        };
        // Without an ARN, the text alone would say too little.
        let found: Vec<Part<'a>> = match arn {
            Some(arn) => with_arn(texts(place, inner, rule), Some(&arn)),
            None => Vec::new(),
        };
        found
    });
    both.collect()
}

/// The texts at `path`, each with what the fields next to it say.
fn texts<'a>(config: &'a Value, path: &str, rule: &LinkRule) -> Vec<(&'a str, String)> {
    let mut all = Vec::new();
    let mut add = |values: Vec<&'a Value>, detail: &str| {
        for text in values.into_iter().filter_map(Value::as_str) {
            // Names in IAM and paths in S3 can have commas, so only some rules split.
            let parts = text.split(|c| rule.split && c == ',').map(str::trim);
            all.extend(parts.map(|part| (part, detail.to_owned())));
        }
    };
    match path.rsplit_once('.') {
        Some((parent, last)) if !rule.detail.is_empty() => {
            for parent in values_at(config, parent) {
                add(values_at(parent, last), &detail(parent, &rule.detail));
            }
        }
        _ => add(values_at(config, path), &rule.note),
    }
    all
}

fn detail(parent: &Value, fields: &[String]) -> String {
    let mut parts = Vec::new();
    for (position, field) in fields.iter().enumerate() {
        let values: Vec<String> = values_at(parent, field)
            .into_iter()
            .map(|value| match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .collect();
        if !values.is_empty() {
            let name = if position == 0 {
                String::new()
            } else {
                format!("{field}: ")
            };
            parts.push(name + &values.join(", "));
        }
    }
    parts.join(" ")
}

fn add_detail(link: &mut FoundLink, detail: &str) {
    if detail.is_empty() || link.detail.split("; ").any(|known| known == detail) {
        return;
    }
    if !link.detail.is_empty() {
        link.detail.push_str("; ");
    }
    link.detail.push_str(detail);
}

/// Calls `found` with every text in `value`, the names of the fields that lead to it, and whether
/// it is a secret. `public` is the same value after hiding.
fn each_text<'a>(
    value: &'a Value,
    public: Option<&Value>,
    path: &mut Vec<&'a str>,
    found: &mut dyn FnMut(&str, &[&str], bool),
) {
    match value {
        Value::String(text) => found(text, path, public != Some(value)),
        Value::Array(list) => {
            for (position, item) in list.iter().enumerate() {
                each_text(item, public.and_then(|p| p.get(position)), path, found);
            }
        }
        Value::Object(map) => {
            for (name, item) in map {
                path.push(name);
                each_text(item, public.and_then(|p| p.get(name)), path, found);
                path.pop();
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The text inside base64. Returns nothing if it is something else, or not text.
fn from_base64(text: &str) -> Option<String> {
    // The kind for addresses. A name such as `jobs-main` looks the same.
    if text.contains(['-', '_']) {
        return None;
    }
    String::from_utf8(decode_base64(text)?).ok()
}

#[cfg(test)]
mod tests;
