//! Compares the resources of two copies, and collects what cannot be compared for the notes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::Value;

use super::calls::{Calls, place_of};
use super::fields::Fields;
use super::rules::{FieldRules, kind_of};
use super::{BULK_TAGS, Change, TAGS, What, with_tags};
use crate::markdown::value;
use crate::{Hider, RawResource, SafeResource};

/// How many names a note has.
const MAX_NAMES: usize = 5;

/// The place and the name, which stay the same when an ARN does not.
type Same<'a> = ([&'a str; 3], &'a str);

pub(super) struct Compare<'a> {
    before: Calls,
    now: Calls,
    rules: &'a FieldRules,
    hider: &'a Hider,
    pub(super) rows: Vec<Change>,
    /// The copy before was made with other rules for secrets. They can have hidden more or less of a
    /// value.
    pub(super) hid_differently: bool,
    /// The values with something hidden that were left out because of that.
    hidden: Vec<String>,
    /// Services with their region that only one of the copies has.
    not_read: BTreeSet<String>,
    not_read_before: BTreeSet<String>,
    /// Only read while they are the newest or in use. So they may have been there all the time, or
    /// may still be there.
    now_in_use: Vec<String>,
    not_in_use: Vec<String>,
    /// No version of these is left.
    retired: Vec<String>,
    /// Their type has another name in this version.
    renamed: Vec<String>,
    /// Answers that only one of the copies has, because the call did not work in the other, or was not
    /// made. By call, the resources.
    not_compared: BTreeMap<String, Vec<String>>,
    /// How many values that change by themselves did, and by field, the resources that have them.
    live: usize,
    live_in: BTreeMap<String, Vec<String>>,
}

impl<'a> Compare<'a> {
    pub(super) fn new(before: Calls, now: Calls, rules: &'a FieldRules, hider: &'a Hider) -> Self {
        Self {
            before,
            now,
            rules,
            hider,
            rows: Vec::new(),
            hid_differently: false,
            hidden: Vec::new(),
            not_read: BTreeSet::new(),
            not_read_before: BTreeSet::new(),
            now_in_use: Vec::new(),
            not_in_use: Vec::new(),
            retired: Vec::new(),
            renamed: Vec::new(),
            not_compared: BTreeMap::new(),
            live: 0,
            live_in: BTreeMap::new(),
        }
    }
}

impl Compare<'_> {
    pub(super) fn all(&mut self, before: &[SafeResource], now: &[SafeResource]) {
        let by_id = |all: &'_ [SafeResource]| -> HashSet<String> {
            all.iter().map(|r| r.id().to_owned()).collect()
        };
        let (ids_before, ids_now) = (by_id(before), by_id(now));
        let index_before: HashMap<&str, &SafeResource> =
            before.iter().map(|r| (r.id(), r)).collect();
        let index_now: HashMap<&str, &SafeResource> = now.iter().map(|r| (r.id(), r)).collect();
        let place = |r: &SafeResource| format!("{} in {}", r.service(), r.region());
        let new: Vec<&SafeResource> = now
            .iter()
            .filter(|r| !ids_before.contains(r.id()))
            .collect();
        let old: Vec<&SafeResource> = before
            .iter()
            .filter(|r| !ids_now.contains(r.id()))
            .collect();
        let versions = now.iter().filter(|r| self.is_versioned(r));
        let families: HashSet<&str> = versions.map(|r| without_version(r.id())).collect();
        let pairs = self.pairs(&old, &new);
        // A new version is compared with the newest one before, also if that one is still there.
        let mut newest: HashMap<&str, &SafeResource> = HashMap::new();
        for resource in before.iter().filter(|r| self.is_versioned(r)) {
            let known = newest.entry(without_version(resource.id()));
            let known = known.or_insert(resource);
            if version(resource.id()) > version(known.id()) {
                *known = resource;
            }
        }
        let unread = |all: &[&SafeResource]| -> HashSet<String> {
            let families = all.iter().filter(|r| self.is_family(r));
            families.map(|r| r.id().to_owned()).collect()
        };
        let (unread_before, unread_now) = (unread(&old), unread(&new));
        let mut paired: HashSet<&str> = pairs.values().map(|resource| resource.id()).collect();
        for resource in new {
            let family = without_version(resource.id());
            let earlier = newest.get(family);
            // The newest one is not known in one of the copies, so there is nothing to compare.
            if unread_before.contains(family)
                || earlier.is_some() && unread_now.contains(resource.id())
            {
                self.skip_version(resource);
                continue;
            }
            let is_versioned = self.is_versioned(resource) && earlier.is_some();
            let newer =
                earlier.filter(|r| is_versioned && version(resource.id()) > version(r.id()));
            if let Some(earlier) = pairs.get(resource.id()).or(newer) {
                paired.insert(earlier.id());
                self.settings(earlier, resource);
            } else if self.before.places(resource).is_empty() {
                self.not_read_before.insert(place(resource));
            } else if self.before.may_hide(resource, self.rules, &index_before) {
                self.push(What::MaybeAdded, resource);
            } else if is_versioned || self.is_only_read_in_use(resource) {
                self.now_in_use.push(self.label(resource));
            } else {
                self.push(What::Added, resource);
            }
        }
        for resource in old.into_iter().filter(|r| !paired.contains(r.id())) {
            let family = without_version(resource.id());
            let is_newest = newest.get(family).is_some_and(|r| r.id() == resource.id());
            if unread_before.contains(resource.id()) && families.contains(family)
                || unread_now.contains(family) && is_newest
            {
                continue;
            }
            if self.now.places(resource).is_empty() {
                self.not_read.insert(place(resource));
            } else if self.now.may_hide(resource, self.rules, &index_now) {
                self.push(What::MaybeGone, resource);
            } else if self.is_versioned(resource) && !families.contains(family) {
                // The newest one is always read, so there is none.
                self.retired.push(self.label(resource));
                self.push(What::Gone, resource);
            } else if self.is_versioned(resource) || self.is_only_read_in_use(resource) {
                self.not_in_use.push(self.label(resource));
            } else {
                self.push(What::Gone, resource);
            }
        }
        for resource in now {
            if let Some(earlier) = index_before.get(resource.id()) {
                self.settings(earlier, resource);
            }
        }
        // Also if there was nothing in them.
        self.not_read
            .extend(self.before.places_without(&self.now, self.rules));
        self.not_read_before
            .extend(self.now.places_without(&self.before, self.rules));
    }

    fn is_versioned(&self, resource: &SafeResource) -> bool {
        self.rules.versions.contains(&kind_of(resource))
    }

    /// Whether this is only the name of all versions, because the call that says which one is the newest
    /// did not work.
    fn is_family(&self, resource: &SafeResource) -> bool {
        self.is_versioned(resource) && without_version(resource.id()) == resource.id()
    }

    /// What is known about the newest version, if only one of the copies has it.
    fn skip_version(&mut self, resource: &SafeResource) {
        let calls = self.rules.kind(resource).into_iter();
        let calls: Vec<&String> = calls.flat_map(|kind| &kind.arn_calls).collect();
        if calls.is_empty() {
            self.skip("version", resource);
        }
        for call in calls {
            self.skip(call, resource);
        }
    }

    fn is_only_read_in_use(&self, resource: &SafeResource) -> bool {
        let mut starts = self.rules.only_in_use.iter();
        starts.any(|start| resource.id().starts_with(start.as_str()))
    }

    /// For the notes. The name can be any text, so it must not pass for a part of the note.
    fn label(&self, resource: &SafeResource) -> String {
        // The name of a version does not always say which one it is.
        let version = if self.is_versioned(resource) && !self.is_family(resource) {
            format!(":{}", version(resource.id()))
        } else {
            String::new()
        };
        let name = self.hidden(resource.name());
        let name = name.strip_suffix(&version).unwrap_or(&name);
        let kind = value(&kind_of(resource));
        format!("{kind}/{}", value(&format!("{name}{version}")))
    }

    /// Resources that are the same in both copies, although their ARN was only a guess in one of
    /// them, or was their ID in an earlier version of cloudlore. By the ID they have now.
    fn pairs<'b>(
        &self,
        old: &[&'b SafeResource],
        new: &[&'b SafeResource],
    ) -> HashMap<&'b str, &'b SafeResource> {
        let group = |all: &[&'b SafeResource], calls: &Calls| {
            let mut groups: BTreeMap<Same<'b>, Vec<(&'b SafeResource, bool)>> = BTreeMap::new();
            for resource in all.iter().filter(|resource| !self.is_versioned(resource)) {
                let Some(rules) = self.rules.kind(resource) else {
                    continue;
                };
                if rules.arn_calls.is_empty() {
                    continue;
                }
                let mut arn_calls = rules.arn_calls.iter();
                let is_sure = arn_calls.all(|call| calls.worked(resource, call));
                let key = (place_of(resource), resource.name());
                groups.entry(key).or_default().push((*resource, is_sure));
            }
            groups
        };
        let before = group(old, &self.before);
        let mut pairs = HashMap::new();
        for (key, now) in group(new, &self.now) {
            if let Some([(old, was_sure)]) = before.get(&key).map(Vec::as_slice)
                && let [(new, is_sure)] = &now[..]
                // With two real ARNs, somebody deleted one and made another.
                && !(*was_sure && *is_sure)
            {
                pairs.insert(new.id(), *old);
            }
        }
        let mut by_arn: HashMap<&str, Vec<&SafeResource>> = HashMap::new();
        for resource in new
            .iter()
            .filter(|r| r.arn().is_some_and(|arn| arn != r.id()))
        {
            by_arn
                .entry(resource.arn().unwrap_or_default())
                .or_default()
                .push(resource);
        }
        for old in old {
            // If two have this ARN now, nobody knows which one this was.
            if let Some([new]) = by_arn.get(old.id()).map(Vec::as_slice) {
                pairs.entry(new.id()).or_insert(*old);
            }
        }
        pairs
    }

    fn push(&mut self, what: What, resource: &SafeResource) {
        self.rows.push(self.row(what, resource));
    }

    fn settings(&mut self, before: &SafeResource, now: &SafeResource) {
        // The rules for secrets go by type. So a value that they hide now could show here.
        if kind_of(before) != kind_of(now) {
            self.renamed.push(self.label(now));
            return;
        }
        let own = |(call, _): &(&String, &Value)| *call != TAGS;
        let (old, new) = (before.config().iter(), now.config().iter());
        if before.name() == now.name()
            && before.tags() == now.tags()
            && old.filter(own).eq(new.filter(own))
        {
            return;
        }
        // The copy before went through the rules a second time, which can hide more.
        let again = self.hider.resources(vec![RawResource {
            account: now.account().to_owned(),
            region: now.region().to_owned(),
            service: now.service().to_owned(),
            kind: now.kind().to_owned(),
            name: now.name().to_owned(),
            arn: now.arn().map(str::to_owned),
            unique_id: Some(now.id().to_owned()),
            config: with_tags(now.config().clone(), now.tags().clone()),
            tags_path: Some(TAGS.to_owned()),
            links: Vec::new(),
            summary: Vec::new(),
        }]);
        let shown = again.first().unwrap_or(now);
        let mut fields = Fields {
            live: self.rules.live_in(now),
            ordered: &self.rules.ordered,
            tags: None,
            found: Vec::new(),
            live_count: 0,
            live_names: BTreeSet::new(),
            skips_hidden: self.hid_differently,
            hidden: Vec::new(),
        };
        let may_be_two = [&self.before, &self.now]
            .iter()
            .any(|calls| calls.may_have_two_of(now, self.rules));
        // An earlier version may have used a secret as a name.
        let (old, new) = (self.hidden(before.name()), self.hidden(shown.name()));
        if old != new {
            let mut calls = self
                .rules
                .kind(now)
                .into_iter()
                .flat_map(|kind| &kind.name_calls);
            // Without the call that gives the name, the ID takes its place.
            if !may_be_two
                && calls.all(|call| self.before.worked(before, call) && self.now.worked(now, call))
            {
                fields.add("name", Some(&old.into()), Some(&new.into()));
            } else {
                self.skip("name", now);
            }
        }
        let calls = |resource: &SafeResource| -> BTreeSet<String> {
            let calls = resource.config().iter();
            let calls = calls.filter(|(call, answer)| !is_tag_call(call, answer));
            calls.map(|(call, _)| call.clone()).collect()
        };
        let tag_calls = self.rules.kind(now).map(|kind| &kind.tag_calls);
        // A call that was not needed, because the tags came another way, is no gap.
        let tags_worked = |all: &Calls, resource: &SafeResource| {
            let mut calls = tag_calls.into_iter().flatten();
            calls.all(|call| !all.has_gap(resource, call))
        };
        if before.tags() != shown.tags() {
            if tags_worked(&self.before, before) && tags_worked(&self.now, now) {
                fields.walk(TAGS, before.tags(), shown.tags());
                fields.tags = Some((before.tags(), shown.tags()));
            } else {
                self.skip(TAGS, now);
            }
        }
        for call in &calls(before) | &calls(shown) {
            let (old, new) = (before.config().get(&call), shown.config().get(&call));
            if old == new {
                continue;
            }
            let is_from_other = may_be_two && (old.is_none() || new.is_none());
            if !is_from_other && self.before.worked(before, &call) && self.now.worked(now, &call) {
                fields.compare(&call, old, new);
            } else {
                self.skip(&call, now);
            }
        }
        self.live += fields.live_count;
        self.leave_out(&fields.hidden, now);
        for name in fields.live_names {
            let label = self.label(now);
            self.live_in.entry(name).or_default().push(label);
        }
        for (field, old, new) in fields.found {
            self.rows.push(Change {
                field: Some(field),
                before: old,
                after: new,
                ..self.row(What::Changed, now)
            });
        }
    }

    fn skip(&mut self, what: &str, resource: &SafeResource) {
        let label = self.label(resource);
        let what = self.not_compared.entry(what.to_owned()).or_default();
        what.push(label);
    }

    fn leave_out(&mut self, hidden: &[String], resource: &SafeResource) {
        let label = self.label(resource);
        let hidden = hidden.iter().map(|field| format!("{field} of {label}"));
        self.hidden.extend(hidden);
    }

    /// Names and IDs can come from a copy that hid less.
    fn hidden(&self, text: &str) -> String {
        self.hider.text(text).as_str().to_owned()
    }

    fn row(&self, what: What, resource: &SafeResource) -> Change {
        Change {
            what,
            id: self.hidden(resource.id()),
            region: resource.region().to_owned(),
            service: resource.service().to_owned(),
            kind: resource.kind().to_owned(),
            name: self.hidden(resource.name()),
            field: None,
            before: None,
            after: None,
        }
    }

    pub(super) fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        for (places, when) in [
            (&self.not_read, "were read before, but not now"),
            (&self.not_read_before, "were not read before"),
        ] {
            if !places.is_empty() {
                let places = by_region(places);
                notes.push(format!("Not compared, because they {when}: {places}."));
            }
        }
        for (names, what) in [
            (&self.now_in_use, "New in the copy, but maybe not in AWS"),
            (
                &self.not_in_use,
                "Not in the copy any more, but maybe still in AWS",
            ),
        ] {
            if !names.is_empty() {
                notes.push(format!(
                    "{what}, because these are only read while something uses them: {}.",
                    first(names, ", ")
                ));
            }
        }
        for (names, what) in [
            (
                &self.retired,
                "Gone, because every version of these was retired or deleted",
            ),
            (
                &self.renamed,
                "Not compared, because another version of cloudlore had another name for their type",
            ),
        ] {
            if !names.is_empty() {
                notes.push(format!("{what}: {}.", first(names, ", ")));
            }
        }
        if !self.not_compared.is_empty() {
            let all = self.not_compared.iter();
            // Nobody can look these up later, because the copy before is gone.
            let names =
                all.map(|(what, names)| format!("{} of {}", value(what), first(names, ", ")));
            notes.push(format!(
                "Settings not compared, because a call did not work, or was not made, in one of \
                 the copies: {}. {}.",
                self.not_compared.values().map(Vec::len).sum::<usize>(),
                first(&names.collect::<Vec<_>>(), "; ")
            ));
        }
        if !self.hidden.is_empty() {
            notes.push(format!(
                "Values with something hidden that look different or are new or gone, but maybe only \
                 because the other version of cloudlore hid another part, left out: {}. {}.",
                self.hidden.len(),
                first(&self.hidden, "; ")
            ));
        }
        if self.live > 0 {
            let fields = self.live_in.iter().map(|(field, names)| match &names[..] {
                [name] => format!("{} of {name}", value(field)),
                names => format!("{} of {} resources", value(field), names.len()),
            });
            notes.push(format!(
                "Counters and times that change by themselves, left out: {}. {}.",
                self.live,
                first(&fields.collect::<Vec<_>>(), "; ")
            ));
        }
        notes
    }
}

/// Texts such as `sqs in eu-west-1`, with all services of one region together.
fn by_region(places: &BTreeSet<String>) -> String {
    let mut regions: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for place in places {
        let (service, region) = place.split_once(" in ").unwrap_or((place, ""));
        regions.entry(region).or_default().push(value(service));
    }
    let all = regions.into_iter();
    let all = all.map(|(region, services)| format!("{} in {}", services.join(", "), value(region)));
    all.collect::<Vec<_>>().join("; ")
}

/// The first names, and how many more there are.
fn first(names: &[String], between: &str) -> String {
    let shown: Vec<&str> = names.iter().take(MAX_NAMES).map(String::as_str).collect();
    let more = match names.len().saturating_sub(MAX_NAMES) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    shown.join(between) + &more
}

/// The same as `arn` if it does not end in a version.
fn without_version(arn: &str) -> &str {
    let is_version = |end: &str| end.parse::<u64>().is_ok();
    arn.rsplit_once(':')
        .filter(|(_, end)| is_version(end))
        .map_or(arn, |(start, _)| start)
}

fn version(arn: &str) -> u64 {
    let version = arn.rsplit(':').next();
    version
        .and_then(|version| version.parse().ok())
        .unwrap_or(0)
}

/// The tags are read in several ways, so only the result is compared.
fn is_tag_call(call: &str, answer: &Value) -> bool {
    // An earlier version stored them under the name of the call alone.
    let is_only_tags = || {
        let fields = answer.as_object();
        fields.is_some_and(|fields| fields.len() == 1 && fields.contains_key("Tags"))
    };
    [TAGS, BULK_TAGS].contains(&call)
        || call.contains("Tag")
        || call == "GetResources" && is_only_tags()
}
