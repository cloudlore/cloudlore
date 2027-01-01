//! Puts what all regions returned into one snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cloudlore_core::{CoverageRow, HIDING, Reach, Snapshot, Status, as_data, values_at};
use serde_json::{Value, json};

use super::Sync;
use super::paths::text_at;
use super::planned::left_out;
use super::run::Run;
use crate::links::Found;
use crate::missing::{self, Known};
use crate::rules::{LinkRule, Plan, VersionUse};

impl Sync<'_> {
    /// `regions` are those that were read. The others only have gaps.
    pub(super) fn merge(&self, runs: Vec<Run<'_>>, regions: &[&str]) -> Snapshot {
        let services: Vec<&str> = self.plans.iter().map(|p| p.service.name.as_str()).collect();
        let mut meta = BTreeMap::from(
            [
                ("account", self.account.clone()),
                ("region", regions.join(",")),
                ("services", services.join(",")),
                ("cloudlore_version", env!("CARGO_PKG_VERSION").to_owned()),
                (HIDING, self.hider.rules()),
            ]
            .map(|(key, value)| (key.to_owned(), value)),
        );
        let (mut found, mut coverage) = (Vec::new(), Vec::new());
        // In order, because of two names for the same thing only the first one counts.
        let mut listed = BTreeSet::new();
        let mut incomplete = HashSet::new();
        let mut ids = HashSet::new();
        for mut run in runs {
            for one in std::mem::take(&mut run.found) {
                if ids.insert(one.resource.id()) {
                    found.push(one);
                } else {
                    run.same_arn(&one.resource);
                }
            }
            if run.all_listed {
                let tags = run.tags.get().into_iter().flat_map(HashMap::keys);
                listed.extend(tags.cloned());
            }
            incomplete.extend(run.incomplete);
            coverage.extend(run.coverage);
        }
        coverage.extend(self.unread_versions(&found));
        let left_out = left_out(self.plans);
        let known = Known {
            plans: self.plans,
            fixes: &self.fixes,
            found: &found,
            incomplete: &incomplete,
            is_everything: left_out.is_empty(),
        };
        let listed = listed.iter().map(String::as_str);
        meta.extend(missing::compare(&known, listed, &self.hider));
        if !left_out.is_empty() {
            let left_out = json!(left_out).to_string();
            meta.insert("services_not_read".to_owned(), left_out);
        }
        // So an answer can tell "there are none" from "nobody looked", and what a failed call is about.
        let mut types: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for (kind, calls) in self.plans.iter().flat_map(Plan::types_read) {
            types.entry(kind).or_default().extend(calls);
        }
        meta.insert("types_read".to_owned(), json!(types).to_string());
        // The calls without which some of a type, or all, can be missing.
        let found_by: BTreeMap<&str, Vec<String>> = types
            .keys()
            .map(|kind| {
                let calls = self.field_rules.finders(kind).into_iter();
                let calls = calls.map(|(service, call)| format!("{service}:{call}"));
                (kind.as_str(), calls.collect())
            })
            .collect();
        meta.insert("found_by".to_owned(), json!(found_by).to_string());
        let use_not_read = self.use_not_read();
        if !use_not_read.is_empty() {
            let use_not_read = json!(use_not_read).to_string();
            meta.insert("use_not_read".to_owned(), use_not_read);
        }
        let rules: HashMap<&str, &[LinkRule]> = self
            .plans
            .iter()
            .map(|plan| (plan.service.name.as_str(), plan.links.as_slice()))
            .collect();
        self.finder.connect(&mut found, &rules, &self.hider);
        let resources = found.into_iter().map(|found| found.resource).collect();
        Snapshot {
            resources: self.hider.resources(resources),
            coverage,
            meta,
            changes: None,
        }
    }

    /// What the plans leave out although it can use a resource.
    fn use_not_read(&self) -> Vec<Value> {
        let mut seen = HashSet::new();
        let (mut limits, mut skips) = (Vec::new(), Vec::new());
        for plan in self.plans {
            let service = plan.service.name.as_str();
            for one in plan.hides_use() {
                let reason = one.reason.as_str();
                // Several calls can leave out the same thing.
                if !seen.insert((service, &one.hides_use, reason)) {
                    continue;
                }
                let is_limit = plan.limit.iter().any(|limit| limit.reason == reason);
                let one = json!({
                    "types": one.hides_use, "reason": reason, "service": service,
                    "is_limit": is_limit, "about": one.about, "often": one.often,
                });
                if is_limit {
                    limits.push(one);
                } else {
                    skips.push(one);
                }
            }
        }
        // What is left out of something in the copy says more than what nobody read.
        [limits, skips].concat()
    }

    /// One gap for each resource that uses a version of another one that was not read. If the other
    /// one or all of its versions are missing, something else says so.
    fn unread_versions(&self, found: &[Found]) -> Vec<CoverageRow> {
        let mut rows = Vec::new();
        for plan in self.plans {
            for VersionUse {
                kind,
                call,
                number,
                from,
                field,
                id,
                version,
            } in &plan.version
            {
                let own = plan.service.name.as_str();
                let mut known: HashMap<(&str, &str), (&str, HashSet<String>)> = HashMap::new();
                for one in found {
                    let resource = &one.resource;
                    if resource.service != own || resource.kind != *kind {
                        continue;
                    }
                    let Some(versions) = resource.config.get(call) else {
                        continue;
                    };
                    let numbers: HashSet<String> = values_at(versions, number)
                        .into_iter()
                        .map(plain_text)
                        .collect();
                    for other in &one.refs {
                        let key = (resource.region.as_str(), other.as_str());
                        known.insert(key, (&resource.name, numbers.clone()));
                    }
                }
                let (service, source) = from.split_once('/').unwrap_or((own, from));
                let users = found.iter().map(|found| &found.resource);
                for user in users.filter(|r| r.service == service && r.kind == source) {
                    let mut seen = BTreeSet::new();
                    let config = Value::Object(user.config.clone());
                    for spec in values_at(&config, field) {
                        let Some(used) = values_at(spec, version).first().copied().map(plain_text)
                        else {
                            continue;
                        };
                        let other = text_at(spec, id).unwrap_or_default();
                        let Some((name, numbers)) = known.get(&(user.region.as_str(), other))
                        else {
                            continue;
                        };
                        if !used.is_empty() && !used.starts_with('$') && !numbers.contains(&used) {
                            let [used, name] = [used.as_str(), name]
                                .map(|text| as_data(self.hider.text(text).as_str()));
                            seen.insert(format!(
                                "this uses version {used} of the {kind} {name}, which was not read, \
                                 so what that version uses is not known"
                            ));
                        }
                    }
                    rows.extend(seen.into_iter().map(|reason| CoverageRow {
                        service: own.to_owned(),
                        region: user.region.clone(),
                        call: call.clone(),
                        reach: Reach::One,
                        parent: Some(self.hider.text(&user.id())),
                        status: Status::Partial,
                        reason: self.hider.sentence(&reason),
                        count: 0,
                    }));
                }
            }
        }
        rows
    }
}

/// XML has only texts, and JSON can have the same number without quotes.
fn plain_text(value: &Value) -> String {
    let text = value.as_str().map(str::to_owned);
    text.unwrap_or_else(|| match value {
        Value::Null => String::new(),
        other => other.to_string(),
    })
}
