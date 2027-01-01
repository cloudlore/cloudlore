//! Which calls a copy made and which of them did not work, so what it can say about a resource.

use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::Connection;

use super::rules::{FieldRules, kind_of};
use crate::snapshot::TAG_SERVICE;
use crate::{SafeResource, Snapshot, Status};

/// What a copy says about its calls.
#[derive(Default)]
pub(super) struct Calls {
    /// By service.
    regions: BTreeMap<String, HashSet<String>>,
    /// Service, region and call.
    made: HashSet<[String; 3]>,
    /// The same, with the parents that it did not work for. No parent means all.
    gaps: HashMap<[String; 3], Vec<Option<String>>>,
}

impl Calls {
    fn add(&mut self, key: [String; 3], parent: Option<String>, is_gap: bool, was_made: bool) {
        let [service, region, _] = &key;
        let regions = self.regions.entry(service.clone()).or_default();
        regions.insert(region.clone());
        if is_gap {
            self.gaps.entry(key.clone()).or_default().push(parent);
        }
        if was_made {
            self.made.insert(key);
        }
    }

    pub(super) fn of_snapshot(snapshot: &Snapshot) -> Self {
        let mut calls = Self::default();
        for row in &snapshot.coverage {
            let key = [row.service.clone(), row.region.clone(), row.call.clone()];
            let parent = row.parent.as_ref().map(|parent| parent.as_str().to_owned());
            // A plan that leaves a call out has a row for it all the same.
            let was_made = row.status != Status::NotSupported;
            calls.add(key, parent, row.status.is_gap(), was_made);
        }
        calls
    }

    pub(super) fn of_copy(db: &Connection) -> rusqlite::Result<Self> {
        let mut calls = Self::default();
        let sql = "SELECT service, region, call, parent, status FROM coverage";
        let mut query = db.prepare(sql)?;
        let mut rows = query.query([])?;
        let gaps = [
            Status::Denied,
            Status::Failed,
            Status::Partial,
            Status::Blocked,
        ];
        let gaps = gaps.map(|status| status.to_string());
        let left_out = Status::NotSupported.to_string();
        while let Some(row) = rows.next()? {
            let status: String = row.get(4)?;
            let key = [row.get(0)?, row.get(1)?, row.get(2)?];
            calls.add(key, row.get(3)?, gaps.contains(&status), status != left_out);
        }
        Ok(calls)
    }

    /// Where the calls about this resource were made. A bucket can be in a region where nobody
    /// asked. Empty if the service was not read there.
    pub(super) fn places(&self, resource: &SafeResource) -> Vec<&str> {
        self.places_of(resource.service(), resource)
    }

    /// Where another service was asked, that says something about this resource.
    fn places_of(&self, service: &str, resource: &SafeResource) -> Vec<&str> {
        let Some(regions) = self.regions.get(service) else {
            return Vec::new();
        };
        if let Some(own) = regions.get(resource.region()) {
            return vec![own];
        }
        // Only what is read once gives an answer for other regions.
        match regions.iter().next() {
            Some(only) if regions.len() == 1 && has_no_own_region(resource) => vec![only],
            _ => Vec::new(),
        }
    }

    /// The services with their region that only this copy has.
    pub(super) fn places_without(&self, other: &Self, rules: &FieldRules) -> Vec<String> {
        let mut places = Vec::new();
        for (service, regions) in &self.regions {
            let known = other.regions.get(service);
            let is_new = |region: &&String| known.is_none_or(|known| !known.contains(*region));
            let is_same = known.is_some() && rules.once.contains(service);
            // The tags belong to other services.
            if service != TAG_SERVICE && !is_same {
                let regions = regions.iter().filter(is_new);
                places.extend(regions.map(|region| format!("{service} in {region}")));
            }
        }
        places
    }

    /// Whether `call` worked for this resource.
    pub(super) fn worked(&self, resource: &SafeResource, call: &str) -> bool {
        self.was_made(resource, call) && !self.has_gap(resource, call)
    }

    fn was_made(&self, resource: &SafeResource, call: &str) -> bool {
        let mut places = self.places(resource).into_iter();
        places.any(|region| {
            let key = [resource.service(), region, call].map(str::to_owned);
            self.made.contains(&key)
        })
    }

    pub(super) fn has_gap(&self, resource: &SafeResource, call: &str) -> bool {
        let mut places = self.places(resource).into_iter();
        places.any(|region| {
            let key = [resource.service(), region, call].map(str::to_owned);
            let mut gaps = self.gaps.get(&key).into_iter().flatten();
            gaps.any(|parent| parent.as_ref().is_none_or(|parent| parent == resource.id()))
        })
    }

    /// Whether one resource can be here twice, with the name from a list and with the one from a resource
    /// that uses it, because the call that gives its ARN did not work. Each has only a part of the
    /// settings.
    pub(super) fn may_have_two_of(&self, resource: &SafeResource, rules: &FieldRules) -> bool {
        let calls = rules.kind(resource).into_iter().flat_map(|k| &k.arn_calls);
        let places = self.places(resource);
        calls.into_iter().any(|call| {
            places.iter().any(|region| {
                let key = [resource.service(), region, call].map(str::to_owned);
                self.gaps.contains_key(&key)
            })
        })
    }

    /// Whether this copy can lack the resource only because a call did not work, or was not made.
    /// `others` are the resources of this copy.
    pub(super) fn may_hide(
        &self,
        resource: &SafeResource,
        rules: &FieldRules,
        others: &HashMap<&str, &SafeResource>,
    ) -> bool {
        let is_unsure = |(service, call): &(String, String)| {
            // A service that was left out on purpose. The notes say so.
            let places = self.places_of(service, resource);
            places.into_iter().any(|region| {
                let key = [service, region, call].map(str::to_owned);
                self.gaps.contains_key(&key) || !self.made.contains(&key)
            })
        };
        // Then it is there under another ARN.
        let has_guessed_arn = || {
            let calls = rules.kind(resource).into_iter().flat_map(|k| &k.arn_calls);
            let mut same = others.values().filter(|other| {
                place_of(other) == place_of(resource) && other.name() == resource.name()
            });
            let calls: Vec<&String> = calls.collect();
            !calls.is_empty() && same.any(|other| calls.iter().any(|c| self.has_gap(other, c)))
        };
        rules.finders(&kind_of(resource)).into_iter().any(is_unsure) || has_guessed_arn()
    }
}

/// Region, service and type.
pub(super) fn place_of(resource: &SafeResource) -> [&str; 3] {
    [resource.region(), resource.service(), resource.kind()]
}

/// The ARN of a bucket has no region, although the bucket has one.
fn has_no_own_region(resource: &SafeResource) -> bool {
    let region = resource.arn().and_then(|arn| arn.split(':').nth(3));
    region == Some("")
}
