//! Resources that no list call returns, but that others name.

use std::collections::HashSet;

use cloudlore_core::{RawResource, values_at};
use serde_json::{Map, Value};

use super::run::{Entry, Run};
use crate::links::Found;
use crate::rules::{Also, Plan};

/// The ARN in a field of a resource, and where that resource is.
#[derive(Clone)]
pub(super) struct Named {
    account: String,
    region: String,
    arn: String,
}

/// The ARNs that `also` finds in these resources.
pub(super) fn named<'a>(
    also: &Also,
    own: &str,
    found: impl Iterator<Item = &'a Found>,
) -> Vec<Named> {
    let (service, kind) = also.from.split_once('/').unwrap_or((own, &also.from));
    let from = found
        .map(|found| &found.resource)
        .filter(|from| from.service == service && from.kind == kind);
    let mut all = Vec::new();
    for from in from {
        let config = Value::Object(from.config.clone());
        let values = values_at(&config, &also.field).into_iter();
        let arns = values
            .filter_map(Value::as_str)
            .filter(|text| text.starts_with("arn:"));
        all.extend(arns.map(|arn| Named {
            account: from.account.clone(),
            region: from.region.clone(),
            arn: arn.to_owned(),
        }));
    }
    all
}

impl Run<'_> {
    /// Resources that others name in a field, and that are not known yet.
    pub(super) fn also(&self, plan: &Plan, entries: &[Entry]) -> Vec<Entry> {
        let own = plan.service.name.as_str();
        // Also by its other references: without a version, a task definition means the newest one.
        let mut known: HashSet<String> = entries
            .iter()
            .flat_map(|entry| {
                let found = &entry.found;
                found.refs.iter().cloned().chain([found.resource.id()])
            })
            .collect();
        let mut more = Vec::new();
        for (position, also) in plan.also.iter().enumerate() {
            let own_ones = named(also, own, entries.iter().map(|entry| &entry.found));
            let others = self.named.get(position).into_iter().flatten().cloned();
            for from in own_ones.into_iter().chain(others) {
                let Named {
                    account,
                    region,
                    arn,
                } = from;
                if !known.insert(arn.clone()) {
                    continue;
                }
                let name = arn.rsplit('/').next().unwrap_or(&arn);
                more.push(Entry {
                    found: Found {
                        refs: Vec::new(),
                        parent: None,
                        has_parts: false,
                        resource: RawResource {
                            account,
                            region,
                            service: own.to_owned(),
                            kind: also.kind.clone(),
                            name: name.to_owned(),
                            arn: Some(arn.clone()),
                            unique_id: None,
                            config: Map::new(),
                            tags_path: None,
                            links: Vec::new(),
                            summary: plan.summary.get(&also.kind).cloned().unwrap_or_default(),
                        },
                    },
                    item: arn.as_str().into(),
                    name: name.to_owned(),
                    parent: Map::new(),
                });
            }
        }
        more
    }
}
