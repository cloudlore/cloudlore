//! Checks the plans of all services together.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use cloudlore_core::{Changes, CoverageRow, Hider, RawResource, Reach, Snapshot, Status};
use serde_json::{Map, json};

use crate::rules::{Plan, available_services, field_rules};

/// A security change in an answer that `diff` leaves out would never show. Tags are compared on
/// their own, so only the calls that return nothing else may be left out.
#[test]
fn a_change_in_the_answer_of_any_call_shows() {
    let mut plans = Vec::new();
    for service in available_services() {
        plans.extend(Plan::load(service).unwrap());
    }
    let resources = |setting: &str| {
        let mut all = Vec::new();
        let mut known = HashSet::new();
        for plan in &plans {
            let service = &plan.service.name;
            let details = plan
                .detail
                .iter()
                .map(|one| (&one.kind, &one.call, &one.tags));
            let joins = plan
                .join
                .iter()
                .map(|one| (&one.kind, &one.call, &one.tags));
            let only_tags: HashSet<(&str, &str)> = details
                .chain(joins)
                .filter(|(_, call, tags)| tags.is_some() && call.name.contains("Tag"))
                .map(|(kind, call, _)| (kind.as_str(), call.name.as_str()))
                .collect();
            for (kind, calls) in plan.types_read() {
                let kind = kind.split('/').next_back().unwrap();
                for call in calls {
                    if only_tags.contains(&(kind, call)) {
                        continue;
                    }
                    // WAF has two plans with the same types.
                    if !known.insert((service, kind.to_owned(), call)) {
                        continue;
                    }
                    let answer = json!({ "Setting": setting });
                    all.push(RawResource {
                        account: "111122223333".into(),
                        region: "us-east-1".into(),
                        service: service.clone(),
                        kind: kind.into(),
                        name: format!("{service}:{call}"),
                        arn: None,
                        unique_id: None,
                        config: Map::from_iter([(call.to_owned(), answer)]),
                        tags_path: None,
                        links: Vec::new(),
                        summary: Vec::new(),
                    });
                }
            }
        }
        all
    };
    let hider = Hider::new(Vec::new()).unwrap();
    let snapshot = |setting: &str| {
        let calls = plans.iter().flat_map(|plan| {
            let calls = plan.types_read().flat_map(|(_, calls)| calls);
            let calls: BTreeSet<&str> = calls.collect();
            calls
                .into_iter()
                .map(|call| (plan.service.name.as_str(), call))
        });
        let row = |(service, call): (&str, &str)| CoverageRow {
            service: service.into(),
            region: "us-east-1".into(),
            call: call.into(),
            reach: Reach::One,
            parent: None,
            status: Status::Ok,
            reason: hider.text(""),
            count: 1,
        };
        Snapshot {
            resources: hider.resources(resources(setting)),
            coverage: calls.map(row).collect(),
            meta: BTreeMap::from([("account".to_owned(), "111122223333".to_owned())]),
            changes: None,
        }
    };
    let home = std::env::temp_dir().join(format!("cloudlore-calls-{}", std::process::id()));
    let out = home.join("out");
    let write = |snapshot: &Snapshot| {
        let output = cloudlore_core::Output::open(&out).unwrap();
        snapshot.write(&output).unwrap();
    };
    write(&snapshot("before"));
    let mut now = snapshot("after");
    assert!(now.resources.len() > 130, "{}", now.resources.len());
    now.changes = Changes::since(&out, &now, &hider, &field_rules(&plans).unwrap()).unwrap();
    write(&now);
    let copy = cloudlore_core::Copy::open(&out).unwrap();
    let sql = "SELECT type, name FROM resources WHERE id NOT IN (SELECT id FROM changes)";
    let missed = copy.sql(Some(sql)).unwrap();
    std::fs::remove_dir_all(home).unwrap();
    assert!(missed.contains("\n0 rows"), "{missed}");
}
