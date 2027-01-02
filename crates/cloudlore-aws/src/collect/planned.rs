//! What a sync would ask, without asking it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, json};

use super::{ACCESS_CALL, ACCESS_SERVICE, Strict, TAG_CALL};
use crate::allowlist::Allowlist;
use crate::regions;
use crate::rules::{Call, Paging, Plan, RuleError, available_services};

/// Every call a sync would make, as text. Sends nothing.
pub fn planned_calls(
    plans: &[Plan],
    allowlist: &Allowlist,
    strict: Strict,
    looks: bool,
) -> Result<Vec<String>, RuleError> {
    let describe = |service: &str, call: &str, http: Option<&str>, how: &str| match allowlist
        .check(service, call, http)
    {
        Ok(_) => format!("{service}:{call}, {how}"),
        Err(refused) => format!("{service}:{call}, {how} [will not be sent: {refused}]"),
    };
    let mut calls = vec![describe(
        "sts",
        "GetCallerIdentity",
        None,
        "once, and again when the login gets new keys, a call gets no answer or a service refuses \
         the login. Not again for each of many refused calls",
    )];
    if strict == Strict::Yes {
        let how = "once, all pages, to check the login";
        calls.push(describe(ACCESS_SERVICE, ACCESS_CALL, None, how));
    }
    if looks && plans.iter().any(is_regional) {
        for (position, (service, call)) in regions::calls()?.iter().enumerate() {
            let how = if position == 0 {
                "once, to find the regions"
            } else {
                "in every region, until a page has something, to find the regions in use"
            };
            let http = call.http.as_deref();
            calls.push(describe(&service.name, &call.name, http, how));
        }
    }
    if !tag_types(plans).is_empty() {
        let how = if left_out(plans).is_empty() {
            "once, all pages, for every resource that has or had tags. If that stops early, once \
             more for the services whose tags are read this way"
        } else {
            "once, all pages, for the chosen services whose tags are read this way"
        };
        calls.push(describe("tag", TAG_CALL, None, how));
    }
    for plan in plans {
        for (call, how) in plan.calls() {
            let http = call.http.as_deref();
            calls.push(describe(&plan.service.name, &call.name, http, &how));
        }
    }
    Ok(calls)
}

/// The services that are asked only once, however many regions are read. Not those where only a part
/// is asked once, such as the rules of WAF for CloudFront.
pub fn asked_once(plans: &[Plan]) -> Vec<&str> {
    let name = |plan: &'_ Plan| plan.service.name.clone();
    let regional: BTreeSet<String> = plans.iter().filter(|p| is_regional(p)).map(name).collect();
    let once = plans.iter().map(|plan| plan.service.name.as_str());
    once.filter(|name| !regional.contains(*name)).collect()
}

/// The services whose tags `tag:GetResources` reads, as it calls them. Without repeats, because
/// AWS refuses the call if one is in there twice.
pub(super) fn tag_types(plans: &[Plan]) -> BTreeSet<&str> {
    let details = plans.iter().flat_map(|plan| &plan.detail);
    details
        .filter_map(|detail| detail.bulk_tags.as_deref())
        .collect()
}

pub(crate) fn tag_call() -> Call {
    Call {
        name: TAG_CALL.to_owned(),
        input: Map::from_iter([("ResourcesPerPage".to_owned(), json!(100))]),
        paging: Some(Paging {
            input: "PaginationToken".to_owned(),
            output: "PaginationToken".to_owned(),
            more: None,
            also: BTreeMap::new(),
        }),
        lists: vec!["ResourceTagMappingList".to_owned()],
        ..Call::default()
    }
}

/// The services that were left out on purpose.
pub(super) fn left_out(plans: &[Plan]) -> Vec<&'static str> {
    let mut all = available_services();
    all.retain(|name| !plans.iter().any(|plan| plan.service.name == *name));
    all
}

/// Whether a service is asked in every region. The others give the same answer everywhere.
pub(super) fn is_regional(plan: &Plan) -> bool {
    let mut finds = plan.list.iter().flat_map(|list| &list.find);
    !plan.service.global && !finds.any(|find| find.region.is_some())
}
