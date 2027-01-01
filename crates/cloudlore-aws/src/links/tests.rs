//! Made-up resources and rules for the tests of links.

mod accounts;
mod arn;
mod built_in;
mod index;
mod mentions;
mod rules;

use super::*;
use cloudlore_core::SensitiveField;
use serde_json::json;

fn arn(name: &str) -> String {
    format!("arn:aws:sqs:us-east-1:000000000000:{name}")
}

fn queue(name: &str, config: Value, refs: &[&str]) -> Found {
    let Value::Object(config) = config else {
        panic!("config is an object")
    };
    Found {
        resource: RawResource {
            account: "000000000000".into(),
            region: "us-east-1".into(),
            service: "sqs".into(),
            kind: "queue".into(),
            name: name.into(),
            arn: Some(arn(name)),
            unique_id: None,
            config,
            tags_path: None,
            links: Vec::new(),
            summary: Vec::new(),
        },
        refs: refs.iter().map(|text| (*text).to_owned()).collect(),
        parent: None,
        has_parts: true,
    }
}

fn near<'a, 'r>(index: &'a Index, region: &'r str) -> Lookup<'a, 'r> {
    Lookup { index, region }
}

/// The links of the first resource, as (kind, target, field).
fn links(mut all: Vec<Found>) -> Vec<(String, String, String)> {
    let rule = |field: &str, kind: &str| LinkRule {
        resource: "queue".into(),
        field: field.into(),
        kind: kind.into(),
        arns_only: false,
        names: None,
        arn: None,
        reverse: false,
        ignore: vec!["local".into()],
        detail: Vec::new(),
        note: String::new(),
        split: field == "Get.Dead",
        strip: String::new(),
        if_found: false,
        when: None,
        or_names: Vec::new(),
        with: None,
        named_by: None,
        below: false,
    };
    let by_arn = LinkRule {
        arns_only: true,
        detail: vec!["Action".into(), "Condition".into()],
        ..rule("Get.Allow.Resource", "grants_access_to")
    };
    let by_name = LinkRule {
        names: Some("queue".into()),
        arn: None,
        ..rule("Get.Group", "member_of")
    };
    let reverse = LinkRule {
        reverse: true,
        ..rule("Get.Behind", "routes_to")
    };
    let links = [
        reverse,
        rule("Get.Dead", "sends_failures_to"),
        rule("Get.Secret", "never"),
        by_arn,
        by_name,
    ];
    let hidden = vec![SensitiveField {
        service: "sqs".into(),
        kind: "queue".into(),
        path: "Get.Secret".into(),
        keep_host: false,
    }];
    let hider = Hider::new(hidden).unwrap();
    let rules = HashMap::from([("sqs", links.as_slice())]);
    Finder::new().unwrap().connect(&mut all, &rules, &hider);
    let first = all.remove(0);
    let mut links = first.resource.links;
    links.sort();
    links
        .into_iter()
        .map(|link| (link.kind, link.to_ref, link.source_field))
        .collect()
}

fn mentioned(text: &str, others: &[(&str, &[&str])]) -> Vec<String> {
    targets(json!({"Get": text}), others)
}

fn targets(config: Value, others: &[(&str, &[&str])]) -> Vec<String> {
    let mut all = vec![queue("own", config, &[])];
    all.extend(
        others
            .iter()
            .map(|(name, refs)| queue(name, json!({}), refs)),
    );
    links(all)
        .into_iter()
        .map(|(_, target, _)| target)
        .collect()
}

/// Runs one rule on the first resource, and returns its links as (kind, target, detail).
fn by_rule(rule: &LinkRule, mut all: Vec<Found>) -> Vec<(String, String, String)> {
    let rules = HashMap::from([("sqs", std::slice::from_ref(rule))]);
    let hider = Hider::new(vec![SensitiveField {
        service: "sqs".into(),
        kind: "queue".into(),
        path: "Get.Env.*".into(),
        keep_host: false,
    }])
    .unwrap();
    Finder::new().unwrap().connect(&mut all, &rules, &hider);
    let links = std::mem::take(&mut all[0].resource.links).into_iter();
    links.map(|l| (l.kind, l.to_ref, l.detail)).collect()
}

fn rule(field: &str, kind: &str) -> LinkRule {
    LinkRule {
        resource: "queue".into(),
        field: field.into(),
        kind: kind.into(),
        arns_only: false,
        names: None,
        arn: None,
        reverse: false,
        ignore: Vec::new(),
        detail: Vec::new(),
        note: String::new(),
        split: false,
        strip: String::new(),
        if_found: false,
        when: None,
        or_names: Vec::new(),
        with: None,
        named_by: None,
        below: false,
    }
}
