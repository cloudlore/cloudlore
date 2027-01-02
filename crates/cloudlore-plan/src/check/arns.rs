//! Compares the ARNs in a plan with those in AWS's service reference. With a wrong one, links to the
//! resource lead nowhere, and it looks unused.

use std::collections::BTreeMap;

use super::files::{Entry, Fields, Rules};
use crate::model::Model;

/// Written by `scripts/fetch-arn-formats.py`.
const FORMATS: &str = include_str!("../../arn-formats.json");

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let formats: BTreeMap<String, Vec<String>> = match serde_json::from_str(FORMATS) {
        Ok(formats) => formats,
        Err(error) => return vec![format!("cannot read arn-formats.json: {error}")],
    };
    let Some(formats) = formats.get(&model.iam_prefix) else {
        return vec![format!(
            "arn-formats.json has no service {}",
            model.iam_prefix
        )];
    };
    let mut found = Vec::new();
    for find in rules.plan.list.iter().flat_map(Entry::finds) {
        let kind = format!("{}/{}", model.service, find.kind);
        let is_fixed = rules.fixes.arn.iter().any(|fix| fix.kind == kind);
        let Some(arn) = template(find) else {
            if find.arn.is_some() {
                found.push(format!("type `{}` needs arn_like", find.kind));
            } else if is_fixed {
                found.push(format!(
                    "rules/fixes/inputs.toml explains {kind}, but it has no ARN"
                ));
            }
            continue;
        };
        // Another account's subnet has that account in its ARN.
        let own = find.arn.as_deref().filter(|own| own.starts_with("arn:"));
        if find.owner.is_some() && own.is_some_and(|own| !own.contains("{owner}")) {
            found.push(format!("type `{}`: its ARN needs {{owner}}", find.kind));
        }
        // A later call can return the real ARN, which has an ID at the end.
        let mut details = rules.plan.detail.iter().flat_map(Entry::finds);
        let is_start = details.any(|other| other.kind == find.kind && other.arn.is_some());
        let is_known = formats.iter().any(|format| fits(arn, format, is_start));
        if !is_known && !is_fixed {
            found.push(format!("type `{}`: AWS has no ARN like {arn}", find.kind));
        } else if is_known && is_fixed {
            found.push(format!(
                "rules/fixes/inputs.toml explains {kind}, but its ARN fits"
            ));
        }
    }
    found
}

fn template(find: &Fields) -> Option<&str> {
    let like = find.arn_like.as_deref();
    like.or(find.arn.as_deref().filter(|arn| arn.starts_with("arn:")))
}

fn is_variable(part: &str) -> bool {
    part.starts_with('{') || part.starts_with("${")
}

fn fits(own: &str, format: &str, is_start: bool) -> bool {
    let own: Vec<&str> = own.splitn(6, ':').collect();
    let format: Vec<&str> = format.splitn(6, ':').collect();
    let ([_, _, service, region, account, own], [_, _, service2, region2, account2, format]) =
        (own.as_slice(), format.as_slice())
    else {
        return false;
    };
    let same = |a: &&str, b: &str, names: &[&str]| *a == b || is_variable(b) && names.contains(a);
    service == service2
        // What belongs to no region can still have this one in its ARN.
        && same(region, region2, &["{region}", "us-east-1"])
        && same(account, account2, &["{account}", "{owner}"])
        && parts_fit(&parts(own), &parts(format), is_start)
}

/// `cluster/{name}` becomes `cluster`, `/` and `{name}`.
fn parts(text: &str) -> Vec<&str> {
    let separators = text.match_indices(['/', ':']);
    let mut parts = Vec::new();
    let mut start = 0;
    for (at, separator) in separators {
        parts.extend([&text[start..at], separator]);
        start = at + separator.len();
    }
    parts.push(&text[start..]);
    parts
}

fn parts_fit(own: &[&str], format: &[&str], is_start: bool) -> bool {
    match (own, format) {
        ([], rest) => rest.is_empty() || is_start,
        (_, []) => false,
        // This one can have slashes in it.
        (["{path}", own @ ..], format) => {
            (1..=format.len()).any(|count| parts_fit(own, &format[count..], is_start))
        }
        ([part, own @ ..], [other, format @ ..]) => {
            let is_separator = ["/", ":"].contains(other);
            (part == other || is_variable(part) && !is_separator)
                && parts_fit(own, format, is_start)
        }
    }
}
