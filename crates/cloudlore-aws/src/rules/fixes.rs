//! What the files in `rules/fixes` hold: exceptions that are about no single service.

use std::collections::{HashMap, HashSet};

use cloudlore_core::{FieldRules, LiveIfNamed};
use serde::Deserialize;

use super::{Plan, RuleError, parse};

const ARNS: &str = include_str!("../../../../rules/fixes/arns.toml");

/// ARNs of `tag:GetResources` that say too little, or something wrong, about their type.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArnFix {
    /// See `arn_like` of [`Find`](super::Find).
    pub(crate) arn: String,
    /// What to count it as, such as `wafv2/webacl`. Without it, nothing is missing from the copy.
    #[serde(rename = "type")]
    pub(crate) kind: Option<String>,
    #[serde(rename = "reason")]
    _reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArnFixes {
    fix: Vec<ArnFix>,
}

pub(crate) fn arn_fixes() -> Result<Vec<ArnFix>, RuleError> {
    parse::<ArnFixes>(ARNS, "ARN", "tag").map(|fixes| fixes.fix)
}

const CHANGES: &str = include_str!("../../../../rules/fixes/changes.toml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeRules {
    ordered: Vec<String>,
    versions: HashSet<String>,
    only_in_use: Vec<String>,
    live_if_named: Vec<NamedRule>,
    live: HashMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedRule {
    service: String,
    start: String,
    fields: Vec<String>,
}

/// What needs care when two copies are compared.
pub(crate) fn field_rules(plans: &[Plan]) -> Result<FieldRules, RuleError> {
    let rules: ChangeRules = parse(CHANGES, "changes", "all")?;
    let lower = |names: Vec<String>| names.iter().map(|name| name.to_lowercase()).collect();
    let live = rules.live.into_iter();
    Ok(FieldRules {
        live: live
            .map(|(service, names)| (service, lower(names)))
            .collect(),
        live_if_named: rules
            .live_if_named
            .into_iter()
            .map(|rule| LiveIfNamed {
                service: rule.service,
                start: rule.start,
                fields: lower(rule.fields),
            })
            .collect(),
        ordered: lower(rules.ordered),
        versions: rules.versions,
        only_in_use: rules.only_in_use,
        once: crate::collect::asked_once(plans)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        kinds: plans.iter().flat_map(Plan::kind_rules).collect(),
    })
}
