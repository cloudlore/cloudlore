//! The rule files in `rules/`, built into the binary.

mod field_files;
mod fixes;
mod plan_file;

use std::collections::{BTreeMap, BTreeSet};

use cloudlore_core::{KindRules, SensitiveField};
use serde::Deserialize;
use thiserror::Error;

use field_files::{LinkFile, SensitiveFile, SummaryFile};
use plan_file::{LeftOut, NoDetail};

pub(crate) use field_files::{LinkRule, NamedBy, With};
pub(crate) use fixes::{ArnFix, arn_fixes, field_rules};
pub use plan_file::Service;
pub(crate) use plan_file::{
    Also, Batch, Call, DetailCall, Find, JoinCall, ListCall, Paging, Protocol, Rate, VersionUse,
};

pub(crate) const ALLOWLISTS: &[&str] = &[
    include_str!("../../../rules/allowlist/sts.toml"),
    include_str!("../../../rules/allowlist/tag.toml"),
    include_str!("../../../rules/allowlist/acm.toml"),
    include_str!("../../../rules/allowlist/apigateway.toml"),
    include_str!("../../../rules/allowlist/apigatewayv2.toml"),
    include_str!("../../../rules/allowlist/application-autoscaling.toml"),
    include_str!("../../../rules/allowlist/autoscaling.toml"),
    include_str!("../../../rules/allowlist/cloudformation.toml"),
    include_str!("../../../rules/allowlist/cloudfront.toml"),
    include_str!("../../../rules/allowlist/cloudwatch.toml"),
    include_str!("../../../rules/allowlist/cognito-identity.toml"),
    include_str!("../../../rules/allowlist/cognito-idp.toml"),
    include_str!("../../../rules/allowlist/dynamodb.toml"),
    include_str!("../../../rules/allowlist/ec2.toml"),
    include_str!("../../../rules/allowlist/ecr.toml"),
    include_str!("../../../rules/allowlist/ecs.toml"),
    include_str!("../../../rules/allowlist/efs.toml"),
    include_str!("../../../rules/allowlist/eks.toml"),
    include_str!("../../../rules/allowlist/elasticache.toml"),
    include_str!("../../../rules/allowlist/elbv2.toml"),
    include_str!("../../../rules/allowlist/events.toml"),
    include_str!("../../../rules/allowlist/firehose.toml"),
    include_str!("../../../rules/allowlist/iam.toml"),
    include_str!("../../../rules/allowlist/kinesis.toml"),
    include_str!("../../../rules/allowlist/kms.toml"),
    include_str!("../../../rules/allowlist/lambda.toml"),
    include_str!("../../../rules/allowlist/logs.toml"),
    include_str!("../../../rules/allowlist/rds.toml"),
    include_str!("../../../rules/allowlist/route53.toml"),
    include_str!("../../../rules/allowlist/s3.toml"),
    include_str!("../../../rules/allowlist/s3control.toml"),
    include_str!("../../../rules/allowlist/scheduler.toml"),
    include_str!("../../../rules/allowlist/secretsmanager.toml"),
    include_str!("../../../rules/allowlist/sfn.toml"),
    include_str!("../../../rules/allowlist/sns.toml"),
    include_str!("../../../rules/allowlist/sqs.toml"),
    include_str!("../../../rules/allowlist/ssm.toml"),
    include_str!("../../../rules/allowlist/wafv2.toml"),
];
/// The policy that strict mode gives to IAM. Its deny list also applies inside the code.
/// Two files, because AWS limits how long one policy can be. A role needs both.
pub(crate) const ALLOW: &str = include_str!("../../../policy/allow.json");
pub(crate) const DENY: &str = include_str!("../../../policy/deny.json");
const STS: &str = include_str!("../../../rules/plan/sts.toml");
const TAG: &str = include_str!("../../../rules/plan/tag.toml");

struct Files {
    service: &'static str,
    plan: &'static str,
    links: &'static str,
    sensitive: &'static str,
    summary: &'static str,
}

macro_rules! files {
    ($service:literal) => {
        Files {
            service: $service,
            plan: include_str!(concat!("../../../rules/plan/", $service, ".toml")),
            links: include_str!(concat!("../../../rules/links/", $service, ".toml")),
            sensitive: include_str!(concat!("../../../rules/sensitive/", $service, ".toml")),
            summary: include_str!(concat!("../../../rules/summary/", $service, ".toml")),
        }
    };
}

const SERVICES: &[Files] = &[
    files!("acm"),
    files!("apigateway"),
    files!("apigatewayv2"),
    files!("application-autoscaling"),
    files!("autoscaling"),
    files!("cloudformation"),
    files!("cloudfront"),
    files!("cloudwatch"),
    files!("cognito-identity"),
    files!("cognito-idp"),
    files!("dynamodb"),
    files!("ec2"),
    files!("ecr"),
    files!("ecs"),
    files!("efs"),
    files!("eks"),
    files!("elasticache"),
    files!("elbv2"),
    files!("events"),
    files!("firehose"),
    files!("iam"),
    files!("kinesis"),
    files!("kms"),
    files!("lambda"),
    files!("logs"),
    files!("rds"),
    files!("route53"),
    files!("s3"),
    files!("s3control"),
    files!("scheduler"),
    files!("secretsmanager"),
    files!("sfn"),
    files!("sns"),
    files!("sqs"),
    files!("ssm"),
    files!("wafv2"),
    // What WAF keeps for CloudFront, which it only returns in us-east-1. These are the same types, so the
    // other rules are about both.
    Files {
        plan: include_str!("../../../rules/plan/wafv2-cloudfront.toml"),
        ..files!("wafv2")
    },
];

/// Plans that are part of a service for the user, but have an address of their own.
const PARTS: &[(&str, &str)] = &[("s3", "s3control")];

/// Why there is no plan for a service.
#[derive(Debug, Error)]
pub enum RuleError {
    /// A test loads every file, so this only happens to a build that skipped it.
    #[error("the built-in {kind} rules for {service} are broken: {source}")]
    Broken {
        /// Which file it is, such as `plan` or `link`.
        kind: &'static str,
        /// The service that the file is about.
        service: String,
        /// Where the mistake is. The files have no data of the user.
        source: Box<toml::de::Error>,
    },
    /// The name that was asked for.
    #[error("cloudlore does not cover \"{0}\" yet. Available: {list}", list = available_services().join(", "))]
    UnknownService(String),
}

/// The two policies for a role that can only read what cloudlore needs. It needs both.
pub fn read_only_policies() -> [&'static str; 2] {
    [ALLOW, DENY]
}

/// The services that a user can name, in the order of the alphabet.
pub fn available_services() -> Vec<&'static str> {
    let names = SERVICES.iter().map(|files| files.service);
    let mut names: Vec<&str> = names
        .filter(|name| !PARTS.iter().any(|(_, part)| part == name))
        .collect();
    // A service can have two plans, next to each other.
    names.dedup();
    names
}

/// What to collect from one service.
#[derive(Debug, Deserialize)]
pub struct Plan {
    /// How to reach it, for all calls of this plan.
    #[serde(flatten)]
    pub service: Service,
    pub(crate) list: Vec<ListCall>,
    #[serde(default)]
    pub(crate) join: Vec<JoinCall>,
    #[serde(default)]
    pub(crate) also: Vec<Also>,
    #[serde(default)]
    pub(crate) detail: Vec<DetailCall>,
    #[serde(default)]
    pub(crate) version: Vec<VersionUse>,
    #[serde(default)]
    pub(crate) limit: Vec<LeftOut>,
    #[serde(default)]
    pub(crate) skip: Vec<LeftOut>,
    #[serde(default)]
    pub(crate) no_detail: Vec<NoDetail>,
    #[serde(skip)]
    pub(crate) links: Vec<LinkRule>,
    #[serde(skip)]
    pub(crate) sensitive: Vec<SensitiveField>,
    #[serde(skip)]
    pub(crate) summary: BTreeMap<String, Vec<String>>,
}

fn parse<T: for<'de> Deserialize<'de>>(
    text: &str,
    kind: &'static str,
    service: &str,
) -> Result<T, RuleError> {
    toml::from_str(text).map_err(|source| RuleError::Broken {
        kind,
        service: service.to_owned(),
        source: Box::new(source),
    })
}

impl Service {
    pub(crate) fn sts() -> Result<Self, RuleError> {
        parse(STS, "plan", "sts")
    }

    /// Returns the ARNs and tags of many services.
    pub(crate) fn tag() -> Result<Self, RuleError> {
        parse(TAG, "plan", "tag")
    }
}

impl Plan {
    /// Which calls say what about each type, by service and type.
    fn kind_rules(&self) -> impl Iterator<Item = (String, KindRules)> {
        let kinds = self.list.iter().flat_map(|list| &list.find);
        let kinds: BTreeSet<&str> = kinds.map(|find| find.kind.as_str()).collect();
        let own = self.service.name.as_str();
        let call = |name: &str| (own.to_owned(), name.to_owned());
        kinds.into_iter().map(move |kind| {
            let mut rules = KindRules::default();
            for list in &self.list {
                for find in list.find.iter().filter(|find| find.kind == kind) {
                    rules.found_by.insert(call(&list.call.name));
                    rules
                        .found_in
                        .extend(list.for_each.clone().map(|kind| (own.to_owned(), kind)));
                    if find.tags.is_some() {
                        rules.tag_calls.insert(list.call.name.clone());
                    }
                }
            }
            for also in self.also.iter().filter(|also| also.kind == kind) {
                let (service, from) = also.from.split_once('/').unwrap_or((own, &also.from));
                let source = also.field.split('.').next().unwrap_or_default();
                rules
                    .found_by
                    .insert((service.to_owned(), source.to_owned()));
                rules.found_in.insert((service.to_owned(), from.to_owned()));
            }
            for join in self.join.iter().filter(|join| join.kind == kind) {
                if join.tags.is_some() {
                    rules.tag_calls.insert(join.call.name.clone());
                }
                if join.title.is_some() || join.name.is_some() {
                    rules.name_calls.insert(join.call.name.clone());
                }
            }
            for detail in self.detail.iter().filter(|detail| detail.kind == kind) {
                if detail.tags.is_some() {
                    rules.tag_calls.insert(detail.stored_as().to_owned());
                }
                if detail.title.is_some() {
                    rules.name_calls.insert(detail.stored_as().to_owned());
                }
                if detail.arn.is_some() {
                    rules.arn_calls.insert(detail.stored_as().to_owned());
                }
            }
            (format!("{own}/{kind}"), rules)
        })
    }

    /// Each type, as `<service>/<type>`, with the calls that say something about it.
    pub(crate) fn types_read(&self) -> impl Iterator<Item = (String, BTreeSet<&str>)> {
        let mut all: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for list in &self.list {
            for find in &list.find {
                all.entry(&find.kind).or_default().insert(&list.call.name);
            }
        }
        for also in &self.also {
            let call = also.field.split('.').next().unwrap_or_default();
            all.entry(&also.kind).or_default().insert(call);
        }
        for join in &self.join {
            all.entry(&join.kind).or_default().insert(&join.call.name);
        }
        for detail in &self.detail {
            all.entry(&detail.kind)
                .or_default()
                .insert(detail.stored_as());
        }
        let own = self.service.name.as_str();
        all.into_iter()
            .map(move |(kind, calls)| (format!("{own}/{kind}"), calls))
    }

    /// The inputs that tell this list call apart from others with the same name.
    pub(crate) fn what_differs(&self, list: &ListCall) -> Option<String> {
        let others: Vec<&Call> = self
            .list
            .iter()
            .map(|other| &other.call)
            .filter(|other| other.name == list.call.name && other.input != list.call.input)
            .collect();
        let input = list.call.input.iter();
        let differs = input.filter(|(name, value)| {
            let mut others = others.iter();
            others.any(|other| other.input.get(name.as_str()) != Some(*value))
        });
        let differs: Vec<String> = differs
            .map(|(name, value)| match value.as_str() {
                Some(text) => format!("{name} {text}"),
                None => format!("{name} {value}"),
            })
            .collect();
        (!differs.is_empty()).then(|| differs.join(", "))
    }

    /// The plans for a service. Most have one.
    pub fn load(service: &str) -> Result<Vec<Self>, RuleError> {
        let known = SERVICES.iter().any(|files| files.service == service);
        if !known {
            return Err(RuleError::UnknownService(service.to_owned()));
        }
        SERVICES
            .iter()
            .filter(|files| files.service == service || PARTS.contains(&(service, files.service)))
            .map(Self::parse)
            .collect()
    }

    fn parse(files: &Files) -> Result<Self, RuleError> {
        let mut plan: Self = parse(files.plan, "plan", files.service)?;
        let first = |path: &str| path.split('.').next().unwrap_or(path).to_owned();
        for list in &mut plan.list {
            list.call.lists = list.find.iter().map(|find| first(&find.items)).collect();
            let paths = list.find.iter().map(|find| find.items.split_once('.'));
            let inner = paths.flatten().filter(|(outer, _)| !outer.is_empty());
            list.call.inner_lists = inner
                .filter(|(_, inner)| !inner.is_empty())
                .map(|(outer, inner)| (outer.to_owned(), inner.to_owned()))
                .collect();
        }
        for join in &mut plan.join {
            join.call.lists = vec![first(&join.items)];
        }
        for detail in &mut plan.detail {
            detail.call.lists = detail.list.iter().cloned().collect();
        }
        plan.links = parse::<LinkFile>(files.links, "link", files.service)?.link;
        plan.sensitive = parse::<SensitiveFile>(files.sensitive, "sensitive", files.service)?
            .hide
            .into_iter()
            .map(|rule| SensitiveField {
                service: files.service.to_owned(),
                kind: rule.kind,
                path: rule.field,
                keep_host: rule.keep_host,
            })
            .collect();
        plan.summary = parse::<SummaryFile>(files.summary, "summary", files.service)?
            .summary
            .into_iter()
            .map(|rule| (rule.kind, rule.fields))
            .collect();
        Ok(plan)
    }

    /// Every call this plan would make, with how often.
    pub(crate) fn calls(&self) -> Vec<(&Call, String)> {
        let pages = |call: &Call| {
            if call.paging.is_some() {
                ", all pages"
            } else {
                ""
            }
        };
        let lists = self.list.iter().map(|list| {
            let how = match &list.for_each {
                Some(parent) => format!("for each {parent}{}", pages(&list.call)),
                None => format!("once{}", pages(&list.call)),
            };
            (&list.call, how)
        });
        let joins = self.join.iter().map(|join| {
            let how = match &join.batch {
                Some(batch) => format!("for every {} of type {}", batch.size, join.kind),
                None => format!("once{}", pages(&join.call)),
            };
            (&join.call, how)
        });
        let each = self.detail.iter().map(|detail| {
            let only = detail.after.as_ref();
            let only =
                only.map_or_else(String::new, |first| format!(" that has one, says {first}"));
            let how = format!("for each {}{only}{}", detail.kind, pages(&detail.call));
            (&detail.call, how)
        });
        lists.chain(joins).chain(each).collect()
    }

    /// What the plan leaves out and that can use other resources. So nobody takes one of these for
    /// unused.
    pub(crate) fn hides_use(&self) -> impl Iterator<Item = &LeftOut> {
        let all = self.limit.iter().chain(&self.skip);
        all.filter(|one| !one.hides_use.is_empty())
    }

    /// The fields to hide in every copy, for `Hider::new`.
    pub fn sensitive(&self) -> &[SensitiveField] {
        &self.sensitive
    }
}

#[cfg(test)]
mod tests;
