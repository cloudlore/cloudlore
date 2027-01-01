//! The names of types, in the ways that people and AWS write them.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::snapshot::not_found_in;

pub(super) fn service_in(kind: &str) -> &str {
    kind.split('/').next().unwrap_or(kind)
}

/// Names that AWS or people use for a type, or for a service, and its name here.
const OTHER_NAMES: [(&str, &str); 15] = [
    ("apigateway/domainname", "apigatewayv2/domain-name"),
    (
        "cognito-idp/userpoolidentityprovider",
        "cognito-idp/identity-provider",
    ),
    ("dynamodb/globaltable", "dynamodb/table"),
    ("ec2/eip", "ec2/address"),
    ("eip", "ec2/address"),
    ("eips", "ec2/address"),
    ("eks/podidentityassociation", "eks/pod-identity"),
    ("elasticache/cachecluster", "elasticache/cluster"),
    ("iam/managedpolicy", "iam/policy"),
    ("kinesis/streamconsumer", "kinesis/consumer"),
    ("kms/replicakey", "kms/key"),
    ("rds/dbsubnetgroup", "rds/subnet-group"),
    ("sg", "ec2/security-group"),
    ("sgs", "ec2/security-group"),
    ("waf", "wafv2"),
];

/// As cloudlore writes types, so that `Security group` and `security_group` work too.
pub(super) fn as_type(text: &str) -> String {
    let text = written(text);
    let other = OTHER_NAMES.iter().find(|(other, _)| *other == text);
    other.map_or(text, |(_, kind)| (*kind).to_owned())
}

fn written(text: &str) -> String {
    let text = text.trim().trim_matches('/').to_lowercase();
    // As CloudFormation writes them, such as `AWS::SQS::Queue`.
    if let Some((service, kind)) = text
        .strip_prefix("aws::")
        .and_then(|all| all.split_once("::"))
    {
        let service = match service {
            "elasticloadbalancingv2" => "elbv2",
            "stepfunctions" => "sfn",
            "certificatemanager" => "acm",
            "applicationautoscaling" => "application-autoscaling",
            "cognito" if kind.starts_with("identitypool") => "cognito-identity",
            "cognito" => "cognito-idp",
            "kinesisfirehose" => "firehose",
            other => other,
        };
        return format!("{service}/{kind}");
    }
    text.replace([' ', '_'], "-")
}

/// Whether `wanted` is the type `kind` and nothing more. `queue/jobs` also names a resource.
pub(super) fn is_only_type(wanted: &str, kind: &str) -> bool {
    let wanted = as_type(wanted);
    let parts: Vec<&str> = wanted.split('/').collect();
    let has_name = match parts[..] {
        [one] => one.starts_with("arn:"),
        [first, _] => first != service_in(kind),
        _ => true,
    };
    !has_name && is_type(&wanted, kind, false)
}

/// Whether someone who writes `wanted` can mean `kind`, which is `<service>/<type>`. A loose match
/// also takes a whole service, or some words of the type.
pub(super) fn is_type(wanted: &str, kind: &str, is_loose: bool) -> bool {
    let wanted = as_type(wanted);
    if let ["arn", _, service, _, account, rest] = wanted.splitn(6, ':').collect::<Vec<_>>()[..] {
        let service = match service {
            "elasticfilesystem" => "efs",
            "elasticloadbalancing" => "elbv2",
            "states" => "sfn",
            other => other,
        };
        let kind = kind.to_lowercase().replace('-', "");
        let words: Vec<&str> = rest.trim_matches('/').split(['/', ':']).collect();
        // Those of WAF start with where they apply.
        let word = words.get(usize::from(service == "wafv2")).unwrap_or(&"");
        // These two start like the ARN of a type that cloudlore reads. See `rules/fixes/arns.toml`.
        let word = match (service, *word) {
            ("elbv2", "loadbalancer") if words.len() == 2 => "classicloadbalancer".to_owned(),
            ("apigateway", "domainnames") if !account.is_empty() => "privatedomainname".to_owned(),
            (_, word) => word.replace('-', ""),
        };
        let is_same = |known: &str| known.trim_end_matches('s') == word.trim_end_matches('s');
        return kind
            .split_once('/')
            .is_some_and(|(of, known)| of == service && is_same(known));
    }
    let kind = kind.to_lowercase();
    let Some((service, kind)) = kind.split_once('/') else {
        return wanted == kind;
    };
    // `DBInstance` and `sqs-queue` too.
    let (bare, bare_service) = (kind.replace('-', ""), service.replace('-', ""));
    let fits = |text: &str| {
        [Some(text), text.strip_suffix('s'), text.strip_suffix("es")].contains(&Some(&bare))
            || text
                .strip_suffix("ies")
                .is_some_and(|start| bare.strip_suffix('y') == Some(start))
    };
    let is_same = |text: &str| {
        let text = text.replace('-', "");
        fits(&text) || text.strip_prefix(&bare_service).is_some_and(fits)
    };
    if let Some((first, rest)) = wanted.split_once('/') {
        let second = rest.split('/').next().unwrap_or(rest);
        return is_same(first) || first == service && is_same(second);
    }
    let has_words = |text: &str| {
        let words: Vec<&str> = text.split('-').collect();
        let all: Vec<&str> = kind.split('-').collect();
        all.windows(words.len()).any(|part| part == words)
    };
    is_same(&wanted)
        || is_loose
            && (wanted == service
                || has_words(&wanted)
                || wanted.strip_suffix('s').is_some_and(has_words))
}

/// Whether `name` can mean what an AWS call such as `DescribeDBSnapshots` lists. Such a call has no
/// type, so this goes by its name. A loose match also takes the end of that name.
pub(super) fn is_listed_by(name: &str, listed: &str, is_loose: bool) -> bool {
    let wanted = as_type(name);
    let is_end = |wanted: &str| {
        !wanted.is_empty()
            && !wanted.contains([':', '/'])
            && listed.ends_with(&format!("-{wanted}"))
    };
    is_type(name, listed, false)
        || is_loose && (is_end(&wanted) || is_end(wanted.trim_end_matches('s')))
}

/// What a call is about, as `<service>/<type>`, going by its name.
pub(super) fn listed_by(service: &str, call: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    let mut was_small = false;
    let letters: Vec<char> = call.chars().collect();
    for (at, c) in letters.iter().enumerate() {
        // `DBSnapshots` is two words.
        let is_next_small = letters.get(at + 1).is_some_and(|next| next.is_lowercase());
        if c.is_uppercase() && (was_small || is_next_small) || words.is_empty() {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut() {
            word.extend(c.to_lowercase());
        }
        was_small = !c.is_uppercase();
    }
    // Without `Describe` or `List`.
    let kind = words.get(1..).unwrap_or_default().join("-");
    match kind.strip_suffix("ies") {
        Some(start) => format!("{service}/{start}y"),
        None => format!("{service}/{}", kind.strip_suffix('s').unwrap_or(&kind)),
    }
}

/// What AWS lists and the copy does not have.
pub(crate) struct Listed {
    arns: Vec<String>,
    /// An earlier version did not write these.
    types: BTreeMap<String, Value>,
}

impl Listed {
    /// From the entries `not_found` and `not_found_types` in `meta`.
    pub(crate) fn read(arns: Option<&str>, types: Option<&str>) -> Self {
        Self {
            arns: not_found_in(arns),
            types: types
                .and_then(|text| serde_json::from_str(text).ok())
                .unwrap_or_default(),
        }
    }

    pub(crate) fn has(&self, kind: &str) -> bool {
        self.types.contains_key(kind) || self.arns.iter().any(|arn| is_type(arn, kind, false))
    }
}
