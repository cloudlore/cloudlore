//! Compares what AWS lists with what was collected, to say what is not in the copy.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use cloudlore_core::Hider;
use serde_json::json;

use crate::links::Found;
use crate::rules::{ArnFix, Plan};

/// More than this are only counted.
const MAX_NOT_FOUND: usize = 50;
const MAX_NAME: usize = 64;
/// Stands for a service or a type that the ARN does not say, or not in a way we would store.
const UNKNOWN: &str = "unknown";

/// What the sync knows after everything was read.
pub(crate) struct Known<'a> {
    pub(crate) plans: &'a [Plan],
    pub(crate) fixes: &'a [ArnFix],
    pub(crate) found: &'a [Found],
    /// Service and type, where the copy may lack some because a call did not work. That is
    /// already in `COVERAGE.md`.
    pub(crate) incomplete: &'a HashSet<(String, String)>,
    /// If some services were left out on purpose, nothing is said about them.
    pub(crate) is_everything: bool,
}

/// A type that cloudlore collects.
struct Kind<'a> {
    service: &'a str,
    kind: &'a str,
    shape: &'a str,
    parts: Parts<'a>,
    /// A missing one may be missing by design, or because a call failed.
    can_lack: bool,
}

/// The parts of an ARN that say what it is.
struct Parts<'a> {
    service: &'a str,
    has_region: bool,
    has_account: bool,
    /// What comes before the name. ARNs of buckets, queues and topics have only the name.
    word: Option<&'a str>,
}

impl<'a> Parts<'a> {
    fn of(arn: &'a str) -> Option<Self> {
        let mut parts = arn.splitn(4, ':');
        let (service, region, account) = (parts.next()?, parts.next()?, parts.next()?);
        let name = parts.next()?.trim_start_matches('/');
        Some(Self {
            service,
            has_region: !region.is_empty(),
            has_account: !account.is_empty(),
            word: name.split_once([':', '/']).map(|(word, _)| word),
        })
    }

    /// Whether an ARN with these parts may be of the type with `shape`.
    fn may_be(&self, shape: &Self) -> bool {
        self.service == shape.service
            && match shape.word {
                Some(_) => self.word == shape.word,
                // `arn:aws:s3:::x` is a bucket, and `arn:aws:s3:<region>:<account>:x/y` is not.
                None => {
                    (self.has_region, self.has_account) == (shape.has_region, shape.has_account)
                }
            }
    }
}

/// An ARN without the partition, and without a `:*` that means everything inside. Nothing if the
/// text is not an ARN.
fn plain(arn: &str) -> Option<&str> {
    let (partition, rest) = arn.strip_prefix("arn:")?.split_once(':')?;
    let rest = rest.strip_suffix(":*").unwrap_or(rest);
    (!partition.is_empty() && Parts::of(rest).is_some()).then_some(rest)
}

fn service_of(arn: &str) -> Option<&str> {
    arn.split(':').next()
}

/// A shape up to the word that says the type, such as `lambda:{region}:{account}:function`. Without
/// such a word, all of it.
fn start(shape: &str) -> Option<String> {
    let parts = shape.splitn(4, ':').collect::<Vec<_>>();
    let [service, region, account, name] = parts[..] else {
        return None;
    };
    let name = Parts::of(shape)?.word.unwrap_or(name);
    Some(format!("{service}:{region}:{account}:{name}"))
}

/// Whether `text` looks like `shape`. `{path}` can have a `/` in it, and any other name cannot.
fn fits(shape: &str, text: &str) -> bool {
    let Some((start, rest)) = shape.split_once('{') else {
        return shape == text;
    };
    let (Some(text), Some((name, rest))) = (text.strip_prefix(start), rest.split_once('}')) else {
        return false;
    };
    let end = text.find(|c| c == ':' || (c == '/' && name != "path"));
    let end = end.unwrap_or(text.len());
    end > 0 && fits(rest, &text[end..])
}

/// What points to a resource in the copy.
struct Copied<'a> {
    arns: HashSet<&'a str>,
    /// Service, type and another value for the resource, such as an ID.
    refs: HashSet<(&'a str, &'a str, &'a str)>,
}

impl<'a> Copied<'a> {
    fn new(all: &'a [Found]) -> Self {
        let (mut arns, mut refs) = (HashSet::new(), HashSet::new());
        for found in all {
            let resource = &found.resource;
            arns.extend(resource.arn.as_deref().and_then(plain));
            for other in &found.refs {
                arns.extend(plain(other));
                refs.insert((
                    resource.service.as_str(),
                    resource.kind.as_str(),
                    other.as_str(),
                ));
            }
        }
        Self { arns, refs }
    }
}

/// What AWS lists and the copy does not have.
#[derive(Default)]
struct Missing<'a> {
    /// How many there are of each type that cloudlore does not read.
    not_read: BTreeMap<String, usize>,
    not_found: BTreeSet<&'a str>,
    // Not every ARN says what it is, so an answer cannot work this out again.
    not_found_types: BTreeMap<String, usize>,
}

impl<'a> Missing<'a> {
    fn find(
        known: &Known<'_>,
        kinds: &[Kind<'_>],
        listed: impl Iterator<Item = &'a str>,
        hider: &Hider,
    ) -> Self {
        let copied = Copied::new(known.found);
        let mut missing = Self::default();
        let mut seen = HashSet::new();
        let mut owners = HashSet::new();
        for text in listed {
            let Some((arn, parts)) = plain(text).and_then(|arn| Some((arn, Parts::of(arn)?)))
            else {
                if known.is_everything {
                    missing.count(format!("{UNKNOWN}/{UNKNOWN}"));
                }
                continue;
            };
            let mut ours = kinds
                .iter()
                .filter(|kind| kind.parts.service == parts.service);
            let own_service = ours.next().map(|kind| kind.service);
            if !seen.insert(arn)
                || copied.arns.contains(arn)
                || (own_service.is_none() && !known.is_everything)
            {
                continue;
            }
            let fix = known
                .fixes
                .iter()
                .find(|fix| plain(&fix.arn).is_some_and(|shape| fits(shape, arn)));
            if let Some(fix) = fix {
                if let Some(kind) = &fix.kind {
                    missing.count(kind.clone());
                }
                continue;
            }
            let like: Vec<&Kind<'_>> = kinds
                .iter()
                .filter(|kind| parts.may_be(&kind.parts))
                .collect();
            if like.is_empty() {
                // Its parts, such as `apps/1/branches/main`, are not more of the same.
                if !owners.insert(owner(arn)) {
                    continue;
                }
                missing.count(name(
                    own_service.unwrap_or(parts.service),
                    parts.word,
                    hider,
                ));
                continue;
            }
            missing.add_if_missing(&copied, text, arn, like);
        }
        missing
    }

    fn count(&mut self, name: String) {
        *self.not_read.entry(name).or_default() += 1;
    }

    /// `like` has the types that the ARN may be of, and is never empty.
    fn add_if_missing(
        &mut self,
        copied: &Copied<'_>,
        text: &'a str,
        arn: &str,
        like: Vec<&Kind<'_>>,
    ) {
        let exact: Vec<&Kind<'_>> = like
            .iter()
            .copied()
            .filter(|kind| fits(kind.shape, arn))
            .collect();
        // Such as the version of a function. A name that fits as it is can start like another one.
        let is_part = exact.is_empty()
            && arn
                .match_indices([':', '/'])
                .any(|(end, _)| copied.arns.contains(&arn[..end]));
        let like = if exact.is_empty() { like } else { exact };
        let id = arn.rsplit([':', '/']).next().unwrap_or(arn);
        let is_known = |kind: &&Kind<'_>| copied.refs.contains(&(kind.service, kind.kind, id));
        if !is_part && !like.iter().any(|kind| kind.can_lack || is_known(kind)) {
            self.not_found.insert(text);
            let types: BTreeSet<_> = like.iter().map(|kind| (kind.service, kind.kind)).collect();
            for (service, kind) in types {
                *self
                    .not_found_types
                    .entry(format!("{service}/{kind}"))
                    .or_default() += 1;
            }
        }
    }
}

/// How the ARNs start that the copy can say something about.
fn starts(known: &Known<'_>, kinds: &[Kind<'_>], hider: &Hider) -> BTreeSet<String> {
    let own = kinds.iter().map(|kind| kind.shape);
    // Without a type, the settings of something else have it.
    let inside = known.fixes.iter().filter(|fix| fix.kind.is_none());
    let inside = inside.filter_map(|fix| plain(&fix.arn));
    let inside = inside.filter(|arn| own.clone().any(|own| service_of(own) == service_of(arn)));
    let mut starts: BTreeSet<String> = own.clone().chain(inside).filter_map(start).collect();
    // Such as the alias of a key. Only the word counts.
    for other in known.found.iter().flat_map(|found| &found.refs) {
        let parts = plain(other).and_then(Parts::of);
        let kind = parts.map(|parts| name(parts.service, parts.word, hider));
        let kind = kind.filter(|kind| !kind.contains(UNKNOWN));
        if let Some((service, word)) = kind.as_deref().and_then(|kind| kind.split_once('/')) {
            starts.insert(format!("{service}:{{region}}:{{account}}:{word}"));
        }
    }
    starts
}

/// The entries for `meta`. Each is left out if there is nothing to say.
pub(crate) fn compare<'a>(
    known: &Known<'_>,
    listed: impl Iterator<Item = &'a str>,
    hider: &Hider,
) -> BTreeMap<String, String> {
    let kinds = kinds(known);
    let missing = Missing::find(known, &kinds, listed, hider);
    let mut meta = BTreeMap::new();
    let starts = starts(known, &kinds, hider);
    meta.insert("arns_read".to_owned(), json!(starts).to_string());
    if !missing.not_found_types.is_empty() {
        let types = json!(missing.not_found_types).to_string();
        meta.insert("not_found_types".to_owned(), types);
    }
    if !missing.not_read.is_empty() {
        meta.insert("not_read".to_owned(), json!(missing.not_read).to_string());
    }
    if !missing.not_found.is_empty() {
        let mut shown: Vec<String> = missing
            .not_found
            .iter()
            .map(|arn| hider.text(arn).as_str().to_owned())
            .collect();
        shown.sort();
        let more = shown.len().saturating_sub(MAX_NOT_FOUND);
        shown.truncate(MAX_NOT_FOUND);
        if more > 0 {
            shown.push(format!("and {more} more"));
        }
        meta.insert("not_found".to_owned(), json!(shown).to_string());
    }
    meta
}

fn kinds<'a>(known: &Known<'a>) -> Vec<Kind<'a>> {
    let mut kinds = Vec::new();
    for plan in known.plans {
        for find in plan.list.iter().flat_map(|list| &list.find) {
            let shape = find.shape().and_then(plain);
            if let Some((shape, parts)) = shape.and_then(|shape| Some((shape, Parts::of(shape)?))) {
                let name = (plan.service.name.clone(), find.kind.clone());
                kinds.push(Kind {
                    service: &plan.service.name,
                    kind: &find.kind,
                    shape,
                    parts,
                    can_lack: find.leaves_out.is_some() || known.incomplete.contains(&name),
                });
            }
        }
    }
    kinds
}

/// The ARN without what comes after `<type>/<id>`, if that is at least a type and an ID of its own.
/// Fewer parts than that are how some services write one name, such as `task/<cluster>/<id>`.
fn owner(arn: &str) -> &str {
    let start = arn.splitn(4, ':').take(3).map(|part| part.len() + 1).sum();
    let rest = arn.get(start..).unwrap_or_default();
    let slashes = rest.strip_prefix('/').unwrap_or(rest);
    // After a colon, everything is a name that somebody chose.
    let is_path = slashes
        .find([':', '/'])
        .is_some_and(|at| slashes[at..].starts_with('/'));
    let ends: Vec<usize> = slashes.match_indices('/').map(|(at, _)| at).collect();
    match ends[..] {
        [_, end, _, ..] if is_path => &arn[..arn.len() - slashes.len() + end],
        _ => arn,
    }
}

/// `service/type`. Other people choose ARNs, so only plain words without a secret are kept.
fn name(service: &str, word: Option<&str>, hider: &Hider) -> String {
    let is_plain = |text: &&str| {
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        (1..=MAX_NAME).contains(&text.len())
            && text.chars().all(is_word)
            && hider.text(text).as_str() == *text
    };
    let service = Some(service).filter(is_plain).unwrap_or(UNKNOWN);
    let word = word.filter(is_plain).unwrap_or(UNKNOWN);
    format!("{service}/{word}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{arn_fixes, available_services};
    use cloudlore_core::RawResource;
    use serde_json::{Map, Value};

    fn found(service: &str, kind: &str, arn: &str, refs: &[&str]) -> Found {
        Found {
            refs: refs.iter().map(|&other| other.to_owned()).collect(),
            parent: None,
            has_parts: false,
            resource: RawResource {
                account: "1".into(),
                region: "r".into(),
                service: service.into(),
                kind: kind.into(),
                name: "x".into(),
                arn: Some(arn.into()),
                unique_id: None,
                config: Map::new(),
                tags_path: None,
                links: Vec::new(),
                summary: Vec::new(),
            },
        }
    }

    fn meta_of(
        services: &[&str],
        found: &[Found],
        incomplete: &[(&str, &str)],
        listed: &[&str],
    ) -> BTreeMap<String, String> {
        let load = |name: &&str| Plan::load(name).unwrap();
        let plans: Vec<Plan> = services.iter().flat_map(load).collect();
        let incomplete = incomplete
            .iter()
            .map(|(service, kind)| ((*service).to_owned(), (*kind).to_owned()))
            .collect();
        let known = Known {
            plans: &plans,
            fixes: &arn_fixes().unwrap(),
            found,
            incomplete: &incomplete,
            is_everything: services.len() == available_services().len(),
        };
        let hider = Hider::new(Vec::new()).unwrap();
        compare(&known, listed.iter().copied(), &hider)
    }

    /// What is not read, and what is not found.
    fn missing(
        services: &[&str],
        found: &[Found],
        incomplete: &[(&str, &str)],
        listed: &[&str],
    ) -> (Value, Value) {
        let meta = meta_of(services, found, incomplete, listed);
        let read = |key: &str| {
            let text = meta.get(key);
            text.map_or(Value::Null, |text| serde_json::from_str(text).unwrap())
        };
        (read("not_read"), read("not_found"))
    }

    fn all(found: &[Found], listed: &[&str]) -> (Value, Value) {
        missing(&available_services(), found, &[], listed)
    }

    const NONE: (Value, Value) = (Value::Null, Value::Null);

    #[test]
    fn types_that_are_not_read_are_counted() {
        let (not_read, not_found) = all(
            &[],
            &[
                "arn:aws:ec2:r:1:key-pair/key-1",
                "arn:aws:redshift:r:1:cluster:a",
                "arn:aws:redshift:r:1:cluster:b",
                "arn:aws:rds:r:1:snapshot:s",
                "arn:aws:rds:r:1:cluster-snapshot:s",
                "arn:aws:rds:r:1:pg:p",
                "arn:aws:rds:r:1:db-proxy:p",
                "arn:aws:elasticloadbalancing:r:1:loadbalancer/old",
                "arn:aws:elasticloadbalancing:r:1:truststore/t/1",
                "arn:aws:apigateway:r::/usageplans/u",
                "arn:aws:ecs:r:1:task/c/1",
                "arn:aws:s3:r:1:accesspoint/a",
                "arn:aws:codepipeline:r:1:deploy",
                "arn:aws:wafv2:r:1:regional/managedruleset/w/1",
                "arn:aws:states:r:1:other:x",
            ],
        );
        assert_eq!(
            not_read,
            json!({
                "ec2/key-pair": 1, "redshift/cluster": 2, "rds/snapshot": 1,
                "rds/cluster-snapshot": 1, "rds/pg": 1, "rds/db-proxy": 1,
                "elbv2/classic-load-balancer": 1, "elbv2/truststore": 1,
                "apigateway/usageplans": 1, "ecs/task": 1, "s3/accesspoint": 1,
                "codepipeline/unknown": 1, "wafv2/managed-rule-set": 1, "sfn/other": 1,
            })
        );
        assert_eq!(not_found, Value::Null);
    }

    #[test]
    fn parts_are_not_counted_as_more_of_their_owner() {
        let (not_read, not_found) = all(
            &[],
            &[
                "arn:aws:amplify:r:1:apps/a",
                "arn:aws:amplify:r:1:apps/a/branches/main",
                "arn:aws:amplify:r:1:apps/a/branches/dev",
                "arn:aws:connect:r:1:instance/i/queue/q",
                "arn:aws:cassandra:r:1:/keyspace/k/table/t",
                "arn:aws:cassandra:r:1:/keyspace/k/table/u",
                "arn:aws:redshift:r:1:snapshot:a/b/c/d",
                "arn:aws:redshift:r:1:snapshot:a/b/c/e",
                "arn:aws:glue:r:1:table/db/one",
                "arn:aws:glue:r:1:table/db/two",
                "arn:aws:apigateway:r:1:/domainnames/private.example.com+abc",
            ],
        );
        assert_eq!(
            not_read,
            json!({
                "amplify/apps": 1, "connect/instance": 1, "cassandra/keyspace": 1,
                "redshift/snapshot": 2, "glue/table": 2, "apigateway/private-domain-name": 1,
            })
        );
        assert_eq!(not_found, Value::Null);
    }

    #[test]
    fn names_with_a_path_are_each_counted() {
        let (not_read, _) = all(
            &[],
            &[
                "arn:aws:iam::1:oidc-provider/oidc.eks.r.amazonaws.com/id/A",
                "arn:aws:iam::1:oidc-provider/oidc.eks.r.amazonaws.com/id/B",
                "arn:aws:iam::1:server-certificate/cloudfront/prod/a",
                "arn:aws:iam::1:server-certificate/cloudfront/prod/b",
                "arn:aws:iam::1:mfa/team/one/a",
                "arn:aws:iam::1:mfa/team/one/b",
                "arn:aws:apigateway:r:1:/domainnameaccessassociations/domainname/a+1/vpcesource/vpce-1",
                "arn:aws:apigateway:r:1:/domainnameaccessassociations/domainname/b+2/vpcesource/vpce-2",
            ],
        );
        assert_eq!(
            not_read,
            json!({
                "iam/oidc-provider": 2, "iam/server-certificate": 2, "iam/mfa": 2,
                "apigateway/domain-name-access-association": 2,
            })
        );
    }

    /// One of each type, as AWS writes it.
    #[test]
    fn missing_resources_of_every_type_are_reported() {
        let listed = [
            "arn:aws:acm:r:1:certificate/1-2",
            "arn:aws:apigateway:r::/apis/a",
            "arn:aws:apigateway:r::/apis/a/stages/$default",
            "arn:aws:apigateway:r::/domainnames/api.example.com",
            "arn:aws:apigateway:r::/restapis/a",
            "arn:aws:apigateway:r::/restapis/a/stages/prod",
            "arn:aws:apigateway:r::/vpclinks/v",
            "arn:aws:application-autoscaling:r:1:scalable-target/0a1b",
            "arn:aws:autoscaling:r:1:autoScalingGroup:1-2:autoScalingGroupName/a",
            "arn:aws:cloudformation:r:1:stack/s/1-2",
            "arn:aws:cloudfront::1:distribution/E1",
            "arn:aws:cloudwatch:r:1:alarm:a/b",
            "arn:aws:cloudwatch:r:1:metric-stream/m",
            "arn:aws:cognito-identity:r:1:identitypool/r:1-2",
            "arn:aws:cognito-idp:r:1:userpool/r_Ab1",
            "arn:aws:dynamodb:r:1:table/t",
            "arn:aws:ec2:r:1:elastic-ip/eipalloc-1",
            "arn:aws:ec2:r:1:instance/i-1",
            "arn:aws:ec2:r:1:launch-template/lt-1",
            "arn:aws:ec2:r:1:natgateway/nat-1",
            "arn:aws:ecr:r:1:repository/team/app",
            "arn:aws:ecs:r:1:cluster/c",
            "arn:aws:ecs:r:1:service/c/web",
            "arn:aws:eks:r:1:access-entry/c/role/1/admin/1-2",
            "arn:aws:eks:r:1:cluster/c",
            "arn:aws:eks:r:1:nodegroup/c/n/1-2",
            "arn:aws:elasticache:r:1:cluster:c",
            "arn:aws:elasticache:r:1:replicationgroup:g",
            "arn:aws:elasticache:r:1:serverlesscache:s",
            "arn:aws:elasticfilesystem:r:1:access-point/fsap-1",
            "arn:aws:elasticfilesystem:r:1:file-system/fs-1",
            "arn:aws:elasticloadbalancing:r:1:listener-rule/app/lb/1/2/3",
            "arn:aws:elasticloadbalancing:r:1:listener/net/lb/1/2",
            "arn:aws:elasticloadbalancing:r:1:loadbalancer/gwy/lb/1",
            "arn:aws:elasticloadbalancing:r:1:targetgroup/t/1",
            "arn:aws:events:r:1:event-bus/b",
            "arn:aws:events:r:1:rule/b/nightly",
            "arn:aws:firehose:r:1:deliverystream/d",
            "arn:aws:iam::1:instance-profile/web",
            "arn:aws:iam::1:policy/team/p",
            "arn:aws:kinesis:r:1:stream/s",
            "arn:aws:kinesis:r:1:stream/s/consumer/c:1700000000",
            "arn:aws:kms:r:1:key/1-2",
            "arn:aws:lambda:r:1:function:f",
            "arn:aws:logs:r:1:log-group:/aws/lambda/f",
            "arn:aws:rds:r:1:cluster:c",
            "arn:aws:rds:r:1:db:d",
            "arn:aws:rds:r:1:subgrp:s",
            "arn:aws:route53:::hostedzone/Z1",
            "arn:aws:s3:::bucket",
            "arn:aws:scheduler:r:1:schedule-group/g",
            "arn:aws:sns:r:1:topic",
            "arn:aws:sqs:r:1:queue",
            "arn:aws:ssm:r:1:parameter/app/url",
            "arn:aws:states:r:1:stateMachine:m",
            "arn:aws:wafv2:r:1:regional/ipset/i/1-2",
            "arn:aws:wafv2:r:1:regional/regexpatternset/p/1-2",
            "arn:aws:wafv2:r:1:regional/rulegroup/g/1-2",
            "arn:aws:wafv2:r:1:regional/webacl/w/1-2",
            "arn:aws:wafv2:us-east-1:1:global/webacl/w/1-2",
        ];
        // More than `MOST` are not named.
        for some in listed.chunks(25) {
            assert_eq!(all(&[], some), (Value::Null, json!(some)));
        }
        for arn in listed {
            let resource = [found("any", "any", arn, &[])];
            assert_eq!(all(&resource, &[arn]), NONE, "{arn}");
        }
    }

    #[test]
    fn what_is_left_out_by_design_is_not_reported() {
        let resources = [
            found(
                "ecs",
                "task-definition",
                "arn:aws:ecs:r:1:task-definition/web:7",
                &[],
            ),
            found("lambda", "function", "arn:aws:lambda:r:1:function:f", &[]),
            found("logs", "log-group", "arn:aws:logs:r:1:log-group:/a", &[]),
            // The ARN is only a guess until the detail call returns the real one.
            found("eks", "node-group", "arn:aws:eks:r:1:nodegroup/c/n", &[]),
            found("ec2", "vpc", "arn:aws:ec2:r:2:vpc/vpc-1", &["vpc-1"]),
        ];
        let listed = [
            "arn:aws:ecs:r:1:task-definition/web:7",
            "arn:aws:ecs:r:1:task-definition/web:6",
            "arn:aws:ecs:r:1:task-definition/retired:1",
            "arn:aws:secretsmanager:r:1:secret:deleted-AbCdEf",
            "arn:aws:lambda:r:1:function:f:3",
            "arn:aws:lambda:r:1:event-source-mapping:1-2",
            "arn:aws:logs:r:1:log-group:/a:*",
            "arn:aws-us-gov:logs:r:1:log-group:/a",
            "arn:aws:logs:r:1:log-group:/a:log-stream:s",
            "arn:aws:eks:r:1:nodegroup/c/n/1-2",
            "arn:aws:ec2:r:1:vpc/vpc-1",
            "arn:aws:ec2:r:1:security-group-rule/sgr-1",
        ];
        assert_eq!(all(&resources, &listed), NONE);
    }

    /// `/a/b` is not a part of `/a`.
    #[test]
    fn a_longer_name_is_another_resource() {
        let resources = [
            found("logs", "log-group", "arn:aws:logs:r:1:log-group:/a", &[]),
            found("ssm", "parameter", "arn:aws:ssm:r:1:parameter/a", &[]),
        ];
        let listed = [
            "arn:aws:logs:r:1:log-group:/a/b",
            "arn:aws:ssm:r:1:parameter/a/b",
        ];
        assert_eq!(
            all(&resources, &listed),
            (Value::Null, json!(listed.to_vec()))
        );
    }

    #[test]
    fn a_type_whose_call_failed_is_already_a_gap() {
        let listed = ["arn:aws:sqs:r:1:a", "arn:aws:apigateway:r::/vpclinks/v"];
        // Two types share this ARN, so it may be of the one that failed.
        let failed = [("sqs", "queue"), ("apigatewayv2", "vpc-link")];
        assert_eq!(missing(&available_services(), &[], &failed, &listed), NONE);
    }

    #[test]
    fn nothing_is_said_about_services_that_were_left_out() {
        let listed = [
            "arn:aws:sqs:r:1:a",
            "arn:aws:sns:r:1:a",
            "arn:aws:ec2:r:1:vpc-endpoint/v",
            "arn:aws:wafv2:r:1:regional/webacl/w/1",
            "nonsense",
        ];
        let only = missing(&["sqs"], &[], &[], &listed);
        assert_eq!(only, (Value::Null, json!(["arn:aws:sqs:r:1:a"])));
    }

    #[test]
    fn hostile_texts_are_counted_but_not_kept() {
        let key = concat!("AKIA", "ABCDEFGHIJKLMNOP");
        let long = format!("arn:aws:x:r:1:{}/a", "a".repeat(65));
        let queue = format!("arn:aws:sqs:r:1:{key}");
        let word = format!("arn:aws:x:r:1:{key}/a");
        let (not_read, not_found) = all(
            &[],
            &[
                &long,
                &word,
                &queue,
                "arn:aws:x:r:1:a\nb/c",
                "arn:aws:../..:r:1:a/b",
                "arn:aws:x",
                "arn::x:r:1:a/b",
                "",
            ],
        );
        assert_eq!(
            not_read,
            json!({"unknown/a": 1, "unknown/unknown": 3, "x/unknown": 3})
        );
        assert_eq!(not_found, json!(["arn:aws:sqs:r:1:[hidden]"]));
    }

    #[test]
    fn a_long_list_says_how_many_more_there_are() {
        let names: Vec<String> = (0..62)
            .map(|n| format!("arn:aws:sqs:r:1:q{n:02}"))
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (_, not_found) = all(&[], &names);
        let shown = not_found.as_array().unwrap();
        assert_eq!(shown.len(), 51);
        assert_eq!(shown[0], names[0]);
        assert_eq!(shown[50], "and 12 more");
        let (_, not_found) = all(&[], &names[..50]);
        assert_eq!(not_found, json!(names[..50]));
    }

    /// Their ARNs do not say the type, or say it in another way, so the copy has it in words.
    #[test]
    fn the_types_of_what_is_not_found_are_counted() {
        let listed: Vec<String> = [
            "sqs:r:1:lost",
            "sns:r:1:lost",
            "rds:r:1:db:lost",
            "rds:r:1:db:lost2",
            "autoscaling:r:1:autoScalingGroup:u-1:autoScalingGroupName/lost",
        ]
        .map(|arn| format!("arn:aws:{arn}"))
        .into();
        let listed: Vec<&str> = listed.iter().map(String::as_str).collect();
        let meta = meta_of(&available_services(), &[], &[], &listed);
        let types: Value = serde_json::from_str(&meta["not_found_types"]).unwrap();
        assert_eq!(
            types,
            json!({"autoscaling/group": 1, "rds/db-instance": 2, "sns/topic": 1, "sqs/queue": 1})
        );
        assert!(!meta_of(&["sqs"], &[], &[], &[]).contains_key("not_found_types"));
    }

    #[test]
    fn the_arns_that_a_sync_reads_are_written_down() {
        let meta = meta_of(&["sqs", "s3", "lambda"], &[], &[], &[]);
        let shapes: Vec<String> = serde_json::from_str(&meta["arns_read"]).unwrap();
        for shape in [
            "sqs:{region}:{account}:{name}",
            "s3:::{name}",
            "lambda:{region}:{account}:function",
        ] {
            assert!(shapes.iter().any(|one| one == shape), "{shape}: {shapes:?}");
        }
        // In the settings of its function, and of a service that was left out.
        let has = |text: &str| shapes.iter().any(|one| one.contains(text));
        assert!(
            has(":event-source-mapping") && !has(":task-set"),
            "{shapes:?}"
        );
        let refs = ["k", "arn:aws:kms:r:1:alias/a"];
        let key = [found("kms", "key", "arn:aws:kms:r:1:key/k", &refs)];
        assert!(meta_of(&["kms"], &key, &[], &[])["arns_read"].contains(":alias\""));
        assert!(shapes.is_sorted_by(|a, b| a < b), "{shapes:?}");
    }
}
