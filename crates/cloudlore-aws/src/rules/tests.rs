//! Checks the built-in rules of every service.

use std::collections::HashMap;

use super::*;
use crate::{Allowlist, Refused};

/// Calls that leave out the same thing are one reason, so it can only be about one set of types.
#[test]
fn the_same_reason_is_always_about_the_same_types() {
    for files in SERVICES {
        let (service, plan) = (files.service, Plan::parse(files).unwrap());
        let mut known = HashMap::new();
        for one in plan.hides_use() {
            let about = known
                .entry((&one.reason, &one.hides_use))
                .or_insert(&one.about);
            assert_eq!(*about, &one.about, "{service}:{}", one.call);
        }
    }
}

// The parts that serde cannot check, because a misspelled field is just ignored.
const CALL_FIELDS: &[&str] = &[
    "call",
    "http",
    "input",
    "paging",
    "has_more",
    "json",
    "json_body",
    "not_set",
    "other_fields",
];
const SECTIONS: &[&str] = &[
    "name",
    "signing_name",
    "host",
    "global",
    "account_header",
    "protocol",
    "rate",
    "list",
    "join",
    "also",
    "detail",
    "version",
    "limit",
    "skip",
    "no_detail",
];
const FIELDS: [(&str, &[&str]); 3] = [
    ("list", &["find", "for_each", "parent_link", "bind", "off"]),
    (
        "join",
        &[
            "type",
            "items",
            "key",
            "no_key",
            "name",
            "name_prefix",
            "title",
            "batch",
            "same",
            "single",
            "every",
            "left_behind",
            "tags",
            "refs",
            "gaps",
        ],
    ),
    (
        "detail",
        &[
            "type",
            "after",
            "bind",
            "same",
            "arn",
            "title",
            "tags",
            "bulk_tags",
            "refs",
            "save_as",
            "list",
        ],
    ),
];

/// Every call that the plan makes is on the allowlist, approved or not.
fn check_calls(allowlist: &Allowlist, service: &str, plan: &Plan) {
    for (call, _) in plan.calls() {
        let refused = allowlist
            .check(service, &call.name, call.http.as_deref())
            .err();
        let proposed = matches!(refused, None | Some(Refused::NotApproved));
        assert!(proposed, "{service}:{} {refused:?}", call.name);
    }
}

/// Nobody can approve what the plan calls blocked.
fn check_blocked(service: &str, plan: &Plan) {
    for skip in plan.skip.iter().filter(|s| s.reason.starts_with("Blocked")) {
        let entry = format!(
            "[[call]]\nname = \"{service}:{}\"\napproved = true\nreturns = \"x\"",
            skip.call
        );
        let result = Allowlist::for_tests(&entry);
        assert!(result.is_err(), "{service}:{} can be approved", skip.call);
    }
}

fn check_sections(service: &str, table: &toml::Table) {
    for name in table.keys() {
        let ok = SECTIONS.contains(&name.as_str());
        assert!(ok, "unknown section {name} in {service}");
    }
}

/// A rule about calls or resources has to name some that the plan knows.
fn check_names(service: &str, plan: &Plan) {
    for skip in &plan.no_detail {
        let ok = !skip.name_prefix.is_empty() || !skip.arn_prefix.is_empty();
        assert!(ok, "{service} skips every {}", skip.kind);
    }
    let made: Vec<&str> = plan.calls().iter().map(|(c, _)| c.name.as_str()).collect();
    let named = plan.service.rate.iter().flat_map(|rate| &rate.calls);
    for name in named.chain(plan.limit.iter().map(|limit| &limit.call)) {
        assert!(
            made.contains(&name.as_str()),
            "{service} never calls {name}"
        );
    }
}

fn check_fields(service: &str, table: &toml::Table) {
    for (part, fields) in FIELDS {
        let rows = table.get(part).and_then(|rows| rows.as_array());
        for name in rows
            .into_iter()
            .flatten()
            .flat_map(|r| r.as_table().unwrap().keys())
        {
            let ok = CALL_FIELDS.contains(&name.as_str()) || fields.contains(&name.as_str());
            assert!(ok, "unknown field {name} in {service} {part}");
        }
    }
}

#[test]
fn every_built_in_plan_is_valid() {
    let allowlist = Allowlist::built_in().unwrap();
    for files in SERVICES {
        let service = files.service;
        let plan = Plan::parse(files).unwrap();
        assert_eq!(plan.service.name, service);
        check_calls(&allowlist, service, &plan);
        check_blocked(service, &plan);
        let table = files.plan.parse().unwrap();
        check_sections(service, &table);
        check_names(service, &plan);
        check_fields(service, &table);
    }
    assert_eq!(Service::sts().unwrap().name, "sts");
    assert_eq!(Service::tag().unwrap().name, "tag");
    assert!(!available_services().contains(&"s3control"));
    assert_eq!(Plan::load("s3").unwrap().len(), 2);
    assert_eq!(Plan::load("wafv2").unwrap().len(), 2);
}

/// Two plans that name the same quota have to agree on how much it is.
#[test]
fn a_shared_quota_is_the_same_in_every_plan() {
    let mut shared = BTreeMap::new();
    let mut uses = 0;
    for files in SERVICES {
        let plan = Plan::parse(files).unwrap();
        for rate in &plan.service.rate {
            if let Some(name) = rate.shared_as.clone() {
                let known = *shared.entry(name).or_insert(rate.per_second.get());
                assert!((known - rate.per_second.get()).abs() < f64::EPSILON);
                uses += 1;
            }
        }
    }
    assert_eq!((shared.len(), uses), (1, 2));
    for wrong in ["0", "-1", "nan", "inf", "0.0"] {
        let text = format!("calls = [\"A\"]\nper_second = {wrong}");
        assert!(toml::from_str::<Rate>(&text).is_err(), "{wrong}");
    }
}

/// `cloudlore-plan check` cannot know that a mark is missing, so these are written down here.
#[test]
fn what_can_hide_a_use_is_marked() {
    for (call, kinds) in [
        (
            "ec2:DescribeLaunchTemplateVersions",
            "ec2/security-group ec2/subnet ec2/network-interface iam/instance-profile iam/role",
        ),
        ("ec2:DescribeSnapshots", "kms/key"),
        ("ec2:DescribeImages", "kms/key"),
        ("rds:DescribeDBSnapshots", "kms/key"),
        ("rds:DescribeDBClusterSnapshots", "kms/key"),
        ("rds:DescribeDBInstanceAutomatedBackups", "kms/key"),
        ("elasticache:DescribeSnapshots", "kms/key"),
        ("elasticache:DescribeServerlessCacheSnapshots", "kms/key"),
        ("dynamodb:DescribeBackup", "kms/key"),
        ("sns:GetSubscriptionAttributes", "sqs/queue iam/role"),
        ("elbv2:DescribeLoadBalancerAttributes", "s3/bucket"),
        ("elbv2:DescribeListenerCertificates", "acm/certificate"),
        ("cloudfront:GetDistributionConfig", "s3/bucket"),
        (
            "ecs:ListTaskDefinitions",
            "iam/role ecr/repository secretsmanager/secret efs/file-system efs/access-point",
        ),
        ("ecs:ListTaskDefinitionFamilies", "iam/role"),
        (
            "ecs:DescribeTasks",
            "ecs/task-definition iam/role ecs/cluster",
        ),
        ("ecs:ListTasks", "ecs/cluster"),
        ("ecs:DescribeCapacityProviders", "autoscaling/group"),
        (
            "ec2:DescribeFlowLogs",
            "logs/log-group s3/bucket iam/role firehose/delivery-stream",
        ),
        ("rds:DescribeDBProxies", "secretsmanager/secret iam/role"),
        ("rds:DescribeEventSubscriptions", "sns/topic"),
        ("route53:GetQueryLoggingConfig", "logs/log-group"),
        ("s3:GetBucketInventoryConfiguration", "s3/bucket kms/key"),
        (
            "lambda:ListFunctions",
            "iam/role ec2/security-group ecr/repository efs/access-point",
        ),
        (
            "sfn:ListStateMachines",
            "iam/role lambda/function kinesis/stream firehose/delivery-stream",
        ),
        ("events:DescribeConnection", "secretsmanager/secret"),
        ("eks:ListAccessEntries", "iam/role iam/user eks/cluster"),
        (
            "eks:ListClusters",
            "ec2/volume ecr/repository secretsmanager/secret ssm/parameter kms/key \
             elbv2/target-group efs/file-system efs/access-point",
        ),
        ("s3:ListBuckets", "kms/key"),
        (
            "cloudformation:GetTemplate",
            "secretsmanager/secret ssm/parameter",
        ),
        (
            "kinesis:ListChannels",
            "kinesis/stream iam/role kms/key s3/bucket logs/log-group",
        ),
        ("kinesis:ListQueues", "kinesis/stream"),
        (
            "cloudfront:ListRealtimeLogConfigs",
            "kinesis/stream iam/role",
        ),
        (
            "cloudfront:ListDistributionTenants",
            "wafv2/web-acl acm/certificate",
        ),
        (
            "logs:DescribeDestinations",
            "kinesis/stream firehose/delivery-stream",
        ),
        ("logs:DescribeDeliveries", "firehose/delivery-stream"),
        ("wafv2:ListRuleGroups", "wafv2/rule-group"),
        ("cognito-idp:ListGroups", "iam/role"),
        ("cloudwatch:GetDataset", "kms/key"),
        (
            "cloudwatch:ListDashboards",
            "lambda/function logs/log-group",
        ),
        ("wafv2:ListLoggingConfigurations", "logs/log-group"),
    ] {
        let (service, name) = call.split_once(':').unwrap();
        let plan = &Plan::load(service).unwrap()[0];
        let marked: Vec<&str> = plan
            .hides_use()
            .filter(|one| one.call == name)
            .flat_map(|one| &one.hides_use)
            .map(String::as_str)
            .collect();
        for kind in kinds.split(' ') {
            assert!(
                marked.contains(&kind),
                "{call} can use a {kind}: {marked:?}"
            );
        }
    }
}

/// An answer shows few reasons, and these are the likeliest.
#[test]
fn the_likeliest_reasons_are_marked() {
    for call in [
        "ec2:DescribeSnapshots",
        "ec2:DescribeImages",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeVpcPeeringConnections",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBProxies",
        "rds:DescribeEventSubscriptions",
        "s3control:ListAccessPoints",
        "elbv2:DescribeLoadBalancerAttributes",
        "elbv2:DescribeListenerCertificates",
        "cloudfront:GetDistributionConfig",
        "sns:GetSubscriptionAttributes",
        "ecs:DescribeTasks",
        "ecs:DescribeCapacityProviders",
        "elasticache:DescribeSnapshots",
        "dynamodb:ListBackups",
        "events:DescribeConnection",
        "ssm:ListDocuments",
        "cognito-idp:ListGroups",
        "cloudwatch:ListDashboards",
    ] {
        let (service, name) = call.split_once(':').unwrap();
        let plans = Plan::load(if service == "s3control" {
            "s3"
        } else {
            service
        })
        .unwrap();
        let mut all = plans.iter().flat_map(Plan::hides_use);
        assert!(all.any(|one| one.call == name && one.often), "{call}");
    }
    // The first sentence is all that a long answer shows, so it has to say what is not there.
    let plans = available_services()
        .into_iter()
        .flat_map(|service| Plan::load(service).unwrap());
    for plan in plans {
        for one in plan.hides_use() {
            let status = [
                "Not collected yet",
                "Not collected",
                "Never collected",
                "Blocked",
            ];
            let mut sentences = one.reason.split(". ");
            let start = sentences.find(|start| !status.contains(start)).unwrap();
            let says_so = ["not", "n't", "only", "Only"]
                .iter()
                .any(|word| start.contains(word));
            assert!(says_so, "{}:{}: {start}", plan.service.name, one.call);
        }
    }
}

/// Without this, a missing resource would look like one of a type that is not read.
#[test]
fn the_arns_of_every_type_are_known() {
    for service in SERVICES.iter().map(|files| files.service) {
        for find in Plan::load(service).unwrap()[0]
            .list
            .iter()
            .flat_map(|l| &l.find)
        {
            let name = format!("{service}/{}", find.kind);
            assert_eq!(find.shape().is_some(), find.arn.is_some(), "{name}");
            assert!(
                find.shape().is_none_or(|s| s.starts_with("arn:aws:")),
                "{name}"
            );
        }
    }
    for fix in arn_fixes().unwrap() {
        assert!(fix.arn.starts_with("arn:aws:"), "{}", fix.arn);
        assert!(
            fix.kind.is_none_or(|kind| kind.contains('/')),
            "{}",
            fix.arn
        );
    }
}

#[test]
fn broken_or_empty_sensitive_rules_are_an_error() {
    for sensitive in ["", "hide = []", "note = \"x\"", "not toml"] {
        let files = Files {
            sensitive,
            ..SERVICES[0]
        };
        assert!(Plan::parse(&files).is_err(), "{sensitive}");
    }
}

/// `{"a": {"b": secret}}` for `a.b`.
fn nested(path: &str, secret: &str) -> serde_json::Value {
    path.rsplit('.').fold(secret.into(), |inner, step| {
        let name = if step == "*" { "ANY" } else { step };
        serde_json::json!({ name: inner })
    })
}

#[test]
fn every_known_secret_place_is_hidden() {
    let places: toml::Table = include_str!("../../../../testdata/secret-places.toml")
        .parse()
        .unwrap();
    let places = places["places"].as_table().unwrap();
    let mut count = 0;
    for (resource, paths) in places {
        let (service, kind) = resource.split_once('/').unwrap();
        let fields = Plan::load(service)
            .unwrap()
            .iter()
            .flat_map(Plan::sensitive)
            .cloned()
            .collect();
        let hider = cloudlore_core::Hider::new(fields).unwrap();
        for path in paths.as_array().unwrap() {
            let path = path.as_str().unwrap();
            let serde_json::Value::Object(config) = nested(path, "hunter2") else {
                panic!("{path}")
            };
            let raw = cloudlore_core::RawResource {
                account: "111122223333".into(),
                region: "us-east-1".into(),
                service: service.into(),
                kind: kind.into(),
                name: "x".into(),
                arn: None,
                unique_id: None,
                config,
                tags_path: None,
                links: Vec::new(),
                summary: Vec::new(),
            };
            let safe = hider.config(&raw).to_string();
            assert!(!safe.contains("hunter2"), "{resource} {path}");
            assert!(safe.contains(cloudlore_core::HIDDEN), "{resource} {path}");
            count += 1;
        }
    }
    assert!(count >= 130, "only {count} places");
}

/// With another name or place, AWS refuses the signature. The local tests cannot see that.
#[test]
fn requests_are_signed_for_the_right_service() {
    let mut found = Vec::new();
    for name in available_services() {
        for plan in Plan::load(name).unwrap() {
            found.push(plan.service);
        }
    }
    found.push(Service::sts().unwrap());
    found.push(Service::tag().unwrap());
    let mut found: Vec<(String, String, bool)> = found
        .into_iter()
        .map(|service| (service.name, service.signing_name, service.global))
        .collect();
    found.sort();
    // From the service endpoints and action names in AWS's documentation
    let other_names = [
        ("apigatewayv2", "apigateway"),
        ("cloudwatch", "monitoring"),
        ("efs", "elasticfilesystem"),
        ("elbv2", "elasticloadbalancing"),
        ("s3control", "s3"),
        ("sfn", "states"),
        ("tag", "tagging"),
    ];
    let global = ["cloudfront", "iam", "route53", "s3control"];
    assert_eq!(found.len(), 39);
    // WAF has one service for the regions, and one for CloudFront.
    let waf = found.iter().filter(|(name, ..)| name == "wafv2");
    assert!(waf.map(|(.., is_global)| *is_global).eq([false, true]));
    for (name, signing_name, is_global) in found {
        let other = other_names.iter().find(|(ours, _)| *ours == name);
        let wanted = other.map_or(name.as_str(), |(_, other)| other);
        assert_eq!(signing_name, wanted, "{name}");
        if name != "wafv2" {
            assert_eq!(is_global, global.contains(&name.as_str()), "{name}");
        }
    }
}

/// Without these inputs, AWS leaves things out of the answer and does not say so.
#[test]
fn inputs_that_widen_an_answer_are_set() {
    let wanted = [
        (
            "ec2",
            "DescribeInstances",
            "IncludeManagedResources",
            "true",
        ),
        ("ec2", "DescribeVolumes", "IncludeManagedResources", "true"),
        (
            "ec2",
            "DescribeNetworkInterfaces",
            "IncludeManagedResources",
            "true",
        ),
        (
            "ec2",
            "DescribeLaunchTemplates",
            "IncludeManagedResources",
            "true",
        ),
        (
            "ec2",
            "DescribeLaunchTemplateVersions",
            "LaunchTemplateVersion",
            r#"["$Latest","$Default"]"#,
        ),
        ("rds", "DescribeDBClusters", "IncludeShared", "true"),
        ("sqs", "GetQueueAttributes", "AttributeNames", r#"["All"]"#),
        (
            "kms",
            "ListKeys",
            "ResourceOwners",
            r#"["SELF","OTHER_ACCOUNTS_VIA_RAM"]"#,
        ),
        (
            "ecs",
            "DescribeClusters",
            "include",
            r#"["ATTACHMENTS","CONFIGURATIONS","SETTINGS","TAGS"]"#,
        ),
        ("ecs", "DescribeServices", "include", r#"["TAGS"]"#),
        ("ecs", "DescribeTaskDefinition", "include", r#"["TAGS"]"#),
        (
            "autoscaling",
            "DescribeAutoScalingGroups",
            "IncludeInstances",
            "true",
        ),
        (
            "autoscaling",
            "DescribeAutoScalingGroups",
            "IncludeManagedResources",
            "true",
        ),
        ("apigateway", "GetResources", "embed", r#"["methods"]"#),
    ];
    for (service, call, input, value) in wanted {
        let plans = Plan::load(service).unwrap();
        let calls: Vec<&Call> = plans
            .iter()
            .flat_map(Plan::calls)
            .map(|(planned, _)| planned)
            .filter(|planned| planned.name == call)
            .collect();
        assert!(!calls.is_empty(), "{service}:{call}");
        for found in calls {
            let found = found.input.get(input).map(|found| {
                let found: serde_json::Value = serde_json::to_value(found).unwrap();
                found.to_string()
            });
            assert_eq!(found.as_deref(), Some(value), "{service}:{call} {input}");
        }
    }
}
