//! "None" is only said after a look at the resources.

use std::collections::BTreeSet;
use std::fs;

use cloudlore_core::Status;
use serde_json::json;

use crate::common::{Copy, resource};
use crate::helpers::{open, show, used_by};

fn not_read(test: &str, meta: &[(&str, &str)]) -> Copy {
    let all = vec![
        resource("sqs", "queue", "endpoint-jobs"),
        resource("quicksight", "dashboard", "door"),
        resource("ec2", "vpc", "main"),
    ];
    Copy::write_with(test, all, Status::Ok, meta)
}

#[test]
fn what_cloudlore_does_not_read_is_named() {
    let types = r#"{"ec2/vpc-endpoint": 1, "cloudwatch/dashboard": 3, "x\n# y/z": 2, "a/b": 0}"#;
    let gone = r#"["arn:aws:sqs:us-east-1:1:gone"]"#;
    let copy = not_read("ask-not-read", &[("not_read", types), ("not_found", gone)]);
    let find = |text| open(&copy).find(Some(text)).unwrap();
    let endpoint = "This account has 1 of ec2/vpc-endpoint, but cloudlore does not read them.";
    for name in [
        "vpc-endpoint",
        "VPC endpoints",
        "endpoint",
        "ec2/vpc-endpoint",
        "vpc-endpoint/vpce-1",
        "ec2/vpc-endpoint/vpce-1",
        "arn:aws:ec2:us-east-1:1:vpc-endpoint/vpce-1",
    ] {
        for text in [find(name), show(&copy, name), used_by(&copy, name)] {
            assert!(text.starts_with(endpoint), "{name}: {text}");
        }
    }
    let dashboards = "This account has 3 of cloudwatch/dashboard, but";
    for name in [
        "dashboard",
        "Dashboards",
        "cloudwatch",
        "cloudwatch/dashboards",
    ] {
        assert!(find(name).starts_with(dashboards), "{}", find(name));
    }
    // What is there is still shown.
    assert!(find("endpoint").contains("sqs/queue/endpoint-jobs"));
    assert!(find("dashboard").contains("## quicksight/dashboard (1)\ndoor\n"));
    for name in ["vpc", "queue", "point", "end", "b", "nowhere", "/", "s"] {
        assert!(!find(name).contains("This account has"), "{}", find(name));
    }
    let text = show(&copy, "sqs:us-east-1:1:gone");
    let listed = "AWS lists arn:aws:sqs:us-east-1:1:gone, but it is not in this copy.";
    assert!(text.contains(listed), "{text}");
    let last =
        "Also there, but not read: cloudwatch/dashboard 3, ec2/vpc-endpoint 1, `x # y/z` 2\n";
    assert!(text.ends_with(last), "{text}");

    let many: Vec<_> = (10..25).map(|n| format!("\"s/t{n}\": 1")).collect();
    let many = format!("{{{}}}", many.join(","));
    let copy = not_read("ask-not-read-many", &[("not_read", &many)]);
    let text = open(&copy).find(None).unwrap();
    assert!(
        text.ends_with(", s/t19 1 and 5 more, see COVERAGE.md\n"),
        "{text}"
    );
    for (number, bad) in ["", "{", "[]", "null", r#"{"a/b": "x"}"#]
        .iter()
        .enumerate()
    {
        let meta = [("not_read", *bad), ("not_found", *bad)];
        let copy = not_read(&format!("ask-bad-{number}"), &meta);
        let text = show(&copy, "nowhere");
        assert!(text.ends_with(" are unknown.\n"), "{bad}: {text}");
    }
}

#[test]
fn a_type_that_is_not_read_is_recognized_by_its_arn() {
    let copy = Copy::write("ask-arns", vec![resource("sqs", "queue", "q")], Status::Ok);
    let types = r#"INSERT INTO meta VALUES
        ('not_read', '{"elbv2/classic-load-balancer": 1, "wafv2/managed-rule-set": 2}')"#;
    copy.db().execute(types, []).unwrap();
    for (arn, answer) in [
        (
            "arn:aws:elasticloadbalancing:r:1:loadbalancer/old",
            "1 of elbv2/",
        ),
        (
            "arn:aws:wafv2:r:1:regional/managedruleset/w/1",
            "2 of wafv2/managed-rule-set",
        ),
    ] {
        let text = open(&copy).show(&[arn.to_owned()]).unwrap();
        assert!(text.contains(answer), "{text}");
    }
    let text = open(&copy)
        .show(&["arn:aws:sqs:r:1:old".to_owned()])
        .unwrap();
    assert!(!text.contains("This account has"), "{text}");
    let text = open(&copy).unused(Some("managed rule set")).unwrap();
    assert!(
        text.contains("This account has 2 of wafv2/managed-rule-set"),
        "{text}"
    );
}

#[test]
fn an_arn_is_only_taken_for_its_own_type() {
    let copy = Copy::write(
        "ask-arn-types",
        vec![resource("sqs", "queue", "q")],
        Status::Ok,
    );
    let types = r#"INSERT INTO meta VALUES ('not_read', '{"elbv2/classic-load-balancer": 1,
        "rds/cluster-snapshot": 2, "rds/pg": 3, "apigateway/private-domain-name": 4}')"#;
    copy.db().execute(types, []).unwrap();
    for (arn, answer) in [
        (
            "arn:aws:elasticloadbalancing:r:1:loadbalancer/app/gone/1",
            None,
        ),
        (
            "arn:aws:elasticloadbalancing:r:1:loadbalancer/old",
            Some("1 of elbv2/"),
        ),
        ("arn:aws:rds:r:1:snapshot:s", None),
        ("arn:aws:rds:r:1:snapshot:pg", None),
        ("arn:aws:rds:r:1:cluster-snapshot:s", Some("2 of rds/")),
        ("arn:aws:rds:r:1:pg:mine", Some("3 of rds/pg")),
        (
            "arn:aws:apigateway:r:1:/domainnames/a.example.com+abc",
            Some("4 of apigateway/"),
        ),
        ("arn:aws:apigateway:r::/domainnames/a.example.com", None),
    ] {
        let text = open(&copy).show(&[arn.to_owned()]).unwrap();
        let has = answer.map_or(!text.contains("This account has"), |part| {
            text.contains(part)
        });
        assert!(has, "{arn}: {text}");
    }
}

const READ_TYPES: &str = r#"{"sqs/queue": ["List"], "rds/db-instance": ["List"],
    "rds/db-cluster": ["ListClusters"], "ec2/security-group": ["DescribeSecurityGroups"],
    "ec2/volume": ["DescribeVolumes"], "iam/policy": ["ListPolicies"],
    "ecr/pull-through-cache-rule": ["DescribePullThroughCacheRules"]}"#;

fn with_types(test: &str, status: Status, more: &[(&str, &str)]) -> Copy {
    let rule = resource("ecr", "pull-through-cache-rule", "docker");
    let all = vec![
        resource("sqs", "queue", "orders"),
        resource("sqs", "queue", "jobs"),
        resource("rds", "db-instance", "main"),
        resource("ec2", "security-group", "web"),
        resource("iam", "policy", "send"),
        rule,
    ];
    let mut meta = vec![("types_read", READ_TYPES), ("region", "us-east-1")];
    meta.extend(more);
    let copy = Copy::write_with(test, all, status, &meta);
    let row =
        "INSERT INTO coverage VALUES ('ec2', 'us-east-1', 'DescribeStaleSecurityGroups', NULL,
        'not_supported', 'Not collected yet. x', 0)";
    copy.db().execute(row, []).unwrap();
    copy
}

#[test]
fn a_type_with_resources_is_never_called_empty() {
    let copy = with_types("ask-has", Status::Ok, &[]);
    // A name only says that this name is not here.
    for name in [
        "queue/typo",
        "sqs/queue/typo",
        "arn:aws:sqs:us-east-1:000000000000:queue/typo",
        "volume/vol-1",
    ] {
        for text in [
            show(&copy, name),
            used_by(&copy, name),
            open(&copy).find(Some(name)).unwrap(),
        ] {
            assert!(!text.contains("none"), "{name}: {text}");
            assert!(
                text.contains(&format!("Nothing in this copy is called {name}.")),
                "{text}"
            );
        }
    }
    // A type says how many there are.
    for (name, kind, count) in [
        (
            "ecr/pull-through-cache-rule",
            "ecr/pull-through-cache-rule",
            1,
        ),
        ("queue", "sqs/queue", 2),
        ("sqs/queues", "sqs/queue", 2),
        ("security_group", "ec2/security-group", 1),
    ] {
        for text in [show(&copy, name), used_by(&copy, name)] {
            let has =
                format!("This copy has {kind} {count}. `cloudlore find` with a type lists them.");
            assert!(text.contains(&has), "{name}: {text}");
            assert!(!text.contains("none"), "{name}: {text}");
            assert!(!text.contains("does not read ec2:"), "{name}: {text}");
        }
    }
    // The same for a word that fits more than one type.
    let text = open(&copy).unused(Some("db")).unwrap();
    assert!(
        text.starts_with(
            "No type is called db. This copy has rds/db-instance 1. `cloudlore find` with a type \
             lists them.\ncloudlore reads rds/db-cluster, and found none.\n"
        ),
        "{text}"
    );
    let text = open(&copy).unused(Some("queue/typo")).unwrap();
    assert!(
        text.starts_with("No type is called queue/typo. This copy has sqs/queue 2."),
        "{text}"
    );
    // This one is right.
    for name in ["volume", "ec2/volumes"] {
        let text = used_by(&copy, name);
        assert!(
            text.contains(
                "cloudlore reads ec2/volume, and found none.\n\
                 COVERAGE.md says what its calls leave out.\n"
            ),
            "{text}"
        );
    }
}

#[test]
fn a_type_can_be_written_with_spaces_and_as_a_plural() {
    let copy = with_types("ask-spelling", Status::Ok, &[]);
    for name in [
        "security_group",
        "security group",
        "Security Groups",
        "ec2/security_group",
        " security-groups ",
    ] {
        let text = open(&copy).unused(Some(name)).unwrap();
        assert!(
            text.contains("Nothing in this copy uses these:\n- ec2/security-group: web\n"),
            "{name}: {text}"
        );
        assert!(!text.contains("iam/policy"), "{name}: {text}");
        let text = open(&copy).find(Some(name)).unwrap();
        assert!(
            text.starts_with("## ec2/security-group (1)\nweb\n"),
            "{name}: {text}"
        );
    }
    let text = open(&copy).find(Some("policies")).unwrap();
    assert!(text.starts_with("## iam/policy (1)\nsend\n"), "{text}");
    // A whole service still works.
    let text = open(&copy).unused(Some("SQS")).unwrap();
    assert!(text.contains("- sqs/queue: jobs, orders\n"), "{text}");
}

#[test]
fn a_gap_only_makes_a_name_unsure() {
    let copy = with_types("ask-has-gap", Status::Denied, &[]);
    let text = used_by(&copy, "queue/typo");
    assert!(
        text.starts_with(
            "Some calls to sqs did not work, so it can exist without being here.\n\
             Nothing in this copy is called queue/typo.\n"
        ),
        "{text}"
    );
    for name in ["queue", "queue/typo"] {
        for text in [show(&copy, name), open(&copy).unused(Some(name)).unwrap()] {
            assert!(!text.contains("none of sqs/queue"), "{text}");
        }
    }
}

#[test]
fn an_arn_from_elsewhere_is_named_so() {
    let account = [("account", "111111111111")];
    let copy = with_types("ask-elsewhere", Status::Ok, &account);
    let find = |name| open(&copy).find(Some(name)).unwrap();
    let account = "This ARN is of account 999999999999, and this copy is of account 111111111111, \
                   so cloudlore did not look for it.\n";
    let region = "This ARN is of region eu-west-1, and this copy only has us-east-1, so \
                  cloudlore did not look for it.\n";
    for (name, expected) in [
        ("arn:aws:ec2:eu-west-1:999999999999:instance/i-1", account),
        ("arn:aws:iam::999999999999:role/x", account),
        ("arn:aws:sqs:eu-west-1:111111111111:orders", region),
        ("arn:aws:ec2:eu-west-1:111111111111:volume/vol-1", region),
    ] {
        for text in [show(&copy, name), used_by(&copy, name), find(name)] {
            assert!(text.starts_with(expected), "{name}: {text}");
            assert!(!text.contains("none"), "{name}: {text}");
        }
    }
    for name in [
        "arn:aws:iam::aws:policy/X",
        "arn:aws:s3:::other",
        "arn:aws:sqs:us-east-1:111111111111:other",
    ] {
        let text = show(&copy, name);
        assert!(!text.contains("This ARN is of"), "{name}: {text}");
    }
}

/// AWS lists a queue that the copy lacks, so there is at least one.
#[test]
fn what_aws_lists_is_not_called_none() {
    let types = r#"{"ec2/volume": ["DescribeVolumes"], "ec2/vpc": ["DescribeVpcs"]}"#;
    let listed = r#"["arn:aws:ec2:us-east-1:000000000000:volume/vol-1"]"#;
    let meta = [("types_read", types), ("not_found", listed)];
    let copy = Copy::write_with("ask-listed", Vec::new(), Status::Ok, &meta);
    let expected = "This copy has none of ec2/volume, but AWS lists some. They may be deleted \
                    recently, or cloudlore missed them.\n";
    for text in [
        used_by(&copy, "volume"),
        open(&copy).unused(Some("volume")).unwrap(),
    ] {
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("found none"), "{text}");
    }
    let text = open(&copy).find(None).unwrap();
    assert!(
        text.contains("Read, but there are none: ec2/vpc\n"),
        "{text}"
    );
    assert!(
        text.contains("None found, but AWS lists some: ec2/volume\n"),
        "{text}"
    );
}

/// ARNs of queues, topics and databases do not say what they are, or say it in another way.
#[test]
fn a_type_that_aws_lists_is_not_called_none_whatever_its_arn_looks_like() {
    let kinds = ["sqs/queue", "rds/db-instance", "autoscaling/group"];
    let types: serde_json::Map<_, _> = kinds
        .map(|kind| (kind.to_owned(), json!([])))
        .into_iter()
        .collect();
    let types = json!(types).to_string();
    let listed = r#"{"sqs/queue": 1, "rds/db-instance": 2, "autoscaling/group": 1}"#;
    let meta = [
        ("types_read", types.as_str()),
        (
            "not_found",
            r#"["arn:aws:sqs:us-east-1:000000000000:lost"]"#,
        ),
        ("not_found_types", listed),
    ];
    let copy = Copy::write_with("ask-listed-types", Vec::new(), Status::Ok, &meta);
    for kind in kinds {
        let text = open(&copy).unused(Some(kind)).unwrap();
        let expected = format!("This copy has none of {kind}, but AWS lists some.");
        assert!(text.contains(&expected), "{text}");
        assert!(!text.contains("found none"), "{text}");
        assert!(!text.contains("Read, but there are none"), "{text}");
    }
}

#[test]
fn an_arn_of_something_that_is_not_read_says_so() {
    let shapes = r#"["s3:::{name}", "lambda:{region}:{account}:function",
        "sqs:{region}:{account}:{name}", "apigateway:{region}::restapis"]"#;
    let copy = Copy::write_with(
        "ask-arns-not-read",
        Vec::new(),
        Status::Ok,
        &[("arns_read", shapes)],
    );
    for (arn, what) in [
        (
            "arn:aws:codebuild:us-east-1:000000000000:project/x",
            "cloudlore read nothing of codebuild",
        ),
        (
            "arn:aws:s3:us-east-1:000000000000:accesspoint/foo",
            "s3/accesspoint is not a type that cloudlore read",
        ),
        (
            "arn:aws:lambda:us-east-1:000000000000:layer:x:1",
            "lambda/layer is not a type that cloudlore read",
        ),
        (
            "arn:aws:lambda:us-east-1:000000000000:x",
            "What this ARN names is not a type that cloudlore read",
        ),
    ] {
        for text in [used_by(&copy, arn), open(&copy).find(Some(arn)).unwrap()] {
            let expected = format!("{what} for this copy, so it says nothing about this one.\n");
            assert!(text.starts_with(&expected), "{text}");
        }
    }
    for arn in [
        "arn:aws:s3:::gone",
        "arn:aws:lambda:us-east-1:000000000000:function:x:1",
        "arn:aws:sqs:us-east-1:000000000000:gone",
        "arn:aws:apigateway:us-east-1::/restapis/x",
        "codebuild",
    ] {
        let text = used_by(&copy, arn);
        assert!(!text.contains("cloudlore read"), "{text}");
    }
    // An earlier version did not write what it reads.
    let old = Copy::write("ask-arns-old", Vec::new(), Status::Ok);
    let text = used_by(&old, "arn:aws:codebuild:us-east-1:000000000000:project/x");
    assert!(!text.contains("cloudlore read"), "{text}");
}

#[test]
fn a_type_can_be_written_as_aws_does() {
    let all = vec![
        resource("eks", "cluster", "c"),
        resource("sqs", "queue", "q"),
        resource("rds", "db-instance", "d"),
        resource("autoscaling", "group", "g"),
        resource("elbv2", "load-balancer", "l"),
        resource("sfn", "state-machine", "s"),
        resource("ecs", "cluster", "other"),
    ];
    let copy = Copy::write("ask-aws-types", all, Status::Ok);
    for (written, kind) in [
        ("eks clusters", "eks/cluster"),
        ("AWS::SQS::Queue", "sqs/queue"),
        ("AWS::RDS::DBInstance", "rds/db-instance"),
        ("sqs-queue", "sqs/queue"),
        ("auto-scaling-group", "autoscaling/group"),
        (
            "AWS::ElasticLoadBalancingV2::LoadBalancer",
            "elbv2/load-balancer",
        ),
        ("AWS::StepFunctions::StateMachine", "sfn/state-machine"),
    ] {
        let text = open(&copy).find(Some(written)).unwrap();
        assert!(
            text.starts_with(&format!("## {kind} (1)\n")),
            "{written}: {text}"
        );
        assert!(!text.contains("ecs/cluster"), "{written}: {text}");
        let text = open(&copy).unused(Some(written)).unwrap();
        assert!(!text.contains("no type called"), "{written}: {text}");
    }
}

/// Every type of CloudFormation that leads to something cloudlore reads, and a few short names.
#[test]
fn every_type_of_a_stack_has_its_name_here() {
    let links = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/links.toml");
    let links = fs::read_to_string(links).unwrap();
    let mut names: Vec<(String, String)> = links
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("[ResourceType=")?;
            let (written, rest) = rest.split_once(']')?;
            let (_, kind) = rest.split_once("\"contains -> ")?;
            Some((written.to_owned(), kind.split(' ').next()?.to_owned()))
        })
        .collect();
    assert!(names.len() > 80, "{names:?}");
    for (written, kind) in [
        ("eip", "ec2/address"),
        ("EIPs", "ec2/address"),
        ("sg", "ec2/security-group"),
    ] {
        names.push((written.to_owned(), kind.to_owned()));
    }
    let kinds: BTreeSet<&str> = names.iter().map(|(_, kind)| kind.as_str()).collect();
    let acl = resource("wafv2", "web-acl", "one");
    let all = kinds.iter().map(|kind| {
        let (service, name) = kind.split_once('/').unwrap();
        resource(service, name, "one")
    });
    let copy = Copy::write("ask-stack-types", all.chain([acl]).collect(), Status::Ok);
    let mut wrong = Vec::new();
    for (written, kind) in &names {
        let found = open(&copy).find(Some(written)).unwrap();
        let unused = open(&copy).unused(Some(written)).unwrap();
        if !found.starts_with(&format!("## {kind} (1)\n")) || unused.contains("no type called") {
            wrong.push(format!("{written} {kind}: {unused}"));
        }
    }
    // A whole service.
    let text = open(&copy).unused(Some("WAF")).unwrap();
    assert!(text.contains("- wafv2/web-acl: one\n"), "{text}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Skipped calls such as `GetUser` would add a detail. They do not say that users are not read.
#[test]
fn no_type_that_is_read_is_called_not_read() {
    let plans = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/plan");
    let mut types = serde_json::Map::new();
    let mut skipped = Vec::new();
    for file in fs::read_dir(plans).unwrap() {
        let path = file.unwrap().path();
        let service = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let plan: toml::Table = fs::read_to_string(&path).unwrap().parse().unwrap();
        let all = |table: &toml::Table, key: &str| -> Vec<toml::Table> {
            let found = table.get(key).and_then(|all| all.as_array()).cloned();
            let found = found.unwrap_or_default().into_iter();
            found.map(|one| one.as_table().unwrap().clone()).collect()
        };
        for find in all(&plan, "list").iter().flat_map(|list| all(list, "find")) {
            let kind = find["type"].as_str().unwrap();
            types.insert(format!("{service}/{kind}"), json!(["List"]));
        }
        for skip in all(&plan, "skip") {
            let text = |key: &str| skip[key].as_str().unwrap().to_owned();
            skipped.push((service.clone(), text("call"), text("reason")));
        }
    }
    assert!(types.len() > 50 && skipped.len() > 500, "{}", skipped.len());
    let meta = json!(types).to_string();
    let copy = Copy::write_with(
        "ask-all-types",
        Vec::new(),
        Status::Ok,
        &[("types_read", &meta)],
    );
    let db = copy.db();
    let insert = "INSERT INTO coverage VALUES (?1, 'r', ?2, NULL, 'not_supported', ?3, 0)";
    for (service, call, reason) in &skipped {
        db.execute(insert, [service, call, reason]).unwrap();
    }
    let answers = open(&copy);
    let mut wrong = Vec::new();
    for kind in types.keys() {
        let text = answers.unused(Some(kind)).unwrap();
        assert!(
            text.contains(&format!("cloudlore reads {kind}, and found none.")),
            "{text}"
        );
        let gone = answers.used_by(&[format!("{kind}/gone")]).unwrap();
        for text in [text, gone] {
            let bad = |line: &&str| line.starts_with("cloudlore does not read");
            wrong.extend(text.lines().find(bad).map(str::to_owned));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // These are not read.
    let text = answers.unused(Some("snapshot")).unwrap();
    let line = text.lines().next().unwrap();
    assert!(
        line.starts_with("cloudlore does not read ") && line.contains(" ec2:DescribeSnapshots,"),
        "{text}"
    );
}
