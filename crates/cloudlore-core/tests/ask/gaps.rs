//! Types that cloudlore does not read, and calls that did not work.

use cloudlore_core::Status;
use serde_json::json;

use crate::common::{Copy, resource};
use crate::helpers::{open, show, sql, used_by};

#[test]
fn every_answer_says_what_is_missing() {
    let copy = Copy::write(
        "ask-gaps",
        vec![resource("sqs", "queue", "a")],
        Status::Denied,
    );
    let name = ["a".to_owned()];
    for text in [
        open(&copy).show(&name).unwrap(),
        open(&copy).used_by(&name).unwrap(),
        open(&copy).find(Some("a")).unwrap(),
        open(&copy).unused(None).unwrap(),
        open(&copy).unused(Some("nothing")).unwrap(),
        open(&copy).sql(None).unwrap(),
        sql(&copy, "SELECT 1").unwrap(),
        sql(
            &copy,
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT i FROM n",
        )
        .unwrap(),
    ] {
        let last = text.lines().last().unwrap();
        assert!(
            last.starts_with("Copied from AWS account 000000000000 at 20"),
            "{text}"
        );
        assert!(
            last.contains("(0 hours ago). INCOMPLETE in us-east-1"),
            "{text}"
        );
        assert!(last.ends_with("ec2:List denied."), "{text}");
    }
}

/// A bucket can be in a region where nobody asked S3. What did not work where it was asked can be
/// about that bucket. For a service that was asked in both regions, each has its own gaps.
#[test]
fn a_gap_of_another_region_counts_if_nobody_asked_in_this_one() {
    let volume = |name: &str, region: &str| {
        let mut one = resource("ec2", "volume", name);
        one.region = region.into();
        one
    };
    let all = vec![volume("here", "us-east-1"), volume("there", "eu-west-1")];
    let copy = Copy::write("ask-gap-region", all, Status::Denied);
    let gap = "Did not work, and may be about this resource: List denied";
    for name in ["here", "there"] {
        let text = show(&copy, name);
        assert!(text.contains(gap), "{name}: {text}");
    }
    let asked = "INSERT INTO coverage (service, region, call, status, reason, count)
        VALUES ('ec2', 'eu-west-1', 'List', 'ok', '', 1)";
    copy.db().execute(asked, []).unwrap();
    assert!(show(&copy, "here").contains(gap));
    let text = show(&copy, "there");
    assert!(!text.contains(gap), "{text}");
}

/// No users and roles in the copy does not mean that nobody has access.
#[test]
fn a_copy_of_few_services_says_so() {
    let copy = Copy::write("ask-few", vec![resource("sqs", "queue", "a")], Status::Ok);
    let text = used_by(&copy, "a");
    assert!(text.contains("Who has access is UNKNOWN"), "{text}");
    assert!(!text.contains("No policy of a role"), "{text}");
    assert!(
        text.contains("worked, but ONLY for ec2, kms, sqs in us-east-1. Other services"),
        "{text}"
    );
    let many = (0..9)
        .map(|n| resource(&format!("s{n}"), "thing", "x"))
        .collect();
    let copy = Copy::write("ask-more", many, Status::Ok);
    let text = open(&copy).find(None).unwrap();
    let last = "Every planned call worked for 11 services in us-east-1. Other regions and services, and \
        types that cloudlore does not read, are unknown.\n";
    assert!(text.ends_with(last), "{text}");
}

/// Without this, a copy of many services looks like one of all.
#[test]
fn services_that_were_left_out_are_named() {
    let many = || {
        let all = (0..9).map(|n| resource(&format!("s{n}"), "thing", "x"));
        all.collect::<Vec<_>>()
    };
    let meta = [("services_not_read", r#"["iam","lambda"]"#)];
    let last = |test, all, status| {
        let copy = Copy::write_with(test, all, status, &meta);
        let text = open(&copy).unused(None).unwrap();
        for file in ["AGENTS.md", "COVERAGE.md"] {
            let page = copy.read(file);
            assert!(
                page.contains("`--only` left out these services: iam, lambda."),
                "{page}"
            );
        }
        text.lines().last().unwrap().to_owned()
    };
    let text = last("ask-left-out", many(), Status::Ok);
    let expected = "worked, but ONLY for 11 services in us-east-1. NOT read: iam, lambda. Other \
        regions, and types that cloudlore does not read, are unknown.";
    assert!(text.ends_with(expected), "{text}");
    let text = last("ask-left-out-gaps", many(), Status::Denied);
    assert!(text.contains("INCOMPLETE"), "{text}");
    assert!(text.ends_with(" denied. NOT read: iam, lambda."), "{text}");
    // Then the list of the others would be long.
    let text = last("ask-left-out-few", Vec::new(), Status::Denied);
    assert!(
        text.ends_with(" denied. ONLY ec2, kms were read."),
        "{text}"
    );
}

#[test]
fn a_gap_and_a_note_are_two_sentences() {
    let meta = [("not_found", r#"["arn:aws:sqs:::x"]"#)];
    let copy = Copy::write_with("ask-sentences", Vec::new(), Status::Denied, &meta);
    let text = open(&copy).find(None).unwrap();
    assert!(text.contains("ec2:List denied. AWS lists 1 more"), "{text}");
}

/// Buckets can be in other regions, but nothing else there was read.
#[test]
fn the_last_line_names_the_region_that_was_read() {
    for (status, expected) in [
        (Status::Ok, "ONLY for ec2, kms, s3 in eu-west-1 and global."),
        (Status::Denied, "INCOMPLETE in eu-west-1 and global, so "),
    ] {
        let meta = [("region", "eu-west-1")];
        let copy = Copy::write_with("ask-region", Vec::new(), status, &meta);
        let row = "INSERT INTO coverage VALUES ('s3', 'global', 'List', NULL, 'ok', '', 0),
            ('s3', 'ap-south-1', 'GetPolicy', NULL, 'ok', '', 0)";
        copy.db().execute(row, []).unwrap();
        let text = open(&copy).find(None).unwrap();
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("ap-south-1"), "{text}");
    }
}

#[test]
fn every_kind_of_gap_counts() {
    for (status, is_gap) in [
        (Status::Denied, true),
        (Status::Failed, true),
        (Status::Partial, true),
        (Status::Blocked, true),
        (Status::NotSet, false),
        (Status::Skipped, false),
        (Status::NotSupported, false),
        (Status::LeftBehind, false),
    ] {
        let copy = Copy::write(&format!("ask-{status}"), Vec::new(), status);
        let text = open(&copy).find(None).unwrap();
        assert_eq!(text.contains("INCOMPLETE"), is_gap, "{status}: {text}");
    }
}

#[test]
fn many_gaps_are_counted() {
    let copy = Copy::write("ask-many-gaps", Vec::new(), Status::Denied);
    for n in 0..12 {
        let row =
            format!("INSERT INTO coverage VALUES ('ec2', 'r', 'Call{n}', NULL, 'failed', '', 0)");
        copy.db().execute(&row, []).unwrap();
    }
    let text = open(&copy).find(None).unwrap();
    assert!(text.contains("ec2:Call7 failed and 3 more.\n"), "{text}");
}

#[test]
fn a_failed_tag_call_is_not_hidden() {
    let copy = Copy::write(
        "ask-no-tags",
        vec![resource("sqs", "queue", "q")],
        Status::Ok,
    );
    let find = || open(&copy).find(None).unwrap();
    assert!(find().contains("Every planned call worked, but ONLY"));
    let row = "INSERT INTO coverage VALUES ('tag', 'r', 'GetResources', NULL, 'skipped', '', 0)";
    copy.db().execute(row, []).unwrap();
    let expected = "worked, except the one that lists everything with tags, so nobody checked what \
                    else there is, but ONLY";
    assert!(find().contains(expected), "{}", find());
}

#[test]
fn a_failed_tag_call_shows_next_to_other_gaps() {
    let copy = Copy::write(
        "ask-no-tags-gaps",
        vec![resource("sqs", "queue", "q")],
        Status::Denied,
    );
    let row = "INSERT INTO coverage VALUES ('tag', 'r', 'GetResources', NULL, 'skipped', '', 0)";
    copy.db().execute(row, []).unwrap();
    let text = open(&copy).find(None).unwrap();
    assert!(text.contains("INCOMPLETE"), "{text}");
    assert!(text.contains("nobody checked what else there is"), "{text}");
}

#[test]
fn every_answer_says_what_aws_lists_and_the_copy_does_not_have() {
    let lost = r#"["arn:aws:sqs:::queue/lost","and 12 more"]"#;
    let copy = Copy::write_with(
        "ask-not-found",
        vec![resource("sqs", "queue", "a")],
        Status::Ok,
        &[("not_found", lost)],
    );
    let expected = "AWS lists 13 more resources that are not in this copy";
    for text in [
        open(&copy).unused(None).unwrap(),
        open(&copy).find(Some("queue")).unwrap(),
        copy.read("AGENTS.md"),
    ] {
        assert!(text.contains(expected), "{text}");
    }
}

const SKIPPED: &str = "INSERT INTO coverage VALUES
    ('ec2', 'r', 'DescribeSnapshots', NULL, 'not_supported', 'Not collected yet. Snapshots are not shown.', 0),
    ('rds', 'r', 'DescribeDBSnapshots', NULL, 'not_supported', 'Not collected yet. Snapshots of databases are not shown.', 0),
    ('ec2', 'r', 'DescribeFastSnapshotRestores', NULL, 'not_supported', 'Not collected yet. x', 0),
    ('ec2', 'r', 'DescribeAvailabilityZones', NULL, 'not_supported', 'Lists what AWS offers.', 0)";

#[test]
fn a_type_that_is_not_read_is_not_called_absent() {
    let types = r#"{"sqs/queue": ["GetQueueAttributes"], "ec2/volume": [], "ec2/vpc": []}"#;
    let all = || vec![resource("ec2", "vpc", "v")];
    let copy = Copy::write_with("ask-types", all(), Status::Ok, &[("types_read", types)]);
    copy.db().execute(SKIPPED, []).unwrap();
    let not_read = "cloudlore does not read ec2:DescribeSnapshots, rds:DescribeDBSnapshots, so \
        this copy does not say whether the account has any.";
    for name in ["snapshot", "Snapshots"] {
        for text in [
            open(&copy).unused(Some(name)).unwrap(),
            open(&copy).find(Some(name)).unwrap(),
            used_by(&copy, name),
            show(&copy, name),
        ] {
            assert!(text.contains(not_read), "{text}");
            assert!(!text.contains("no resources of type"), "{text}");
        }
    }
    let text = used_by(&copy, "arn:aws:ec2:r:1:snapshot/snap-1");
    assert!(
        text.contains("does not read ec2:DescribeSnapshots,"),
        "{text}"
    );
    // Read, and there are none.
    let text = open(&copy).unused(Some("queue")).unwrap();
    assert!(
        text.contains("cloudlore reads sqs/queue, and found none."),
        "{text}"
    );
    let text = open(&copy).unused(Some("thing")).unwrap();
    assert!(
        text.contains("cloudlore reads no type called thing, so this copy does not say whether the account has any."),
        "{text}"
    );
    let text = open(&copy).find(None).unwrap();
    assert!(
        text.contains("Read, but there are none: ec2/volume, sqs/queue\n"),
        "{text}"
    );

    // An earlier version did not write down what it reads.
    let copy = Copy::write("ask-types-old", all(), Status::Ok);
    copy.db().execute(SKIPPED, []).unwrap();
    let text = open(&copy).unused(Some("snapshot")).unwrap();
    assert!(text.contains(not_read), "{text}");
    let text = open(&copy).unused(Some("queue")).unwrap();
    assert!(
        text.contains("This copy does not say whether cloudlore reads this type."),
        "{text}"
    );
    // The service that has the type may be one of those that nobody asked.
    let only = [("types_read", types), ("services_not_read", r#"["sqs"]"#)];
    let copy = Copy::write_with("ask-types-only", all(), Status::Ok, &only);
    let text = open(&copy).unused(Some("topic")).unwrap();
    assert!(
        text.contains("Some services were left out of this copy"),
        "{text}"
    );
    // A name is not a type.
    let text = show(&copy, "orders");
    assert!(!text.contains("reads"), "{text}");
}

/// The list of queues was refused, so "none" would be a guess.
#[test]
fn none_is_not_said_if_a_call_failed() {
    let types = [("types_read", r#"{"ec2/volume": []}"#)];
    let copy = Copy::write_with("ask-types-gap", Vec::new(), Status::Denied, &types);
    let text = open(&copy).unused(Some("volume")).unwrap();
    assert!(
        text.contains("This copy has none of ec2/volume, but some calls to ec2 did not work."),
        "{text}"
    );
    // The call for the stages of one API.
    let types = r#"{"apigateway/stage": ["GetStages"], "apigateway/rest-api": ["GetRestApis"]}"#;
    let copy = Copy::write_with(
        "ask-types-part",
        Vec::new(),
        Status::Ok,
        &[("types_read", types)],
    );
    let row = "INSERT INTO coverage VALUES
        ('apigateway', 'r', 'GetStages', 'x', 'denied', 'AccessDenied', 1)";
    copy.db().execute(row, []).unwrap();
    let text = open(&copy).unused(Some("stage")).unwrap();
    assert!(
        text.contains("none of apigateway/stage, but some calls"),
        "{text}"
    );
    let text = open(&copy).unused(Some("rest-api")).unwrap();
    assert!(
        text.contains("reads apigateway/rest-api, and found none"),
        "{text}"
    );
}

/// Only the calls that find a type, or what it is a part of, can leave some out.
#[test]
fn none_is_only_in_doubt_if_a_call_that_finds_the_type_failed() {
    let types = r#"{"apigateway/stage": ["GetStages"], "ecr/repository":
        ["DescribeRepositories", "ListTagsForResource"]}"#;
    let found_by = r#"{"apigateway/stage": ["apigateway:GetStages", "apigateway:GetRestApis"],
        "ecr/repository": ["ecr:DescribeRepositories"]}"#;
    let meta = [("types_read", types), ("found_by", found_by)];
    let copy = Copy::write_with("ask-found-by", Vec::new(), Status::Ok, &meta);
    let rows = "INSERT INTO coverage VALUES
        ('apigateway', 'r', 'GetRestApis', NULL, 'failed', 'x', 1),
        ('ecr', 'r', 'ListTagsForResource', NULL, 'denied', 'AccessDenied', 1),
        ('sns', 'r', 'ListTagsForResource', NULL, 'denied', 'AccessDenied', 1)";
    copy.db().execute(rows, []).unwrap();
    let text = open(&copy).find(Some("stage")).unwrap();
    assert!(
        text.contains("none of apigateway/stage, but some calls"),
        "{text}"
    );
    let text = open(&copy).find(Some("repository")).unwrap();
    assert!(
        text.contains("reads ecr/repository, and found none"),
        "{text}"
    );
}

#[test]
fn the_gaps_of_a_resource_come_first() {
    let bucket = |name: &str| {
        let mut one = resource("s3", "bucket", name);
        one.config
            .insert("ListBuckets".into(), json!({ "Name": name }));
        one
    };
    let mut block = resource("s3control", "public-access-block", "account");
    block
        .config
        .insert("GetPublicAccessBlock".into(), json!(null));
    let mut open_block = resource("s3control", "public-access-block", "other");
    open_block.region = "eu-west-1".into();
    open_block
        .config
        .insert("GetPublicAccessBlock".into(), json!(null));
    let types = r#"{"s3/bucket": ["GetBucketPolicy", "GetBucketAcl", "GetBucketTagging"],
        "ecs/cluster": ["DescribeClusters"], "ecs/service": ["DescribeServices"]}"#;
    let all = vec![
        bucket("a"),
        bucket("b"),
        block,
        open_block,
        resource("ecs", "cluster", "c"),
        resource("ecs", "service", "s"),
    ];
    let copy = Copy::write_with("ask-own-gaps", all, Status::Ok, &[("types_read", types)]);
    let rows = "INSERT INTO coverage VALUES
        ('s3', 'global', 'GetBucketPolicy', 'arn:aws:s3:::bucket/a', 'denied', 'AccessDenied', 0),
        ('s3', 'global', 'GetBucketAcl', 'arn:aws:s3:::bucket/a', 'partial', 'AWS left something out', 0),
        ('s3', 'global', 'GetBucketTagging', NULL, 'ok', '', 2),
        ('s3', 'global', 'GetBucketPolicy', NULL, 'not_set', '', 1),
        ('ecs', 'us-east-1', 'DescribeServices', NULL, 'denied', 'AccessDenied', 0),
        ('s3control', 'us-east-1', 'GetPublicAccessBlock', NULL, 'denied', 'AccessDenied', 0),
        ('s3control', 'eu-west-1', 'GetPublicAccessBlock', NULL, 'not_set', '', 0)";
    copy.db().execute(rows, []).unwrap();
    for text in [show(&copy, "bucket/a"), used_by(&copy, "bucket/a")] {
        let line = text.lines().nth(2).unwrap();
        assert_eq!(
            line,
            "NOT READ for this resource, so unknown: GetBucketAcl partial (AWS left something \
             out), GetBucketPolicy denied (AccessDenied)"
        );
    }
    let text = show(&copy, "bucket/a");
    assert!(
        text.contains(r#""GetBucketPolicy":"[not read: denied]""#),
        "{text}"
    );
    let text = show(&copy, "bucket/b");
    assert!(
        !text.contains("NOT READ") && !text.contains("[not read"),
        "{text}"
    );
    // Refused for all services of the account, and it says nothing about clusters.
    assert!(show(&copy, "service/s").contains("unknown: DescribeServices denied"));
    assert!(!show(&copy, "cluster/c").contains("NOT READ"));
    let text = show(&copy, "public-access-block/account");
    assert!(
        text.contains(r#"{"GetPublicAccessBlock":"[not read: denied]"}"#),
        "{text}"
    );
    let text = show(&copy, "public-access-block/other");
    assert!(text.contains(r#"{"GetPublicAccessBlock":null}"#), "{text}");
    assert!(!text.contains("NOT READ"), "{text}");
}

/// An earlier version did not write down which call is about which type.
#[test]
fn a_gap_that_may_be_about_a_resource_says_so() {
    let all = vec![
        resource("ecs", "cluster", "c"),
        resource("sqs", "queue", "q"),
    ];
    let copy = Copy::write("ask-maybe-gap", all, Status::Ok);
    let row = "INSERT INTO coverage VALUES
        ('ecs', 'us-east-1', 'DescribeServices', NULL, 'denied', 'AccessDenied', 0)";
    copy.db().execute(row, []).unwrap();
    let text = show(&copy, "cluster/c");
    assert!(
        text.contains("\nDid not work, and may be about this resource: DescribeServices denied"),
        "{text}"
    );
    assert!(!show(&copy, "queue/q").contains("may be about"));
}

#[test]
fn coverage_says_what_is_not_collected_and_where_to_read_it() {
    let copy = Copy::write("ask-coverage", Vec::new(), Status::Ok);
    assert!(!open(&copy).coverage().unwrap().contains("Not collected"));
    copy.db().execute(SKIPPED, []).unwrap();
    // The same call in another region is the same call.
    copy.db()
        .execute(&SKIPPED.replace("'r'", "'r2'"), [])
        .unwrap();
    let text = open(&copy).coverage().unwrap();
    let line = "## Not collected (3)\nCalls that would show more of the account. COVERAGE.md \
        in the copy lists them, with what each would show.\n";
    assert!(text.contains(line), "{text}");
}

#[test]
fn coverage_does_not_hide_the_failed_tag_call() {
    let copy = Copy::write("ask-coverage-tags", Vec::new(), Status::Ok);
    let row =
        "INSERT INTO coverage VALUES ('tag', 'r', 'GetResources', NULL, 'skipped', 'denied', 0)";
    copy.db().execute(row, []).unwrap();
    let text = open(&copy).coverage().unwrap();
    assert!(
        text.contains(
            "Nothing. Every planned call worked, except the one that lists everything with tags"
        ),
        "{text}"
    );
}

/// The first page came, and the second did not.
#[test]
fn a_list_that_was_cut_short_is_not_all() {
    let mut key = resource("kms", "key", "k");
    let aliases = json!([{ "AliasName": "alias/one" }]);
    key.config.insert("ListAliases".into(), aliases);
    key.config
        .insert("ListKeys".into(), json!({ "KeyId": "k" }));
    let types = r#"{"kms/key": ["ListAliases", "ListKeys"]}"#;
    let copy = Copy::write_with("ask-page", vec![key], Status::Ok, &[("types_read", types)]);
    let rows = "INSERT INTO coverage VALUES
        ('kms', 'us-east-1', 'ListAliases', NULL, 'denied', 'AccessDenied', 1),
        ('kms', 'us-east-1', 'ListKeys', NULL, 'denied', 'AccessDenied', 1)";
    copy.db().execute(rows, []).unwrap();
    let text = show(&copy, "key/k");
    // The list that found the key itself has nothing more to say about it.
    let line = "\nNOT READ for this resource, so unknown: ListAliases denied (AccessDenied)\n";
    assert!(text.contains(line), "{text}");
    assert!(text.contains("alias/one"), "{text}");
}
