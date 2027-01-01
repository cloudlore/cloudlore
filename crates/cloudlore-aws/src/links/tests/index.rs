//! What a name, an ID or an ARN leads to.

use super::*;
use crate::links::arn::behind_api_gateway;

/// The same stack in two regions. Names that both have must neither get lost nor cross over.
#[test]
fn a_name_means_the_one_in_the_same_region() {
    let place = |region: &str, name: &str, refs: &[&str]| {
        let mut found = queue(name, json!({}), refs);
        found.resource.region = region.into();
        found.resource.arn = Some(format!("arn:aws:sqs:{region}:1:{name}"));
        found
    };
    let all = [
        place("us-east-1", "jobs", &["alias/shop"]),
        place("eu-west-1", "jobs", &["alias/shop"]),
        place("eu-west-1", "only-there", &["vpc-1", "alias/aws/sqs"]),
        place("global", "role", &[]),
    ];
    let index = Index::new(&all);
    let id = |region: &str, name: &str| format!("arn:aws:sqs:{region}:1:{name}");
    for region in ["us-east-1", "eu-west-1"] {
        let near = near(&index, region);
        assert_eq!(near.named("sqs", "queue", "jobs"), [id(region, "jobs")]);
        assert_eq!(near.exact("alias/shop"), Some(id(region, "jobs").as_str()));
        assert_eq!(near.named("sqs", "queue", "role"), [id("global", "role")]);
        // An ID is only given once, so it counts from anywhere. So does a whole ARN.
        let there = id("eu-west-1", "only-there");
        assert_eq!(near.exact("vpc-1"), Some(there.as_str()));
        assert_eq!(near.resolve(&there, true), [there.as_str()]);
    }
    let from_us = near(&index, "us-east-1").named("sqs", "queue", "only-there");
    assert!(from_us.is_empty(), "a name from another region is a guess");
    assert_eq!(near(&index, "us-east-1").exact("alias/aws/sqs"), None);
    let in_settings = near(&index, "us-east-1").named_in_settings("alias/aws/sqs", "KEY");
    assert!(in_settings.is_empty());
    assert!(near(&index, "eu-west-1").exact("alias/aws/sqs").is_some());
    // From a third region, or from what has none, nobody knows which one is meant.
    for region in ["ap-south-1", "global"] {
        assert!(
            near(&index, region)
                .named("sqs", "queue", "jobs")
                .is_empty()
        );
        assert_eq!(near(&index, region).exact("alias/shop"), None);
    }
}

#[test]
fn a_name_can_belong_to_another_service() {
    let all = [
        queue("own", json!({}), &[]),
        queue("jobs", json!({}), &[]),
        queue("twice", json!({}), &[]),
        queue("other", json!({}), &[]),
    ];
    let mut all = all;
    all[3].resource.name = "twice".into();
    let index = Index::new(&all);
    let index = near(&index, "us-east-1");
    assert_eq!(index.named("ecs", "sqs/queue", "jobs"), [arn("jobs")]);
    assert!(index.named("ecs", "queue", "jobs").is_empty());
    // Nobody can say which one is meant.
    assert!(index.named("sqs", "queue", "twice").is_empty());
}

#[test]
fn wildcards_and_things_inside_a_resource_are_resolved() {
    let others: &[(&str, &[&str])] = &[("jobs", &[]), ("jobs-dlq", &[]), ("audit", &[])];
    for (text, names) in [
        ("arn:aws:sqs:*:*:jobs*", vec!["jobs", "jobs-dlq"]),
        (
            "arn:aws:sqs:us-east-1:000000000000:jobs-???",
            vec!["jobs-dlq"],
        ),
        (
            "arn:aws:sqs:us-east-1:000000000000:jobs/part/*",
            vec!["jobs"],
        ),
        ("arn:aws:sqs:us-east-1:000000000000:jobs:live", vec!["jobs"]),
    ] {
        let expected: Vec<String> = names.into_iter().map(arn).collect();
        assert_eq!(mentioned(text, others), expected, "{text}");
    }
    // No resource matches, so the reader sees the original.
    assert_eq!(
        mentioned("arn:aws:sqs:*:*:x*", others),
        ["arn:aws:sqs:*:*:x*"]
    );
}

/// Its name can have slashes too, and IAM does not take `/ecs/app/*` for something in `/ecs/app`.
#[test]
fn a_path_below_a_log_group_is_not_inside_it() {
    let arn_of = |name: &str| format!("arn:aws:logs:us-east-1:1:log-group:{name}");
    for (names, groups, expected) in [
        ("/ecs/app/*", vec!["/ecs/app"], "/ecs/app/*"),
        ("/ecs/app/x:*", vec!["/ecs/app"], "/ecs/app/x:*"),
        ("/ecs/app/*", vec!["/ecs/app", "/ecs/app/x"], "/ecs/app/x"),
        ("/ecs/app:*", vec!["/ecs/app"], "/ecs/app"),
        ("/ecs/app:log-stream:a/b", vec!["/ecs/app"], "/ecs/app"),
    ] {
        let group = |name: &str| {
            let mut one = queue(name, json!({}), &[]);
            one.resource.arn = Some(arn_of(name));
            one
        };
        let mut all = vec![queue("own", json!({ "Get": arn_of(names) }), &[])];
        all.extend(groups.into_iter().map(group));
        let found: Vec<String> = links(all).into_iter().map(|(_, to, _)| to).collect();
        assert_eq!(found, [arn_of(expected)], "{names}");
    }
}

/// The stages are in the copy too, so the pattern fits them. It is about the API all the same.
#[test]
fn a_path_below_an_api_is_about_the_api_and_its_stages() {
    let arn_of = |rest: &str| format!("arn:aws:apigateway:us-east-1::/{rest}");
    for (text, stages, expected) in [
        // Without a stage, nothing fits. The answers find the API in the pattern.
        ("restapis/abc/*", vec![], vec!["restapis/abc/*"]),
        (
            "restapis/abc/*",
            vec!["prod"],
            vec!["restapis/abc", "restapis/abc/stages/prod"],
        ),
        (
            "restapis/*/*",
            vec!["prod"],
            vec!["restapis/abc", "restapis/abc/stages/prod", "restapis/xyz"],
        ),
        (
            "restapis/abc/resources/*",
            vec!["prod"],
            vec!["restapis/abc/resources/*"],
        ),
        // Only the stages.
        (
            "restapis/abc/stages/*",
            vec!["prod"],
            vec!["restapis/abc/stages/prod"],
        ),
        // Only the stages called like this, and not the other ones of the API.
        (
            "restapis/*/s*/prod",
            vec!["dev", "prod"],
            vec!["restapis/abc", "restapis/abc/stages/prod", "restapis/xyz"],
        ),
    ] {
        let found = |rest: &str| {
            let mut one = queue(rest, json!({}), &[]);
            one.resource.arn = Some(arn_of(rest));
            // The plan does not give parts to an API, because a stage has its own ARN.
            one.has_parts = false;
            one
        };
        let mut all = vec![queue("own", json!({ "Get": arn_of(text) }), &[])];
        all.extend([found("restapis/abc"), found("restapis/xyz")]);
        all.extend(
            stages
                .iter()
                .map(|stage| found(&format!("restapis/abc/stages/{stage}"))),
        );
        let mut found: Vec<String> = links(all).into_iter().map(|(_, to, _)| to).collect();
        found.sort();
        let expected: Vec<String> = expected.into_iter().map(arn_of).collect();
        assert_eq!(found, expected, "{text} {stages:?}");
    }
}

#[test]
fn a_wildcard_can_end_inside_a_resource() {
    let others: &[(&str, &[&str])] = &[("jobs", &[]), ("audit", &[])];
    assert_eq!(mentioned("arn:aws:sqs:*:*:jo*:*", others), [arn("jobs")]);
    // What is left after cutting is not a name, so this must not match everything.
    let other = "arn:aws:sqs:*:*:other:x";
    assert_eq!(mentioned(other, others), [other]);
}

#[test]
fn nothing_is_inside_a_resource_without_parts() {
    let text = format!("{}/x", arn("jobs"));
    let mut other = queue("jobs", json!({}), &[]);
    other.has_parts = false;
    let own = queue("own", json!({"Get": text}), &[]);
    let expected = ("mentions".into(), text, "Get".into());
    assert_eq!(links(vec![own, other]), [expected]);
}

#[test]
fn a_wildcard_with_many_matches_stays_one_link() {
    for (count, expected) in [(50, 50), (51, 1)] {
        let mut all = vec![queue("own", json!({"Get": arn("q*")}), &[])];
        all.extend((0..count).map(|n| queue(&format!("q{n}"), json!({}), &[])));
        assert_eq!(links(all).len(), expected);
    }
}

#[test]
fn an_address_of_two_resources_leads_to_neither() {
    let others: &[(&str, &[&str])] = &[("a", &["db.x"]), ("b", &["db.x", "b.x"])];
    assert!(mentioned("host=db.x", others).is_empty());
    assert_eq!(mentioned("host=b.x", others), [arn("b")]);
}

#[test]
fn a_comma_can_be_part_of_a_name() {
    let others: &[(&str, &[&str])] = &[("a", &[]), ("a,b", &[]), ("b", &[])];
    let config = json!({"Get": {"Allow": {"Resource": [arn("a,b")]}}});
    assert_eq!(targets(config, others), [arn("a,b")]);
    for (text, wanted) in [
        (format!("use {} now", arn("a,b")), vec![arn("a,b")]),
        (
            format!("{},{}", arn("a"), arn("b")),
            vec![arn("a"), arn("b")],
        ),
        (format!("{},x", arn("a,b")), vec![arn("a,b")]),
        (format!("{}, b", arn("a")), vec![arn("a")]),
        (format!("see {}.", arn("a,b")), vec![arn("a,b")]),
        (format!("<{}>", arn("a,b")), vec![arn("a,b")]),
        (format!("{}/k", arn("a,b")), vec![arn("a,b")]),
        // Settings after an ARN are far more common than a comma in a name.
        (format!("{},retries=3", arn("a")), vec![arn("a")]),
    ] {
        assert_eq!(mentioned(&text, others), wanted, "{text}");
    }
}

#[test]
fn other_ways_to_write_an_arn() {
    assert_eq!(
        behind_api_gateway("arn:aws:apigateway:us-east-1:sqs:path/000000000000/jobs"),
        Some("arn:aws:sqs:us-east-1:000000000000:jobs".into())
    );
    assert_eq!(
        behind_api_gateway("arn:aws:apigateway:us-east-1:s3:path/files/{key}"),
        Some("arn:aws:s3:::files".into())
    );
    for other in [
        "arn:aws:apigateway:us-east-1:sqs:action/SendMessage",
        "arn:aws:sqs:us-east-1:000000000000:path/a/b",
        "arn:aws:apigateway",
    ] {
        assert_eq!(behind_api_gateway(other), None);
    }

    let mut secret = queue("own", json!({}), &[]);
    let id = "arn:aws:secretsmanager:us-east-1:000000000000:secret:prod/db-AbCdEf";
    secret.resource.arn = Some(id.into());
    let index = Index::new(&[secret, queue("api", json!({}), &["a1b2"])]);
    let index = near(&index, "us-east-1");
    for (text, wanted) in [
        (
            "arn:aws:secretsmanager:us-east-1:000000000000:secret:prod/db",
            id,
        ),
        (
            "arn:aws:execute-api:us-east-1:000000000000:a1b2/prod/GET/x",
            &arn("api"),
        ),
    ] {
        assert_eq!(index.resolve(text, false), [wanted]);
    }
    // In a policy, it gives no right to the secret. IAM wants the rest or a wildcard.
    let without = "arn:aws:secretsmanager:us-east-1:000000000000:secret:prod/db";
    assert!(index.resolve(without, true).is_empty());
    for end in ["-??????", "-*", "*"] {
        assert_eq!(index.resolve(&format!("{without}{end}"), true), [id]);
    }
    // Another API, with a path that happens to have the ID of this one.
    let other = "arn:aws:execute-api:us-east-1:000000000000:zzzz/prod/GET/a1b2";
    assert!(index.resolve(other, true).is_empty());
    for (text, part) in [
        ("execute-api:x:0:a1b2/prod/GET/x", Some("/prod/GET/x")),
        ("execute-api:x:0:a1b2/*/*", None),
        ("execute-api:x:0:a1b2", None),
        ("rds-db:x:0:dbuser:a1b2/reader", Some("/reader")),
        ("rds-db:x:0:dbuser:a1b2/*", None),
    ] {
        let text = format!("arn:aws:{text}");
        assert_eq!(index.resolve(&text, true), [arn("api")], "{text}");
        assert_eq!(part_of(&text, &arn("api")), part, "{text}");
    }
}

/// Of a type whose names can have nearly any character, such as alarms.
fn alarm(name: &str, config: Value) -> Found {
    let mut alarm = queue(name, config, &[]);
    alarm.resource.arn = Some(alarm_arn(name));
    alarm.has_parts = false;
    alarm
}

fn alarm_arn(name: &str) -> String {
    format!("arn:aws:cloudwatch:us-east-1:000000000000:alarm:{name}")
}

#[test]
fn a_space_in_a_name_does_not_lead_to_a_shorter_one() {
    let known = ["CPU", "CPU (high)", "Übersicht", "/app", "/app#blue"];
    for (text, wanted) in [
        ("{CPU (high)}", Some("CPU (high)")),
        ("ALARM(\"{CPU (high)}\") OR x", Some("CPU (high)")),
        ("ALARM(\"{CPU}\")", Some("CPU")),
        ("ALARM({CPU})", Some("CPU")),
        ("{CPU} now", Some("CPU")),
        ("{CPU}, {CPU}", Some("CPU")),
        // Not the one that only starts the same
        ("{CPU (high)er}", Some("CPU")),
        ("see {Übersicht}.", Some("Übersicht")),
        ("{/app#blue}", Some("/app#blue")),
        ("{/app}", Some("/app")),
        // Gone, and the other one is not what the alarm is about.
        ("ALARM(\"{CPU (low)}\")", None),
    ] {
        let of = |name: &str| alarm_arn(name);
        let text = text.split('{').map(|part| match part.split_once('}') {
            Some((name, rest)) => of(name) + rest,
            None => part.to_owned(),
        });
        let text: String = text.collect();
        let mut all = vec![queue("own", json!({ "Get": text }), &[])];
        all.extend(known.iter().map(|name| alarm(name, json!({}))));
        let found: Vec<String> = links(all).into_iter().map(|(_, to, _)| to).collect();
        let wanted = wanted.map_or_else(|| alarm_arn("CPU (low)"), alarm_arn);
        assert_eq!(found, [wanted], "{text}");
    }
    // Its own ARN is not about another alarm either.
    let own = alarm(
        "CPU (high)",
        json!({"Get": {"Arn": alarm_arn("CPU (high)")}}),
    );
    assert!(links(vec![own, alarm("CPU", json!({}))]).is_empty());
    // A rule has read the whole name of one that is gone.
    let user = queue("own", json!({"Get": {"Dead": alarm_arn("CPU (low)")}}), &[]);
    let found = links(vec![user, alarm("CPU", json!({}))]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].1, alarm_arn("CPU (low)"));
    // In a secret, the rest of the name could be one.
    let user = queue(
        "own",
        json!({"Get": {"Secret": format!("\"{}\"", alarm_arn("CPU CANARY"))}}),
        &[],
    );
    assert!(links(vec![user, alarm("CPU", json!({}))]).is_empty());
}

/// A policy that scales a Kafka cluster has the ARN of the cluster in its own.
#[test]
fn an_arn_around_another_one_is_known_first() {
    let kafka = "arn:aws:kafka:us-east-1:000000000000:cluster/events/1";
    let id = format!(
        "arn:aws:autoscaling:us-east-1:000000000000:scalingPolicy:1:resource/kafka/{kafka}:policyName/grow"
    );
    let mut policy = queue("grow", json!({"Get": {"Arn": id, "Cluster": kafka}}), &[]);
    policy.resource.arn = Some(id.clone());
    let own = Value::Object(policy.resource.config.clone());
    let user = queue(
        "own",
        json!({"Get": {"Dead": id, "Text": format!("see {id}.")}}),
        &[],
    );
    let found = links(vec![user, policy]);
    let expected = ("sends_failures_to".into(), id.clone(), "Get.Dead".into());
    assert_eq!(found, [expected]);
    let mut policy = queue("grow", own, &[]);
    policy.resource.arn = Some(id);
    let found: Vec<String> = links(vec![policy])
        .into_iter()
        .map(|(_, to, _)| to)
        .collect();
    assert_eq!(found, [kafka]);
}

/// The index only looks at the regions that have something. The links must stay the same.
#[test]
fn a_wildcard_as_region_finds_what_a_search_of_everything_finds() {
    let ids = [
        "arn:aws:sqs:us-east-1:111111111111:jobs",
        "arn:aws:sqs:eu-west-1:111111111111:jobs",
        "arn:aws:sqs:eu-west-1:222222222222:jobs-2",
        "arn:aws:sqs:eu-west-1:111111111111:x:jobs",
        "arn:aws:sns:us-east-1:111111111111:jobs",
        "arn:aws:iam::111111111111:role/jobs",
        "arn:aws:s3:::jobs",
        "arn:aws:lambda:us-east-1:111111111111:function:jobs",
    ];
    let all = ids.map(|id| {
        let mut one = queue("jobs", json!({}), &[]);
        one.resource.arn = Some(id.to_owned());
        one
    });
    let index = Index::new(&all);
    for pattern in [
        "arn:aws:sqs:*:111111111111:jobs",
        "arn:aws:sqs:*:111111111111:jobs*",
        "arn:aws:sqs:*:*:jobs*",
        "arn:aws:sqs:*:*:*",
        "arn:aws:sqs:*:*:?obs",
        "arn:aws:iam:*:*:role/*",
        "arn:aws:s3:*:*:jobs",
        "arn:aws:sqs:eu-*:111111111111:jobs",
        "arn:aws:*:*:*:jobs",
        "arn:aws:lambda:*:*:function:jobs",
        // With fewer colons, one `*` stands for several parts.
        "arn:aws:sqs:*:jobs",
        "arn:aws:lambda:*:function:jobs",
        "arn:aws:lambda:*",
        "*",
    ] {
        let mut wanted: Vec<&str> = ids.to_vec();
        wanted.retain(|id| cloudlore_core::glob(pattern.as_bytes(), id.as_bytes()));
        wanted.sort_unstable();
        let found = near(&index, "us-east-1").matching(pattern, false);
        assert_eq!(found, wanted, "{pattern}");
    }
}
