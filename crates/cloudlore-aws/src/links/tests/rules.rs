//! What the link rules find.

use super::*;

#[test]
fn named_links_win_over_mentions() {
    let topic = "arn:aws:sns:us-east-1:000000000000:news";
    let config = json!({"Get": {
        "Arn": arn("own"),
        "Dead": arn("dlq"),
        "Policy": [format!("from {topic}, to {}", arn("dlq"))],
    }});
    assert_eq!(
        links(vec![queue("own", config, &[])]),
        [
            ("mentions".into(), topic.into(), "Get.Policy".into()),
            ("sends_failures_to".into(), arn("dlq"), "Get.Dead".into()),
        ]
    );
}

#[test]
fn access_is_only_given_by_the_real_arn() {
    let config = json!({"Get": {"Allow": {"Resource": arn("nickname")}}});
    let other = queue("jobs", json!({}), &[&arn("nickname")]);
    let found = links(vec![queue("own", config, &[]), other]);
    assert_eq!(found[0].0, "grants_access_to");
    assert_eq!(found[0].1, arn("nickname"));
    assert_eq!(
        (found[1].0.as_str(), &found[1].1),
        ("mentions", &arn("jobs"))
    );
}

#[test]
fn a_link_can_start_at_the_other_resource() {
    let front = queue("front", json!({}), &["f-1"]);
    let back = queue("back", json!({"Get": {"Behind": ["f-1", "gone"]}}), &[]);
    let expected = (
        "routes_to".into(),
        arn("back"),
        format!("Get.Behind of {}", arn("back")),
    );
    assert_eq!(links(vec![front, back]), [expected]);
    let front = queue("front", json!({}), &["f-1"]);
    let back = queue("back", json!({"Get": {"Behind": "f-1"}}), &[]);
    assert!(links(vec![back, front]).is_empty());
}

#[test]
fn values_that_name_nothing_are_ignored() {
    let found = targets(json!({"Get": {"Dead": ["local", "x"]}}), &[]);
    assert_eq!(found, ["x"]);
    // Nor does the search for ARNs find them again.
    let everyone = arn("*");
    let config = json!({"Get": {"Dead": everyone}});
    assert_eq!(targets(config.clone(), &[("a", &[])]), [arn("a")]);
    let mut all = vec![queue("own", config, &[]), queue("a", json!({}), &[])];
    let rule = LinkRule {
        resource: "queue".into(),
        field: "Get.Dead".into(),
        kind: "sends_failures_to".into(),
        arns_only: false,
        names: None,
        arn: None,
        reverse: false,
        ignore: vec![everyone],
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
    };
    let rules = HashMap::from([("sqs", std::slice::from_ref(&rule))]);
    let hider = Hider::new(Vec::new()).unwrap();
    Finder::new().unwrap().connect(&mut all, &rules, &hider);
    assert!(all[0].resource.links.is_empty());
}

#[test]
fn a_rule_reads_lists_in_one_text_and_addresses_of_images() {
    let others: &[(&str, &[&str])] = &[
        ("a", &["subnet-a"]),
        ("b", &["subnet-b"]),
        ("app", &["1.dkr.ecr.us-east-1.amazonaws.com/app"]),
    ];
    let to = |text: &str| targets(json!({"Get": {"Dead": text}}), others);
    assert_eq!(to("subnet-a, subnet-b"), [arn("a"), arn("b")]);
    assert_eq!(to("subnet-a,subnet-x"), [arn("a"), "subnet-x".to_owned()]);
    for end in ["", ":1.2", "@sha256:0f", ":1.2@sha256:0f"] {
        let image = format!("1.dkr.ecr.us-east-1.amazonaws.com/app{end}");
        assert_eq!(to(&image), [arn("app")], "{image}");
    }
    // ECR has three more addresses for the same images: for IPv6, and with FIPS for both.
    for host in [
        "1.dkr-ecr.us-east-1.on.aws",
        "1.dkr.ecr-fips.us-east-1.amazonaws.com",
        "1.dkr-ecr-fips.us-east-1.on.aws",
    ] {
        assert_eq!(to(&format!("{host}/app:1")), [arn("app")], "{host}");
    }
    let abroad = "1.dkr-ecr.eu-west-1.on.aws/app:1";
    assert_eq!(to(abroad), [abroad]);
    // Without an address, this is the name of an image elsewhere.
    assert_eq!(to("subnet-a:1.2"), ["subnet-a:1.2"]);
}

#[test]
fn a_note_says_what_a_link_is_for() {
    let mut all = vec![queue("own", json!({"Get": {"Role": arn("jobs")}}), &[])];
    let rule: LinkRule = toml::from_str(
        "type = 'queue'\nfield = 'Get.Role'\nkind = 'assumes_role'\nnote = 'to start'",
    )
    .unwrap();
    let rules = HashMap::from([("sqs", std::slice::from_ref(&rule))]);
    let hider = Hider::new(Vec::new()).unwrap();
    Finder::new().unwrap().connect(&mut all, &rules, &hider);
    assert_eq!(all[0].resource.links[0].detail, "to start");
}

/// Full rights over oneself, or a deny, must not get lost.
#[test]
fn a_policy_can_be_about_its_own_user() {
    let config = json!({"Get": {"Allow": {"Resource": arn("own")}, "Dead": arn("own")}});
    let found = links(vec![queue("own", config, &[])]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].0.as_str(), &found[0].1),
        ("grants_access_to", &arn("own"))
    );
}

#[test]
fn all_but_some_actions_stays_a_link_of_its_own() {
    let config = json!({"Get": {"Allow": [
        {"Resource": arn("jobs"), "NotAction": "iam:*"},
        {"Resource": arn("jobs"), "Action": "sqs:Send"},
        {"Resource": arn("jobs"), "NotAction": "s3:*"},
    ]}});
    let rule = LinkRule {
        arns_only: true,
        detail: vec!["Action".into(), "NotAction".into()],
        ..rule("Get.Allow.Resource", "grants_access_to")
    };
    let all = vec![queue("own", config, &[]), queue("jobs", json!({}), &[])];
    let mut details: Vec<String> = by_rule(&rule, all).into_iter().map(|link| link.2).collect();
    details.sort();
    assert_eq!(details, ["NotAction: iam:*; NotAction: s3:*", "sqs:Send"]);
}

#[test]
fn a_link_says_what_every_statement_allows() {
    let config = json!({"Get": {"Allow": [
        {"Resource": [arn("jobs"), arn("logs")], "Action": ["sqs:Send", "sqs:Get"]},
        {"Resource": arn("jobs"), "Action": "sqs:Purge", "Condition": {"Bool": {"x": true}}},
        {"Resource": arn("jobs"), "Action": "sqs:Purge", "Condition": {"Bool": {"x": true}}},
        {"Resource": arn("logs"), "Action": "sqs:Set --token hunter2"},
    ]}});
    let mut all = vec![queue("own", config, &[])];
    all.extend(["jobs", "logs"].map(|name| queue(name, json!({}), &[])));
    let rule = LinkRule {
        resource: "queue".into(),
        field: "Get.Allow.Resource".into(),
        kind: "grants_access_to".into(),
        arns_only: true,
        names: None,
        arn: None,
        reverse: false,
        ignore: Vec::new(),
        detail: vec!["Action".into(), "Condition".into()],
        note: String::new(),
        split: false,
        strip: String::new(),
        if_found: false,
        when: None,
        or_names: Vec::new(),
        with: None,
        named_by: None,
        below: false,
    };
    let rules = HashMap::from([("sqs", std::slice::from_ref(&rule))]);
    let hider = Hider::new(Vec::new()).unwrap();
    Finder::new().unwrap().connect(&mut all, &rules, &hider);
    let details: Vec<&str> = all[0]
        .resource
        .links
        .iter()
        .map(|link| link.detail.as_str())
        .collect();
    let jobs = r#"sqs:Send, sqs:Get; sqs:Purge Condition: {"Bool":{"x":true}}"#;
    // What is hidden in the settings is hidden here too.
    assert_eq!(
        details,
        [jobs, "sqs:Send, sqs:Get; sqs:Set --token [hidden]"]
    );
}

#[test]
fn a_rule_can_go_by_name() {
    let found = targets(
        json!({"Get": {"Group": ["jobs", "gone"]}}),
        &[("jobs", &[])],
    );
    assert_eq!(found, [arn("jobs"), "gone".to_owned()]);
}

#[test]
fn a_policy_for_a_part_of_a_resource_says_which_part() {
    let policy = LinkRule {
        arns_only: true,
        detail: vec!["Action".into()],
        ..rule("Get.Allow.Resource", "denies_access_to")
    };
    for (resource, wanted) in [
        ("jobs/secret/*", "sqs:* only on /secret/*"),
        ("jobs/*", "sqs:*"),
        ("jobs", "sqs:*"),
        ("jo*", "sqs:*"),
    ] {
        let config = json!({"Get": {"Allow": {"Resource": arn(resource), "Action": "sqs:*"}}});
        let all = vec![queue("own", config, &[]), queue("jobs", json!({}), &[])];
        assert_eq!(
            by_rule(&policy, all),
            [("denies_access_to".into(), arn("jobs"), wanted.into())]
        );
    }
}

#[test]
fn something_that_was_not_collected_still_uses_this() {
    let used = LinkRule {
        reverse: true,
        ..rule("Get.InUseBy", "uses_certificate")
    };
    let config = json!({"Get": {"InUseBy": [arn("gone")]}});
    assert_eq!(
        by_rule(&used, vec![queue("own", config, &[])]),
        [("used_by".into(), arn("gone"), String::new())]
    );
}

#[test]
fn a_rule_can_have_a_condition_and_a_prefix() {
    let main = LinkRule {
        when: Some("Get.Set[Main=true]".into()),
        strip: "id:".into(),
        if_found: true,
        ..rule("Get.Of", "attached_to")
    };
    for (config, wanted) in [
        (json!({"Set": [{"Main": "true"}], "Of": "id:a-1"}), 1),
        (json!({"Set": [{"Main": "false"}], "Of": "id:a-1"}), 0),
        (json!({"Set": [{"Main": "true"}], "Of": "id:unknown"}), 0),
    ] {
        let all = vec![
            queue("own", json!({ "Get": config }), &[]),
            queue("a", json!({}), &["a-1"]),
        ];
        assert_eq!(by_rule(&main, all).len(), wanted, "{config}");
    }
}

/// A policy can name a resource in one statement, and cover it with a wildcard in another.
#[test]
fn an_exact_name_wins_over_a_wildcard_in_the_same_field() {
    let (exact, wildcard) = (arn("jobs"), arn("jo*"));
    for (all, by_wildcard) in [
        (vec![&exact, &wildcard], false),
        (vec![&wildcard, &exact], false),
        (vec![&wildcard], true),
    ] {
        let mut all = vec![
            queue("own", json!({"Get": {"To": all}}), &[]),
            queue("jobs", json!({}), &[]),
        ];
        let rule = rule("Get.To", "x");
        let rules = HashMap::from([("sqs", std::slice::from_ref(&rule))]);
        let hider = Hider::new(Vec::new()).unwrap();
        Finder::new().unwrap().connect(&mut all, &rules, &hider);
        let links = &all[0].resource.links;
        assert_eq!(links.len(), 1, "{links:?}");
        assert_eq!(links[0].to_ref, exact);
        assert_eq!(links[0].by_wildcard, by_wildcard);
    }
}

/// Two clusters can have a service with the same name. The ARN has both names.
#[test]
fn a_part_of_an_arn_can_come_from_next_to_the_field() {
    let rule = LinkRule {
        arn: Some("arn:aws:sqs:{region}:{account}:{with}-{}".into()),
        with: Some(With {
            at: "Get.**[Of=sqs]".into(),
            field: "Parts[Name=Group].Value".into(),
            or_arn: Some("arn:aws:sqs:{region}:{account}:{}".into()),
        }),
        ..rule("Get.**[Of=sqs].Parts[Name=Queue].Value", "watches")
    };
    let part = |name: &str, value: &str| json!({"Name": name, "Value": value});
    let metric = |parts: Vec<Value>| json!({"Of": "sqs", "Parts": parts});
    let found = |rule: &LinkRule, metrics: Vec<Value>| -> Vec<String> {
        let all = vec![
            queue("own", json!({"Get": {"Metrics": metrics}}), &[]),
            queue("a-jobs", json!({}), &[]),
            queue("b-jobs", json!({}), &[]),
            queue("jobs", json!({}), &[]),
        ];
        let links = by_rule(rule, all).into_iter();
        links.map(|(_, to, _)| to).collect()
    };
    let in_group = |group| metric(vec![part("Queue", "jobs"), part("Group", group)]);
    assert_eq!(found(&rule, vec![in_group("b")]), [arn("b-jobs")]);
    let both = vec![in_group("a"), in_group("b")];
    assert_eq!(found(&rule, both), [arn("a-jobs"), arn("b-jobs")]);
    assert_eq!(found(&rule, vec![in_group("gone")]), [arn("gone-jobs")]);
    let alone = || vec![metric(vec![part("Queue", "jobs")])];
    assert_eq!(found(&rule, alone()), [arn("jobs")]);
    let mut without = rule;
    without.with.as_mut().unwrap().or_arn = None;
    assert!(found(&without, alone()).is_empty());
}

/// An alarm can watch a queue of another account. One here with the same name is not it.
#[test]
fn a_name_in_another_account_is_not_one_here() {
    let rule = LinkRule {
        names: Some("queue".into()),
        ..rule("Get.**.Queue", "watches")
    };
    for (account, expected) in [
        (json!("999988887777"), Vec::new()),
        (json!("000000000000"), vec![arn("jobs")]),
        (json!(null), vec![arn("jobs")]),
    ] {
        let config = json!({"Get": {"Metrics": [{"AccountId": account, "Of": {"Queue": "jobs"}}]}});
        let all = vec![queue("own", config, &[]), queue("jobs", json!({}), &[])];
        let links = by_rule(&rule, all).into_iter();
        let links: Vec<String> = links.map(|(_, to, _)| to).collect();
        assert_eq!(links, expected, "{account}");
    }
}

/// Otherwise `unused` says that the alarm watches something that is gone.
#[test]
fn a_name_that_two_have_is_not_one_that_is_gone() {
    let rule = LinkRule {
        names: Some("queue".into()),
        ..rule("Get.Queue", "watches")
    };
    for (count, is_open) in [(0, false), (2, true)] {
        let mut all = vec![queue("own", json!({"Get": {"Queue": "jobs"}}), &[])];
        for number in 0..count {
            let mut other = queue("jobs", json!({}), &[]);
            other.resource.arn = Some(arn(&format!("{number}/jobs")));
            all.push(other);
        }
        let rules = HashMap::from([("sqs", std::slice::from_ref(&rule))]);
        let hider = Hider::new(Vec::new()).unwrap();
        Finder::new().unwrap().connect(&mut all, &rules, &hider);
        let links = &all[0].resource.links;
        assert_eq!(links.len(), 1, "{links:?}");
        assert_eq!(links[0].to_ref, "jobs");
        assert_eq!(links[0].by_wildcard, is_open);
        let detail = if is_open {
            "more than one has this name"
        } else {
            ""
        };
        assert_eq!(links[0].detail, detail);
    }
}

/// The search for ARNs must not find it again.
#[test]
fn a_wildcard_that_fits_nothing_is_one_link() {
    let config = json!({"Get": {"Dead": arn("zz*")}});
    assert_eq!(targets(config, &[("a", &[])]), [arn("zz*")]);
}

/// The name of a log group says which database writes to it, and no setting does.
#[test]
fn an_arn_can_have_the_name_of_the_resource_and_of_its_parent() {
    let text = format!("arn = '{}'\nif_found = true", arn("logs-{parent}-{name}"));
    let rule: LinkRule = toml::from_str(&format!(
        "type = 'queue'\nfield = 'Get.Level'\nkind = 'logs_to'\nignore = ['OFF']\n{text}"
    ))
    .unwrap();
    let run = |level: &str, parent: Option<&str>| {
        let mut own = queue("prod", json!({"Get": {"Level": level}}), &[]);
        own.parent = parent.map(|parent| FoundLink {
            kind: "member_of".into(),
            to_ref: parent.into(),
            source_field: String::new(),
            detail: String::new(),
            by_wildcard: false,
        });
        let others = ["logs-abc-prod", "logs-abc-prod2", "logs-abcd-prod", "INFO"];
        let others = others.iter().map(|name| queue(name, json!({}), &[]));
        by_rule(&rule, std::iter::once(own).chain(others).collect())
    };
    let api = "arn:aws:apigateway:us-east-1::/restapis/abc";
    let found: Vec<String> = run("INFO", Some(api))
        .into_iter()
        .map(|link| link.1)
        .collect();
    assert_eq!(found, [api.to_owned(), arn("logs-abc-prod")]);
    assert_eq!(run("OFF", Some(api)).len(), 1, "the setting is off");
    assert!(run("INFO", None).is_empty());
}

/// Such as an image that is pulled through a rule for everything below `hub/`.
#[test]
fn the_longest_start_of_a_path_wins() {
    let rule: LinkRule = toml::from_str(
        "type = 'queue'\nfield = 'Get.Image'\nkind = 'reads_from'\nbelow = true\nif_found = true",
    )
    .unwrap();
    for (image, wanted) in [
        ("1.ecr/hub/library/nginx:1.27", Some("hub")),
        ("1.ecr/hub/team/app@sha256:0f", Some("hub-team")),
        ("1.ecr/hub", None),
        ("1.ecr/hub2/app", None),
        ("1.ecr/my/hub/app", None),
        ("2.ecr/hub/app", None),
        ("hub/app", None),
    ] {
        let found = by_rule(
            &rule,
            vec![
                queue("own", json!({"Get": {"Image": image}}), &[]),
                queue("hub", json!({}), &["1.ecr/hub/"]),
                queue("hub-team", json!({}), &["1.ecr/hub/team/"]),
            ],
        );
        let found: Vec<String> = found.into_iter().map(|link| link.1).collect();
        assert_eq!(found, Vec::from_iter(wanted.map(arn)), "{image}");
    }
}

/// An alarm names a metric, and the metric is only in the settings of what makes it.
#[test]
fn a_rule_can_find_a_resource_by_one_of_its_settings() {
    let rule: LinkRule = toml::from_str(
        "type = 'queue'\nfield = 'Get.Metrics.Name'\nkind = 'watches'\nnames = 'queue'\n\
         arn = '{with}:{}'\nwith = { at = 'Get.Metrics', field = 'Space' }\n\
         named_by = { at = 'Get.Filters', key = '{Space}:{Name}' }\nif_found = true",
    )
    .unwrap();
    let writer = |name: &str, region: &str, filters: Value| {
        let mut one = queue(name, json!({"Get": {"Filters": filters}}), &[]);
        one.resource.region = region.into();
        one
    };
    let errors = json!({"Space": "Shop", "Name": "errors"});
    let run = |metrics: Value| {
        let all = vec![
            queue("own", json!({"Get": {"Metrics": metrics}}), &[]),
            writer(
                "a",
                "us-east-1",
                json!([errors, {"Space": "Shop", "Name": "calls"}]),
            ),
            writer("b", "us-east-1", json!([errors, errors])),
            writer("far", "eu-west-1", json!([errors])),
            writer(
                "other",
                "us-east-1",
                json!([{"Space": "Other", "Name": "errors"}]),
            ),
            queue("errors", json!({}), &[]),
        ];
        by_rule(&rule, all)
            .into_iter()
            .map(|link| link.1)
            .collect::<Vec<_>>()
    };
    assert_eq!(run(errors.clone()), [arn("a"), arn("b")]);
    assert_eq!(run(json!([{"Space": "Shop", "Name": "calls"}])), [arn("a")]);
    // Each name goes with the one next to it.
    let crossed = json!([{"Space": "Shop", "Name": "x"}, {"Space": "New", "Name": "errors"}]);
    assert!(run(crossed).is_empty());
    assert!(run(json!({"Name": "errors"})).is_empty());
}

/// A name can also be one of the other ways to write this type.
#[test]
fn a_field_for_names_takes_other_ways_to_write_them() {
    let rule = LinkRule {
        names: Some("queue".into()),
        if_found: true,
        ..rule("Get.Group", "watches")
    };
    let run = |text: &str| {
        let mut other = queue("bucket", json!({}), &["us-east-1.b"]);
        other.resource.kind = "bucket".into();
        let all = vec![
            queue("own", json!({"Get": {"Group": text}}), &[]),
            queue("login", json!({}), &["us-east-1.login"]),
            other,
        ];
        by_rule(&rule, all)
            .into_iter()
            .map(|link| link.1)
            .collect::<Vec<_>>()
    };
    assert_eq!(run("login"), [arn("login")]);
    assert_eq!(run("us-east-1.login"), [arn("login")]);
    assert_eq!(run(&(arn("login") + ":*")), [arn("login")]);
    assert!(run("us-east-1.b").iter().all(|to| *to != arn("login")));
    assert!(run("us-west-2.login").is_empty());
}
