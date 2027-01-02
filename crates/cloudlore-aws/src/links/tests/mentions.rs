//! What is found in any text, without a rule for the field.

use super::*;

#[test]
fn unknown_arns_are_kept() {
    for arn in [
        "arn:aws:s3:*:*:my-bucket",
        "arn:aws:s3:::my-bucket",
        "arn:aws:iam::cloudfront:user/x",
    ] {
        assert_eq!(mentioned(&format!("<{arn}>"), &[]), [arn]);
    }
}

#[test]
fn dns_records_may_write_an_address_in_other_ways() {
    let others: &[(&str, &[&str])] = &[("jobs", &["Web-1.us-east-1.elb.amazonaws.com"])];
    for text in [
        "Web-1.us-east-1.elb.amazonaws.com",
        "dualstack.web-1.us-east-1.elb.amazonaws.com.",
    ] {
        assert_eq!(mentioned(text, others), [arn("jobs")], "{text}");
    }
    assert!(mentioned("other-1.us-east-1.elb.amazonaws.com", others).is_empty());
    // Two resources whose addresses only differ in case
    let others: &[(&str, &[&str])] = &[("a", &["X.example.com"]), ("b", &["x.example.com"])];
    assert!(mentioned("x.example.com.", others).is_empty());
}

/// Tags named like a secret are hidden without a rule. Links must know that too.
#[test]
fn what_is_hidden_by_name_is_not_kept_in_a_link() {
    let config = json!({"Get": {"Tags": [
        {"Key": "webhook-token", "Value": "https://x.us-east-1.amazonaws.com/prod/CANARY1"},
        {"Key": "api-key", "Value": "arn:aws:sqs:us-east-1:000000000000:q/CANARY2"},
        {"Key": "queue-token", "Value": arn("jobs")},
    ], "Dead": "--token arn:aws:sqs:us-east-1:000000000000:q/CANARY3"}});
    let links = targets(config, &[("jobs", &[])]);
    assert!(
        !links.iter().any(|link| link.contains("CANARY")),
        "{links:?}"
    );
    assert!(links.contains(&arn("jobs")), "{links:?}");
    assert!(links.contains(&"https://x.us-east-1.amazonaws.com".to_owned()));
}

#[test]
fn an_arn_inside_an_arn_is_found() {
    let start = "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/";
    let text = format!("{start}{}/invocations", arn("jobs"));
    assert_eq!(mentioned(&text, &[("jobs", &[])]), [arn("jobs")]);
}

#[test]
fn user_data_is_decoded() {
    // echo arn:aws:sqs:us-east-1:000000000000:jobs PASSWORD
    let text = "ZWNobyBhcm46YXdzOnNxczp1cy1lYXN0LTE6MDAwMDAwMDAwMDAwOmpvYnMgUEFTU1dPUkQ=";
    let config = json!({"Get": {"Secret": text}});
    assert_eq!(targets(config, &[("jobs", &[])]), [arn("jobs")]);
    assert_eq!(from_base64("aGk=").as_deref(), Some("hi"));
    assert_eq!(from_base64("not base64!"), None);
}

#[test]
fn a_variable_in_an_arn_is_kept_whole() {
    let pattern = arn("${aws:PrincipalTag/team, 'x'}-q");
    assert_eq!(mentioned(&pattern, &[]), [pattern.as_str()]);
    let pattern = arn("${aws:username}-x");
    assert_eq!(mentioned(&pattern, &[]), [pattern.as_str()]);
    let config = json!({"Get": {"Allow": {"Resource": pattern}}});
    assert_eq!(targets(config, &[]), [pattern]);
}

#[test]
fn hidden_text_gives_links_but_never_the_text_itself() {
    let url = "https://sqs.us-east-1.amazonaws.com/000000000000/jobs";
    let others: &[(&str, &[&str])] = &[("jobs", &[url])];
    let id = "arn:aws:sqs:us-east-1:000000000000";
    for (text, expected) in [
        (format!("{id}:jobs|CANARY"), arn("jobs")),
        (format!("{id}:jobs#CANARY"), arn("jobs")),
        (format!("{id}:jobs=CANARY"), arn("jobs")),
        (format!("{id}:jobs?CANARY"), arn("jobs")),
        (format!("{url}?sig=CANARY"), arn("jobs")),
        (format!("{url}|CANARY"), arn("jobs")),
        (format!("{id}:gone"), arn("gone")),
        (format!("{id}:gone:CANARY"), arn("gone:*")),
        (format!("{id}:gone@CANARY"), arn("gone*")),
        (format!("{id}:gone*CANARY"), arn("gone*")),
        (
            "arn:aws:iam::1:role/x&sig=CANARY".to_owned(),
            "arn:aws:iam::1:role/x".to_owned(),
        ),
        (
            "arn:aws:iam::1:role/x/CANARY".to_owned(),
            "arn:aws:iam::1:role/x/*".to_owned(),
        ),
        (
            "arn:aws:lambda:us-east-1:1:function:f:CANARY".to_owned(),
            "arn:aws:lambda:us-east-1:1:function:f:*".to_owned(),
        ),
        (
            "arn:aws:secretsmanager:us-east-1:1:secret:prod/db-Ab12Cd:CANARY".to_owned(),
            "arn:aws:secretsmanager:us-east-1:1:secret:prod/db-Ab12Cd:*".to_owned(),
        ),
        (
            "https://abc.execute-api.us-east-1.amazonaws.com/prod/CANARY".to_owned(),
            "https://abc.execute-api.us-east-1.amazonaws.com".to_owned(),
        ),
    ] {
        let config = json!({"Get": {"Secret": {"A": text}}});
        assert_eq!(targets(config, others), [expected], "{text}");
    }
    // Not even a link rule may read a hidden field.
    assert!(targets(json!({"Get": {"Secret": "CANARY"}}), &[]).is_empty());
}

#[test]
fn addresses_are_resolved() {
    let url = "https://sqs.us-east-1.amazonaws.com/000000000000/jobs";
    let host = "db.abc.us-east-1.rds.amazonaws.com";
    let others: &[(&str, &[&str])] = &[("jobs", &[url]), ("db", &[host])];
    assert_eq!(mentioned(&format!("queue={url}"), others), [arn("jobs")]);
    assert_eq!(
        mentioned(&format!("postgres://u:p@{host}:5432/x"), others),
        [arn("db")]
    );
    // Not collected: kept without what comes after the question mark.
    assert_eq!(mentioned(&format!("{url}?page=2"), &[]), [url]);
    // If that is a secret, the path may hold one too.
    assert_eq!(
        mentioned(&format!("{url}?X-Amz-Signature=secret"), &[]),
        ["https://sqs.us-east-1.amazonaws.com"]
    );
    assert!(mentioned("https://u:secret@x.amazonaws.com/a", &[]).is_empty());
    assert!(mentioned("https://example.com/a and lambda.amazonaws.com", &[]).is_empty());
}

/// The older forms, which many programs still have in their settings.
#[test]
fn every_form_of_an_address_of_a_bucket_or_queue_is_resolved() {
    let find = |text: &str| {
        let user = queue("user", json!({"Get": {"Secret": {"A": text}}}), &[]);
        let mut bucket = queue("files.eu", json!({}), &[]);
        bucket.resource.service = "s3".into();
        bucket.resource.kind = "bucket".into();
        bucket.resource.arn = Some("arn:aws:s3:::files.eu".into());
        let mut all = [user, bucket, queue("jobs", json!({}), &[])];
        let field = SensitiveField {
            service: "sqs".into(),
            kind: "queue".into(),
            path: "Get.Secret.*".into(),
            keep_host: false,
        };
        let hider = Hider::new(vec![field]).unwrap();
        Finder::new()
            .unwrap()
            .connect(&mut all, &HashMap::new(), &hider);
        let links = all[0].resource.links.iter();
        links.map(|link| link.to_ref.clone()).collect::<Vec<_>>()
    };
    for text in [
        "https://s3.amazonaws.com/files.eu/x",
        "https://s3.us-east-1.amazonaws.com/files.eu",
        "https://s3-us-west-2.amazonaws.com/files.eu/x?sig=CANARY",
        "https://s3.dualstack.us-east-1.amazonaws.com/files.eu/x",
        "s3.amazonaws.com/files.eu",
    ] {
        assert_eq!(find(text), ["arn:aws:s3:::files.eu"], "{text}");
    }
    for text in [
        "https://sqs.us-east-1.amazonaws.com/000000000000/jobs",
        "https://queue.amazonaws.com/000000000000/jobs",
        "https://us-east-1.queue.amazonaws.com/000000000000/jobs",
    ] {
        assert_eq!(find(text), [arn("jobs")], "{text}");
    }
    for (text, unknown) in [
        (
            "https://s3.amazonaws.com/CANARY/x",
            "https://s3.amazonaws.com",
        ),
        (
            "https://eu-west-1.queue.amazonaws.com/000000000000/jobs",
            "https://eu-west-1.queue.amazonaws.com",
        ),
    ] {
        assert_eq!(find(text), [unknown], "{text}");
    }
}

/// Otherwise one address gives two links, and one of them says that nobody knows it.
#[test]
fn a_host_that_is_known_is_not_also_unknown() {
    let others: &[(&str, &[&str])] = &[("db", &["x.s3.amazonaws.com"])];
    for text in [
        "https://x.s3.amazonaws.com",
        "https://x.s3.amazonaws.com/a/b?c=d",
    ] {
        assert_eq!(mentioned(text, others), [arn("db")], "{text}");
    }
}

#[test]
fn a_hidden_value_that_is_exactly_a_name_is_a_mention() {
    let none = rule("Get.Nothing", "x");
    for (value, wanted) in [
        (json!("jobs"), 1),
        (json!("the jobs"), 0),
        (
            json!(r#"{"States":{"a":{"Parameters":{"Queue":"jobs"}}}}"#),
            1,
        ),
    ] {
        let config = json!({"Get": {"Env": {"A": value}, "Plain": "logs"}});
        let all = vec![
            queue("own", config, &[]),
            queue("jobs", json!({}), &[]),
            queue("logs", json!({}), &[]),
        ];
        assert_eq!(by_rule(&none, all).len(), wanted, "{value}");
    }
}

/// Only some types, because a word such as `web` can mean anything.
#[test]
fn a_bare_name_in_a_variable_leads_to_some_types() {
    let none = rule("Get.Nothing", "x");
    for (service, kind, wanted) in [
        ("dynamodb", "table", 1),
        ("ecs", "task-definition", 1),
        ("lambda", "function", 1),
        ("logs", "log-group", 1),
        ("s3", "bucket", 1),
        ("secretsmanager", "secret", 1),
        ("sns", "topic", 1),
        ("sqs", "queue", 1),
        ("ssm", "parameter", 1),
        ("rds", "db-instance", 0),
        ("iam", "role", 0),
    ] {
        let own = queue("own", json!({"Get": {"Env": {"A": "/app/x"}}}), &[]);
        let mut other = queue("/app/x", json!({}), &[]);
        other.resource.service = service.into();
        other.resource.kind = kind.into();
        other.resource.arn = Some(format!("arn:aws:{service}:::{kind}/1"));
        let found = by_rule(&none, vec![own, other]);
        assert_eq!(found.len(), wanted, "{service}/{kind}");
    }
}

#[test]
fn an_address_of_s3_leads_to_the_bucket() {
    let mut bucket = queue("files", json!({}), &[]);
    bucket.resource.service = "s3".into();
    bucket.resource.kind = "bucket".into();
    bucket.resource.arn = Some("arn:aws:s3:::files".into());
    let config = json!({"Get": {"Env": {"A": "x s3://files/a/b.csv"}, "Plain": "s3://other/"}});
    let links = by_rule(
        &rule("Get.Nothing", "x"),
        vec![queue("own", config, &[]), bucket],
    );
    assert_eq!(
        links,
        [(
            "mentions".into(),
            "arn:aws:s3:::files".into(),
            String::new()
        )]
    );
}

/// Such as the command in the start script of a server that mounts a file system.
#[test]
fn an_id_inside_a_hidden_text_is_a_mention() {
    let id = "fs-0a1b2c3d4e5f60718";
    let found = |text: &str| {
        let config = json!({"Get": {"Secret": text}});
        targets(config, &[("files", &[id])])
    };
    for text in [
        format!("mount -t efs {id}:/ /mnt"),
        format!("mount -t nfs4 us-east-1a.{id}.efs.us-east-1.amazonaws.com:/ /mnt"),
    ] {
        assert_eq!(found(&text), [arn("files")], "{text}");
    }
    // One that is not here could be a part of a secret, and is not kept.
    let nothing: [&str; 0] = [];
    assert_eq!(found("mount -t efs fs-0a1b2c3d4e5f60719:/ /mnt"), nothing);
    assert_eq!(found(&format!("x{id}9")), nothing);
}

/// A schedule can stop a database, which it names in the hidden text that it sends.
#[test]
fn the_name_of_a_database_needs_a_setting_that_says_so() {
    let found = |setting: &str| {
        let text = json!({ setting: "main" }).to_string();
        let mut all = vec![
            queue("own", json!({"Get": {"Secret": text}}), &[]),
            queue("main", json!({}), &[]),
        ];
        all[1].resource.service = "rds".into();
        all[1].resource.kind = "db-instance".into();
        links(all).len()
    };
    assert_eq!(found("DbInstanceIdentifier"), 1);
    assert_eq!(found("DB_INSTANCE"), 1);
    assert_eq!(found("Stage"), 0);
}

/// The longer hint says more.
#[test]
fn the_cluster_of_a_database_is_not_one_of_ecs() {
    for (setting, wanted) in [("DbClusterIdentifier", "rds"), ("CLUSTER", "ecs")] {
        let text = json!({ setting: "prod" }).to_string();
        let mut all = vec![queue("own", json!({"Get": {"Secret": text}}), &[])];
        for (service, kind) in [("ecs", "cluster"), ("rds", "db-cluster")] {
            let mut other = queue("prod", json!({}), &[]);
            other.resource.service = service.into();
            other.resource.kind = kind.into();
            other.resource.arn = Some(format!("arn:aws:{service}:::{kind}/prod"));
            all.push(other);
        }
        let found: Vec<String> = links(all).into_iter().map(|(_, to, _)| to).collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains(wanted), "{found:?}");
    }
}

/// Programs that check a login load the keys of the pool from below its address.
#[test]
fn an_address_below_a_user_pool_leads_to_the_pool() {
    let host = "cognito-idp.us-east-1.amazonaws.com";
    let (path, url) = (
        format!("{host}/us-east-1_Ab1"),
        format!("https://{host}/us-east-1_Ab1"),
    );
    let newer = format!("https://issuer-{host}/us-east-1_Ab1");
    let others: &[(&str, &[&str])] = &[("pool", &[&path, &url, &newer])];
    for text in [
        format!("{url}/.well-known/jwks.json"),
        format!("{url}/.well-known/openid-configuration"),
        format!("{newer}/.well-known/jwks.json"),
        format!("{path}/.well-known/jwks.json"),
        url.clone(),
    ] {
        let config = json!({"Get": {"Secret": {"JWKS_URI": text}}});
        assert_eq!(targets(config, others), [arn("pool")], "{text}");
        assert_eq!(mentioned(&text, others), [arn("pool")], "{text}");
    }
    // Another pool, also one whose ID starts the same
    for id in ["us-east-1_Ab12", "us-east-1_Ab", "eu-west-1_Ab1"] {
        let text = format!("https://{host}/{id}/.well-known/jwks.json");
        let config = json!({"Get": {"Secret": {"JWKS_URI": text}}});
        assert_eq!(targets(config, others), [format!("https://{host}")], "{id}");
    }
}

/// The table of a Snowflake account, or a word that WAF looks for.
#[test]
fn a_name_in_a_setting_about_data_is_no_mention() {
    let secret = |field: &str, text: &str| json!({"Get": {"Secret": {field: {"A": text}}}});
    let others: &[(&str, &[&str])] = &[("orders", &[])];
    assert_eq!(targets(secret("Env", "orders"), others), [arn("orders")]);
    for field in NOT_ABOUT_AWS {
        assert!(
            targets(secret(field, "orders"), others).is_empty(),
            "{field}"
        );
        let whole = arn("orders");
        assert_eq!(targets(secret(field, &whole), others), [whole]);
    }
}

/// A schedule that stops a service at night. The task definition often has the same name.
#[test]
fn a_call_about_a_service_leads_to_the_one_in_its_cluster() {
    let ecs = |kind: &str, name: &str, end: &str| {
        let mut one = queue(name, json!({}), &[]);
        one.resource.service = "ecs".into();
        one.resource.kind = kind.into();
        one.resource.arn = Some(format!("arn:aws:ecs:us-east-1:000000000000:{end}"));
        one
    };
    let find = |input: &str| {
        let user = queue("own", json!({"Get": {"Secret": {"Input": input}}}), &[]);
        let all = vec![
            user,
            ecs("service", "web", "service/main/web"),
            ecs("service", "web", "service/old-main/web"),
            ecs("task-definition", "web", "task-definition/web:3"),
        ];
        let found = links(all).into_iter().map(|(_, to, _)| to);
        found
            .map(|to| to.rsplit_once("000000000000:").unwrap().1.to_owned())
            .collect::<Vec<_>>()
    };
    for cluster in ["main", "arn:aws:ecs:us-east-1:000000000000:cluster/main"] {
        let input = json!({"DesiredCount": 0, "Cluster": cluster, "Service": "web"}).to_string();
        let mut found = find(&input);
        found.retain(|to| !to.starts_with("cluster/"));
        assert_eq!(found, ["service/main/web"], "{cluster}");
    }
    let input = r#"{"steps": [{"cluster": "main", "service": "web"}]}"#;
    assert_eq!(find(input), ["service/main/web"]);
    assert!(find(r#"{"Cluster": "other", "Service": "web"}"#).is_empty());
    let input = r#"{"Cluster": "main", "TaskDefinition": "web"}"#;
    assert_eq!(find(input), ["task-definition/web:3"]);
}
