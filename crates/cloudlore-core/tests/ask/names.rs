//! Which names, ARNs and words lead to what.

use cloudlore_core::Status;
use serde_json::json;

use crate::common::{Copy, link, resource, with};
use crate::helpers::{allow, group_from, open, show, used_by};

#[test]
fn names_can_be_given_in_many_ways() {
    let mut all = vec![resource("ec2", "security-group", "web")];
    all[0].arn = Some("arn:aws:ec2:us-east-1:1:security-group/sg-123".into());
    all.push(resource("sqs", "queue", "web"));
    let copy = Copy::write("ask-names", all, Status::Ok);
    for name in [
        "security-group/web",
        "ec2/security-group/web",
        "ec2/web",
        "SECURITY-GROUP/WEB",
        "sg-123",
        "arn:aws:ec2:us-east-1:1:security-group/sg-123",
        "aws/000000000000/us-east-1/ec2/security-group/web/",
    ] {
        let text = show(&copy, name);
        assert_eq!(text.matches("\n## ").count() + 1, 1, "{name}: {text}");
        assert!(
            text.starts_with("## ec2/security-group/web\n"),
            "{name}: {text}"
        );
    }
    assert_eq!(show(&copy, "web").matches("## ").count(), 2);
    let missing = show(&copy, "queue/we");
    assert!(missing.contains("Nothing in this copy is called queue/we."));
    assert!(missing.contains("sqs/queue/web"), "{missing}");
    assert!(missing.contains("Services in this copy: ec2, kms, sqs"));
    let empty = open(&copy).show(&[" ".to_owned()]).map(drop);
    assert!(empty.unwrap_err().to_string().contains("name a resource"));

    let many = ["a", "b", "c", "d", "e"].map(|service| resource(service, "thing", "same"));
    let copy = Copy::write("ask-many", many.into(), Status::Ok);
    let text = show(&copy, "same");
    assert!(
        text.starts_with("5 resources are called same. Ask for one of them:"),
        "{text}"
    );
    assert!(
        text.contains("aws/000000000000/us-east-1/c/thing/same"),
        "{text}"
    );
}

#[test]
fn find_searches_names_types_tags_and_settings() {
    let queue = |name, answer| with(resource("sqs", "queue", name), answer, &[]);
    let all = vec![
        queue(
            "a",
            json!({"Delay": 5, "Tags": {"team": "Blue"}, "List": [{"x": 1}, {"x": 1}]}),
        ),
        queue("b", json!({"Delay": 0, "List": []})),
        queue("c", json!({"Delay": 0})),
        resource("ec2", "vpc", "blue-net"),
    ];
    let copy = Copy::write("ask-find", all, Status::Ok);
    let find = |text| open(&copy).find(text).unwrap();
    let kind = find(Some("queues"));
    assert!(kind.contains("## sqs/queue (3)\na, b, c\n"), "{kind}");
    assert!(
        kind.contains("- `$.Get.Delay`: 0 x2 (b, c), 5 x1 (a)\n"),
        "{kind}"
    );
    // Twice in one resource counts once.
    assert!(kind.contains("- `$.Get.List[].x`: 1 x1 (a)\n"), "{kind}");
    let text = find(Some("blue"));
    assert!(
        text.contains("By name or ARN (1):\nec2/vpc/blue-net\n"),
        "{text}"
    );
    assert!(
        text.contains("- `$.Get.Tags.team` = \"Blue\": sqs/queue/a\n"),
        "{text}"
    );
    assert!(find(Some("delay")).contains("- `$.Get.Delay` = 0: sqs/queue/b, sqs/queue/c\n"));
    assert!(find(Some("nowhere")).contains("Nothing in this copy is called nowhere."));
    let all = find(None);
    assert!(all.contains("- ec2/vpc 1\n- sqs/queue 3\n"), "{all}");
}

/// A key is named after one alias, and people also use the others.
#[test]
fn every_alias_of_a_key_finds_it() {
    let aliases = json!({"ListAliases": [
        {"AliasName": "alias/first", "AliasArn": "arn:aws:kms:us-east-1:000000000000:alias/first"},
        {"AliasName": "alias/second", "AliasArn": "arn:aws:kms:us-east-1:000000000000:alias/second"},
    ]});
    let key = with(resource("kms", "key", "first"), aliases, &[]);
    let copy = Copy::write("ask-aliases", vec![key], Status::Ok);
    for name in ["alias/second", "key/second", "kms/key/second", "second"] {
        let text = used_by(&copy, name);
        assert!(
            text.contains("This is about kms/key/first."),
            "{name}: {text}"
        );
    }
    assert!(used_by(&copy, "third").contains("Nothing in this copy is called"));
}

#[test]
fn an_id_leads_to_its_resource_even_if_another_has_it_as_a_name() {
    let mut server = resource("ec2", "instance", "web");
    server.arn = Some("arn:aws:ec2:r:1:instance/i-123".into());
    let copy = Copy::write(
        "ask-fake-id",
        vec![server, resource("ec2", "volume", "i-123")],
        Status::Ok,
    );
    let text = show(&copy, "i-123");
    assert!(
        text.contains("## ec2/instance/web") && text.contains("## ec2/volume/i-123"),
        "{text}"
    );
}

#[test]
fn find_shows_settings_that_hold_a_list() {
    let answer = json!({"VpcConfig": {"SubnetIds": ["s-1", "s-2"]}});
    let function = with(resource("lambda", "function", "f"), answer, &[]);
    let copy = Copy::write("ask-lists", vec![function], Status::Ok);
    let find = |text| open(&copy).find(Some(text)).unwrap();
    let ids = "- `$.Get.VpcConfig.SubnetIds` = [\"s-1\",\"s-2\"]: lambda/function/f\n";
    assert!(find("subnetids").contains(ids), "{}", find("subnetids"));
    assert!(find("vpcconfig").contains("- `$.Get.VpcConfig` = {\"SubnetIds\":"));
    // The name of the AWS call is not a setting.
    assert!(find("get").contains("Nothing in this copy is called get."));
}

#[test]
fn a_label_is_a_question_only_as_it_was_written() {
    let stage = |api: &str| {
        let mut one = resource("apigatewayv2", "stage", "$default");
        one.arn = Some(format!("arn:aws:apigateway:r::/apis/{api}/stages/$default"));
        one
    };
    let all = vec![
        stage("a"),
        stage("b"),
        group_from("sg-1", "default", &[]),
        group_from("sg-2", "default", &[]),
    ];
    let copy = Copy::write("ask-labels", all, Status::Ok);
    let text = open(&copy).find(Some("stage")).unwrap();
    assert!(text.contains('`'), "{text}");
    let label = "apigatewayv2/stage/`$default` (`arn:aws:apigateway:r::/apis/b/stages/$default`)";
    let text = used_by(&copy, label);
    assert!(text.starts_with("## apigatewayv2/stage/"), "{text}");
    assert!(!text.contains("/apis/a/"), "{text}");
    assert!(used_by(&copy, "default (sg-1)").starts_with("## ec2/"));
    let text = used_by(&copy, "zzz (sg-1)");
    assert!(text.contains("Nothing in this copy is called"), "{text}");
}

/// Policies and settings use more names for a thing than its ARN.
#[test]
fn another_aws_name_leads_to_the_thing_itself() {
    let at = |service: &str, rest: &str| format!("arn:aws:{service}:us-east-1:111122223333:{rest}");
    let named = |service: &str, kind: &str, name: &str, rest: &str| {
        let mut one = resource(service, kind, name);
        one.arn = Some(at(service, rest));
        one
    };
    let mut key = named("kms", "key", "main1", "key/k1");
    let aliases = ["main1", "zzz-payments"].map(|name| {
        let name = format!("alias/{name}");
        json!({ "AliasName": name, "AliasArn": at("kms", &name) })
    });
    key.config.insert("ListAliases".into(), json!(aliases));
    // It only uses the key. The link says so.
    let mut function = named("lambda", "function", "tools", "function:tools");
    function.config.insert(
        "ListFunctions".into(),
        json!({ "KMSKeyArn": at("kms", "alias/zzz-payments") }),
    );
    link(
        &mut function,
        "encrypted_by",
        &at("kms", "alias/zzz-payments"),
    );
    let all = vec![
        key,
        function,
        named("logs", "log-group", "/tools/app", "log-group:/tools/app"),
        named("logs", "log-group", "/tools", "log-group:/tools"),
    ];
    let copy = Copy::write("ask-names-2", all, Status::Ok);
    let alias = at("kms", "alias/zzz-payments");
    for name in [alias.as_str(), "alias/zzz-payments"] {
        for text in [used_by(&copy, name), show(&copy, name)] {
            assert!(
                text.starts_with(&format!(
                    "{name} is in the settings of kms/key/main1, as \
                     `$.ListAliases[1].AliasArn`. This is about kms/key/main1.\n## kms/key/main1\n"
                )),
                "{text}"
            );
            assert!(!text.contains("Nothing in this copy"), "{text}");
        }
    }
    for name in [
        at("lambda", "function:tools:live"),
        at("lambda", "function:tools:3"),
        "function:tools:live".to_owned(),
        "function:tools:3".to_owned(),
    ] {
        let find = open(&copy).find(Some(&name)).unwrap();
        for text in [used_by(&copy, &name), show(&copy, &name), find] {
            assert!(
                text.starts_with(&format!(
                    "{name} is part of lambda/function/tools. cloudlore did not read that part. This is about all of \
                     lambda/function/tools.\n"
                )),
                "{text}"
            );
            assert!(!text.contains("Nothing in this copy"), "{text}");
        }
    }
    for name in [
        at("logs", "log-group:/tools/app:*"),
        "log-group:/tools/app:*".to_owned(),
    ] {
        let text = used_by(&copy, &name);
        assert!(
            text.starts_with(&format!(
                "`{name}` is everything in logs/log-group//tools/app. This is about \
                 logs/log-group//tools/app.\n"
            )),
            "{text}"
        );
    }
    // With a slash, this is another group and not a part of `/tools`.
    let text = used_by(&copy, &at("logs", "log-group:/tools/gone"));
    assert!(text.contains("Nothing in this copy is called"), "{text}");
}

#[test]
fn what_is_not_here_says_who_names_it() {
    let far = "arn:aws:sqs:us-east-1:999999999999:far";
    let copy = Copy::write(
        "ask-who-names",
        vec![allow("a", far, "sqs:SendMessage")],
        Status::Ok,
    );
    let text = used_by(&copy, far);
    assert!(
        text.contains(&format!(
            "Nothing in this copy is called {far}.\nThese name it: iam/role/a\n"
        )),
        "{text}"
    );
    let text = used_by(&copy, "nowhere");
    assert!(!text.contains("These name it"), "{text}");
}

/// The settings of one version say nothing about another.
#[test]
fn another_version_is_not_answered_with_the_one_that_is_here() {
    let at =
        |version: u8| format!("arn:aws:ecs:us-east-1:111122223333:task-definition/web:{version}");
    let mut web = resource("ecs", "task-definition", "web");
    web.arn = Some(at(1));
    let mut service = resource("ecs", "service", "shop");
    link(&mut service, "runs", &at(1));
    let caller = allow("caller", &at(9), "ecs:RunTask");
    let copy = Copy::write("ask-version", vec![web, service, caller], Status::Ok);
    for name in [at(9), "task-definition/web:9".to_owned()] {
        let find = open(&copy).find(Some(&name)).unwrap();
        for text in [show(&copy, &name), used_by(&copy, &name), find] {
            let expected = format!(
                "{name} is not in this copy, but another version is: {}. The two can differ, so \
                 this does not answer for it.\n",
                at(1)
            );
            assert!(text.starts_with(&expected), "{text}");
            assert!(!text.contains("## "), "{text}");
            assert!(!text.contains("ecs/service/shop"), "{text}");
        }
    }
    let text = used_by(&copy, &at(9));
    assert!(
        text.contains("\nThese name it: iam/role/caller\n"),
        "{text}"
    );
    for name in [at(1), "task-definition/web:1".to_owned()] {
        assert!(used_by(&copy, &name).starts_with("## ecs/task-definition/web\n"));
    }
    // The rest of an ARN that is only a type is no version.
    let gone = "arn:aws:ecs:us-east-1:111122223333:task-definition:web";
    assert!(used_by(&copy, gone).contains("Nothing in this copy is called"));
}

#[test]
fn find_shows_what_is_called_like_a_type() {
    let all = vec![
        resource("lambda", "function", "f"),
        resource("iam", "role", "lambda-function"),
        resource("iam", "role", "my-lambda-function"),
    ];
    let copy = Copy::write("ask-like-type", all, Status::Ok);
    let text = open(&copy).find(Some("lambda-function")).unwrap();
    assert!(text.starts_with("## lambda/function (1)\nf\n"), "{text}");
    assert!(
        text.contains("\nAlso called lambda-function: iam/role/lambda-function\n"),
        "{text}"
    );
    let text = open(&copy).find(Some("function")).unwrap();
    assert!(!text.contains("Also called"), "{text}");
}

#[test]
fn a_session_leads_to_its_role() {
    let mut role = resource("iam", "role", "tools-role");
    role.arn = Some("arn:aws:iam::111122223333:role/team/tools-role".into());
    let shapes = r#"["iam::{account}:role"]"#;
    let copy = Copy::write_with(
        "ask-session",
        vec![role],
        Status::Ok,
        &[("arns_read", shapes)],
    );
    let session = "arn:aws:sts::111122223333:assumed-role/tools-role/me";
    let text = used_by(&copy, session);
    assert!(
        text.starts_with(&format!(
            "{session} is a session of iam/role/tools-role. This is about \
             iam/role/tools-role.\n## iam/role/tools-role\n"
        )),
        "{text}"
    );
    for other in [
        "arn:aws:sts::999999999999:assumed-role/tools-role/me",
        "arn:aws:sts::111122223333:assumed-role/tools/me",
    ] {
        let text = used_by(&copy, other);
        assert!(text.contains("Nothing in this copy is called"), "{text}");
    }
}

#[test]
fn what_is_in_a_bucket_is_a_part_and_not_a_version() {
    let mut bucket = resource("s3", "bucket", "files");
    bucket.arn = Some("arn:aws:s3:::files".into());
    let copy = Copy::write("ask-objects", vec![bucket], Status::Ok);
    let text = used_by(&copy, "arn:aws:s3:::files/*");
    assert!(
        text.starts_with(
            "`arn:aws:s3:::files/*` is part of s3/bucket/files. cloudlore did not read that \
             part. This is about all of s3/bucket/files.\n"
        ),
        "{text}"
    );
}

/// "Nothing has it" would be a guess about a text that cloudlore hid.
#[test]
fn find_says_that_hidden_values_are_not_searched() {
    let mut task = resource("ecs", "task-definition", "web");
    let env = json!({ "environment": [{ "name": "DB_HOST", "value": "[hidden]" }] });
    task.config.insert("DescribeTaskDefinition".into(), env);
    let line = "Not searched: hidden values, such as those of environment variables and DNS records. \
        1 resources have some, shown as `[hidden]`.\n";
    let all = vec![task, resource("sqs", "queue", "q")];
    let copy = Copy::write("ask-hidden", all, Status::Ok);
    for text in ["legacy-db.example.com", "web"] {
        let text = open(&copy).find(Some(text)).unwrap();
        assert!(text.contains(line), "{text}");
    }
    let copy = Copy::write(
        "ask-not-hidden",
        vec![resource("sqs", "queue", "q")],
        Status::Ok,
    );
    let text = open(&copy).find(Some("legacy-db.example.com")).unwrap();
    assert!(!text.contains("Not searched"), "{text}");
}

/// People copy these from a program or from its settings.
#[test]
fn an_address_leads_to_what_has_it() {
    let mut queue = resource("sqs", "queue", "jobs");
    queue.arn = Some("arn:aws:sqs:us-east-1:1:jobs".into());
    let mut bucket = resource("s3", "bucket", "my.files");
    bucket.arn = Some("arn:aws:s3:::my.files".into());
    let mut api = resource("apigatewayv2", "api", "orders");
    api.arn = Some("arn:aws:apigateway:us-east-1::/apis/abc123".into());
    let host = "db.x1.us-east-1.rds.amazonaws.com";
    let db = with(
        resource("rds", "db-instance", "db"),
        json!({"DescribeDBInstances": {"Endpoint": {"Address": host, "Port": 5432}}}),
        &[],
    );
    let function = with(
        resource("lambda", "function", "hook"),
        json!({"ListFunctionUrlConfigs": {"FunctionUrlConfigs": [
            {"FunctionUrl": "https://u1.lambda-url.us-east-1.on.aws/"}]}}),
        &[],
    );
    let web = with(
        resource("elbv2", "load-balancer", "web"),
        json!({"DescribeLoadBalancers": {"DNSName": "Web-1.us-east-1.elb.amazonaws.com"}}),
        &[],
    );
    // It sends requests to others, and their addresses are not its own.
    let mut site = with(
        resource("cloudfront", "distribution", "site"),
        json!({"Get": {"Origins": [{"DomainName": "web-1.us-east-1.elb.amazonaws.com"},
            {"DomainName": "gone.example.com"}]}}),
        &[],
    );
    link(&mut site, "routes_to", "arn:aws:elbv2:::load-balancer/web");
    link(&mut site, "routes_to", "gone.example.com");
    let all = vec![queue, bucket, api, db, function, web, site];
    let copy = Copy::write("ask-addresses", all, Status::Ok);
    for (address, expected) in [
        (
            "https://sqs.us-east-1.amazonaws.com/1/jobs",
            Some("sqs/queue/jobs"),
        ),
        ("https://sqs.eu-west-1.amazonaws.com/1/jobs", None),
        ("https://sqs.us-east-1.amazonaws.com/2/jobs", None),
        ("s3://my.files", Some("s3/bucket/my.files")),
        ("s3://my.files/a/b.txt", Some("s3/bucket/my.files")),
        ("s3://files/a", None),
        ("my.files.s3.amazonaws.com", Some("s3/bucket/my.files")),
        (
            "https://my.files.s3.us-east-1.amazonaws.com/a?x=1",
            Some("s3/bucket/my.files"),
        ),
        (
            "my.files.s3-website-us-east-1.amazonaws.com",
            Some("s3/bucket/my.files"),
        ),
        (
            "https://s3.us-east-1.amazonaws.com/my.files/a",
            Some("s3/bucket/my.files"),
        ),
        (
            "https://abc123.execute-api.us-east-1.amazonaws.com/prod/x",
            Some("apigatewayv2/api/orders"),
        ),
        (
            "https://abc123.execute-api.eu-west-1.amazonaws.com/prod",
            None,
        ),
        (host, Some("rds/db-instance/db")),
        (
            "postgres://db.x1.us-east-1.rds.amazonaws.com:5432/shop",
            Some("rds/db-instance/db"),
        ),
        (
            "u1.lambda-url.us-east-1.on.aws",
            Some("lambda/function/hook"),
        ),
        (
            "web-1.us-east-1.elb.amazonaws.com",
            Some("elbv2/load-balancer/web"),
        ),
        ("gone.example.com", None),
        ("postgres://user:pass@x/shop", None),
    ] {
        let text = used_by(&copy, address);
        match expected {
            Some(label) => {
                let note = format!("leads to {label}. This is about {label}.\n");
                assert!(text.contains(&note), "{address}: {text}");
                assert!(text.contains(&format!("## {label}\n")), "{address}: {text}");
                let text = open(&copy).find(Some(address)).unwrap();
                assert!(text.contains(&note), "{address}: {text}");
            }
            None => assert!(
                text.contains("Nothing in this copy is called"),
                "{address}: {text}"
            ),
        }
    }
}
