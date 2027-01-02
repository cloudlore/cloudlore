//! Policies that are about something, but not with its ARN.

use cloudlore_core::{RawResource, Status};
use serde_json::json;

use crate::common::{Copy, link, resource};
use crate::helpers::{
    ALL_BUT, MAYBE, PATH, WILD, allow, grant, open, parameter, section, show, sql, used_by,
};

/// See `GetParametersByPath` in the API reference of Systems Manager.
#[test]
fn a_right_to_a_path_is_one_to_every_parameter_below() {
    let to = |path: &str| format!("arn:aws:ssm:r:1:parameter/{path}");
    let deny = |name: &str, path: &str, actions: &str| {
        let mut role = resource("iam", "role", name);
        grant(&mut role, "denies_access_to", &to(path), actions);
        role
    };
    let all = vec![
        parameter("app/db/password"),
        parameter("app"),
        parameter("application/x"),
        // The path is also a parameter, so the link leads to that one.
        allow("reader", &to("app"), &format!("ssm:GetParameter, {PATH}")),
        allow("root", &to(""), "ssm:Get*"),
        allow("below", &to("app/db"), PATH),
        // Neither of these can read by path.
        allow("exact", &to("app"), "ssm:GetParameter"),
        allow("other", &to("ap"), PATH),
        deny("no-path", "app", PATH),
        deny("no-parameter", "app/db/password", "ssm:*"),
    ];
    let copy = Copy::write("ask-path", all, Status::Ok);
    let text = used_by(&copy, "/app/db/password");
    let by_path = |path: &str, who: &str| {
        format!(
            "- {PATH} on {} (policy in iam/role/{who}): iam/role/{who}",
            to(path)
        )
    };
    let mut found = section(&text, WILD);
    found.sort();
    let mut expected = [
        by_path("app", "reader"),
        by_path("", "root"),
        by_path("app/db", "below"),
    ];
    expected.sort();
    assert_eq!(found, expected, "{text}");
    let denied = section(&text, "Denied by policies, which wins:");
    assert_eq!(denied.len(), 2, "{text}");
    assert!(denied.contains(&by_path("app", "no-path")), "{text}");
    assert!(
        text.contains("A deny on the parameter itself does not stop `ssm:GetParametersByPath` on a path above it"),
        "{text}"
    );
    let text = used_by(&copy, "/application/x");
    assert_eq!(section(&text, WILD).len(), 1, "{text}");
    assert!(!text.contains("A deny on"), "{text}");
    let unused = open(&copy).unused(Some("parameter")).unwrap();
    assert_eq!(
        section(&unused, MAYBE),
        ["- ssm/parameter: /app/db/password, /application/x"]
    );
    let view = "SELECT maybe_used_by FROM unused WHERE name = '/app/db/password'";
    let view = sql(&copy, view).unwrap();
    assert!(
        view.contains("\n`role below,role reader,role root`\n"),
        "{view}"
    );
}

/// The same from the side of the role.
#[test]
fn a_role_that_may_read_a_path_shows_what_is_below() {
    let to = |path: &str| format!("arn:aws:ssm:r:1:parameter/{path}");
    let all = vec![
        parameter("app"),
        parameter("app/db"),
        allow("reader", &to("app"), &format!("ssm:GetParameter, {PATH}")),
        allow("star", &to("shop"), "ssm:GetParameters*"),
        allow("exact", &to("app"), "ssm:GetParameter"),
        allow("all", &to("app*"), PATH),
    ];
    let copy = Copy::write("ask-path-role", all, Status::Ok);
    let below = " and with `ssm:GetParametersByPath` all parameters below it";
    for (role, target) in [
        ("reader", Some("ssm/parameter//app")),
        ("star", Some("arn:aws:ssm:r:1:parameter/shop")),
        ("exact", None),
        // The wildcard says so already.
        ("all", None),
    ] {
        let text = show(&copy, &format!("role/{role}"));
        assert!(text.contains("Its policies allow:"), "{text}");
        match target {
            Some(target) => assert!(text.contains(&format!("{target}{below}")), "{text}"),
            None => assert!(!text.contains(below), "{text}"),
        }
    }
}

/// Whoever may read by path gets all that is below it. An exception for the parameter alone does not
/// change that, so it can still be in use.
#[test]
fn an_exception_for_a_parameter_does_not_stop_a_right_to_its_path() {
    let to = |path: &str| format!("arn:aws:ssm:r:1:parameter/{path}");
    let all_but = |except: &[&str], action: &str| {
        let mut role = resource("iam", "role", "reader");
        let except: Vec<String> = except.iter().map(|path| to(path)).collect();
        let detail = format!("{action} NotResource: {}", except.join(", "));
        grant(&mut role, ALL_BUT, "*", &detail);
        role
    };
    for (except, action, is_open) in [
        (&["app/db"][..], PATH, true),
        // The same with every path above it, so nothing is left to read it by.
        (&["app/db", "app"], PATH, false),
        (&["app/db"], "ssm:GetParameter", false),
    ] {
        let all = vec![parameter("app/db"), all_but(except, action)];
        let copy = Copy::write("ask-path-except", all, Status::Ok);
        let text = used_by(&copy, "/app/db");
        assert_eq!(
            text.contains("iam/role/reader"),
            is_open,
            "{except:?} {action}: {text}"
        );
        let unused = open(&copy).unused(Some("parameter")).unwrap();
        assert_eq!(
            unused.contains(MAYBE),
            is_open,
            "{except:?} {action}: {unused}"
        );
    }
}

/// The ARN of the whole, what a policy names, and an action.
const PARTS: [(&str, &str, &str); 31] = [
    (
        "states:r:1:stateMachine:orders",
        "states:r:1:execution:orders:*",
        "states:StopExecution",
    ),
    (
        "states:r:1:stateMachine:orders",
        "states:r:1:execution:orders:run-1",
        "states:StopExecution",
    ),
    (
        "states:r:1:stateMachine:orders",
        "states:r:1:execution:orders/map:*",
        "states:StopExecution",
    ),
    (
        "states:r:1:stateMachine:orders",
        "states:r:1:express:orders:*:*",
        "states:StartSyncExecution",
    ),
    (
        "states:r:1:stateMachine:orders",
        "states:r:1:mapRun:orders/map:*",
        "states:UpdateMapRun",
    ),
    (
        "states:r:1:stateMachine:orders",
        "states:*:*:execution:ord*",
        "states:StopExecution",
    ),
    (
        "states:r:1:stateMachine:orders",
        "states:r:1:stateMachine:ord*:live",
        "states:StartExecution",
    ),
    (
        "lambda:r:1:function:f-1",
        "lambda:*:*:function:f-*:live",
        "lambda:InvokeFunction",
    ),
    ("sns:r:1:news-1", "sns:*:*:news-*:*", "sns:Unsubscribe"),
    (
        "logs:r:1:log-group:/app/a",
        "logs:*:*:log-group:/app/*:log-stream:web*",
        "logs:PutLogEvents",
    ),
    ("s3:::files", "s3:::fi*/2026/*", "s3:GetObject"),
    (
        "dynamodb:r:1:table/orders",
        "dynamodb:*:*:table/ord*/index/by-day",
        "dynamodb:Query",
    ),
    (
        "dynamodb:r:1:table/orders",
        "dynamodb::1:global-table/orders",
        "dynamodb:UpdateGlobalTable",
    ),
    (
        "ecs:r:1:cluster/prod",
        "ecs:r:1:task/prod/*",
        "ecs:ExecuteCommand",
    ),
    (
        "ecs:r:1:cluster/prod",
        "ecs:r:1:container-instance/prod/*",
        "ecs:StartTask",
    ),
    (
        "ecs:r:1:service/prod/web",
        "ecs:r:1:task-set/prod/web/*",
        "ecs:DeleteTaskSet",
    ),
    (
        "ecs:r:1:service/prod/web",
        "ecs:r:1:service-deployment/prod/web/*",
        "ecs:StopServiceDeployment",
    ),
    (
        "ecs:r:1:service/prod/web",
        "ecs:r:1:service-revision/prod/web/*",
        "ecs:TagResource",
    ),
    (
        "apigateway:r::/restapis/abc",
        "apigateway:r::/restapis/abc/resources/*",
        "apigateway:PUT",
    ),
    (
        "apigateway:r::/restapis/abc",
        "apigateway:r::/restapis/abc/*",
        "apigateway:PUT",
    ),
    (
        "apigateway:r::/domainnames/abc.example.com",
        "apigateway:r::/domainnames/abc.example.com/apimappings/*",
        "apigateway:*",
    ),
    (
        "apigateway:r::/domainnames/abc.example.com",
        "apigateway:*::/domainnames/abc*/basepathmappings/a",
        "apigateway:PATCH",
    ),
    (
        "apigateway:r::/restapis/abc",
        "execute-api:r:1:*/prod/GET/*",
        "execute-api:Invoke",
    ),
    (
        "apigateway:r::/apis/abc/stages/prod",
        "execute-api:r:1:*",
        "execute-api:Invoke",
    ),
    (
        "rds:r:1:db:orders",
        "rds-db:r:1:dbuser:*/app",
        "rds-db:connect",
    ),
    (
        "secretsmanager:r:1:secret:mail-AbCdEf",
        "secretsmanager:*:*:secret:ma*-??????",
        "secretsmanager:GetSecretValue",
    ),
    (
        "cloudformation:r:1:stack/shop/123",
        "cloudformation:*:*:stack/shop*/*",
        "cloudformation:UpdateStack",
    ),
    (
        "events:r:1:rule/bus/nightly",
        "events:*:*:rule/bus/*",
        "events:PutTargets",
    ),
    (
        "ecs:r:1:service/prod/web",
        "ecs:r:1:task/prod/*",
        "ecs:ExecuteCommand",
    ),
    (
        "ecr:r:1:repository/shop/web",
        "ecr:*:*:repository/shop/*",
        "ecr:GetDownloadUrlForLayer",
    ),
    (
        "acm:r:1:certificate/abc",
        "acm:*:*:certificate/a*",
        "acm:DeleteCertificate",
    ),
];

/// One for each kind of ARN that names something without an entry of its own in the copy.
#[test]
fn a_policy_about_a_part_is_shown_at_the_whole() {
    for (number, (whole, part, action)) in PARTS.into_iter().enumerate() {
        let mut kinds = vec![("x", format!("arn:aws:{whole}"))];
        // Same start, but something else.
        kinds.push((
            "y",
            format!("arn:aws:{whole}")
                .replace("orders", "o")
                .replace("prod", "test")
                .replace("abc", "xyz")
                .replace("f-1", "g")
                .replace("news-1", "old")
                .replace("/app/a", "/b")
                .replace("files", "logs")
                .replace("mail", "post")
                .replace("shop", "x")
                .replace("bus", "z"),
        ));
        let mut all: Vec<RawResource> = kinds
            .iter()
            .map(|(name, arn)| {
                let mut one = resource(whole.split(':').next().unwrap(), "thing", name);
                one.arn = Some(arn.clone());
                one
            })
            .collect();
        let to = format!("arn:aws:{part}");
        all.push(allow("app", &to, action));
        let copy = Copy::write(&format!("ask-part-{number}"), all, Status::Ok);
        let text = used_by(&copy, "thing/x");
        assert!(text.contains(WILD), "{part}: {text}");
        let line = section(&text, WILD);
        assert!(line.len() == 1 && line[0].contains(part), "{part}: {text}");
        let view = "SELECT maybe_used_by FROM unused WHERE name = 'x'";
        assert!(sql(&copy, view).unwrap().contains("role app"), "{part}");
        // Every API and database of the region fits these.
        if !part.contains("execute-api") && !part.starts_with("rds-db") {
            let text = used_by(&copy, "thing/y");
            assert!(text.contains("No policy of a role"), "{part}: {text}");
        }
    }
}

/// AWS checks a login to an instance against the cluster, and a call to a stage against the API.
#[test]
fn a_policy_for_the_whole_is_shown_at_its_parts() {
    let mut cluster = resource("rds", "db-cluster", "shop");
    cluster.arn = Some("arn:aws:rds:r:1:cluster:shop".into());
    let mut instance = resource("rds", "db-instance", "shop-1");
    instance.arn = Some("arn:aws:rds:r:1:db:shop-1".into());
    link(&mut instance, "member_of", "arn:aws:rds:r:1:cluster:shop");
    let api_arn = "arn:aws:apigateway:r::/apis/a1";
    let mut api = resource("apigatewayv2", "api", "a1");
    api.arn = Some(api_arn.into());
    let stage = |name: &str| {
        let mut stage = resource("apigatewayv2", "stage", name);
        stage.arn = Some(format!("{api_arn}/stages/{name}"));
        link(&mut stage, "member_of", api_arn);
        stage
    };
    let mut deny = resource("iam", "role", "deny-prod");
    let detail = "execute-api:Invoke only on /prod/*";
    grant(&mut deny, "denies_access_to", api_arn, detail);
    let all = vec![
        stage("prod"),
        stage("dev"),
        cluster,
        instance,
        api,
        allow(
            "db",
            "arn:aws:rds:r:1:cluster:shop",
            "rds-db:connect only on /app",
        ),
        // Not a login.
        allow(
            "admin",
            "arn:aws:rds:r:1:cluster:shop",
            "rds:ModifyDBCluster",
        ),
        allow("calls-all", api_arn, "execute-api:Invoke"),
        allow(
            "calls-prod",
            api_arn,
            "execute-api:Invoke only on /prod/GET/*",
        ),
        allow("calls-p", api_arn, "execute-api:Invoke only on /p*/x"),
        // A wildcard also covers slashes.
        allow("calls-any", api_arn, "execute-api:Invoke only on /*/GET/x"),
        allow("changes", api_arn, "apigateway:PATCH"),
        deny,
    ];
    let copy = Copy::write("ask-whole", all, Status::Ok);
    let example = |name: &str, kind: &str| {
        let query = format!(
            "SELECT DISTINCT from_name FROM access a WHERE EXISTS (SELECT 1 FROM policy_arns p \
             JOIN resources r ON r.arn GLOB p.arn WHERE p.to_ref = a.to_ref AND \
             p.actions = a.actions AND r.type = '{kind}' AND r.name = '{name}') ORDER BY 1"
        );
        let found = sql(&copy, &query).unwrap();
        let lines = found.lines().skip(1).map(str::to_owned);
        lines
            .take_while(|line| !line.contains(" row"))
            .collect::<Vec<_>>()
    };
    let title = "Allowed by policies that name or match it:";
    for (kind, name, expected) in [
        ("db-instance", "shop-1", &["db"][..]),
        (
            "stage",
            "prod",
            &["calls-all", "calls-any", "calls-p", "calls-prod"],
        ),
        ("stage", "dev", &["calls-all", "calls-any"]),
    ] {
        let text = used_by(&copy, &format!("{kind}/{name}"));
        let mut who: Vec<String> = section(&text, title)
            .iter()
            .map(|line| line.rsplit('/').next().unwrap().to_owned())
            .collect();
        who.sort();
        assert_eq!(who, expected, "{text}");
        assert!(!text.contains("No policy of a role"), "{text}");
        assert_eq!(example(name, kind), expected);
        // The answer names what the policy is about.
        let whole = if kind == "stage" {
            api_arn
        } else {
            "cluster:shop"
        };
        assert!(section(&text, title)[0].contains(whole), "{text}");
    }
    let denied = "Denied by policies, which wins:";
    assert_eq!(section(&used_by(&copy, "stage/prod"), denied).len(), 1);
    assert!(!used_by(&copy, "stage/dev").contains(denied));
}

/// Who may send events to a bus starts its rules. Who may only change the bus does not.
#[test]
fn a_rule_shows_who_can_send_events_to_its_bus() {
    let bus_arn = "arn:aws:events:r:1:event-bus/shop";
    let mut bus = resource("events", "event-bus", "shop");
    bus.arn = Some(bus_arn.into());
    let mut rule = resource("events", "rule", "paid");
    rule.arn = Some("arn:aws:events:r:1:rule/shop/paid".into());
    link(&mut rule, "member_of", bus_arn);
    rule.config.insert(
        "ListRules".into(),
        json!({"EventPattern": {"source": ["shop"]}}),
    );
    // No event starts this one.
    let mut nightly = resource("events", "rule", "nightly");
    nightly.arn = Some("arn:aws:events:r:1:rule/shop/nightly".into());
    let schedule = json!({"ScheduleExpression": "rate(1 day)"});
    nightly.config.insert("ListRules".into(), schedule);
    link(&mut nightly, "member_of", bus_arn);
    let mut deny = resource("iam", "role", "deny");
    grant(&mut deny, "denies_access_to", bus_arn, "events:PutEvents");
    let all = vec![
        bus,
        rule,
        nightly,
        allow("all-but-this", bus_arn, "NotAction: events:Put*, sqs:*"),
        allow("all-but-tags", bus_arn, "NotAction: events:TagResource"),
        allow("sends", bus_arn, "events:PutEvents"),
        allow("puts", bus_arn, "events:DescribeEventBus, events:Put*"),
        allow("tags", bus_arn, "events:TagResource"),
        allow(
            "any-bus",
            "arn:aws:events:r:1:event-bus/*",
            "events:PutEvents",
        ),
        allow(
            "any-tags",
            "arn:aws:events:r:1:event-bus/*",
            "events:TagResource",
        ),
        allow(
            "other",
            "arn:aws:events:r:1:event-bus/x*",
            "events:PutEvents",
        ),
        deny,
    ];
    let copy = Copy::write("ask-event-rule", all, Status::Ok);
    let text = used_by(&copy, "rule/paid");
    let who = |title: &str| {
        let lines = section(&text, title);
        let name = |line: &String| line.rsplit('/').next().unwrap().to_owned();
        let mut names: Vec<String> = lines.iter().map(name).collect();
        names.sort();
        names
    };
    let named = "Allowed by policies that name or match it:";
    assert_eq!(who(named), ["all-but-tags", "puts", "sends"], "{text}");
    assert_eq!(who(WILD), ["any-bus"], "{text}");
    assert_eq!(who("Denied by policies, which wins:"), ["deny"], "{text}");
    assert!(!text.contains("DescribeEventBus"), "{text}");
    let query = "SELECT DISTINCT from_name FROM access a WHERE EXISTS (SELECT 1 FROM policy_arns p \
         JOIN resources r ON r.arn GLOB p.arn WHERE p.to_ref = a.to_ref AND \
         p.actions = a.actions AND r.type = 'rule') ORDER BY 1";
    let found = sql(&copy, query).unwrap();
    let names: Vec<&str> = found.lines().skip(1).take(4).collect();
    let expected = ["all-but-tags", "any-bus", "puts", "sends"];
    assert_eq!(names, expected, "{found}");
    let text = used_by(&copy, "rule/nightly");
    assert!(!text.contains("PutEvents"), "{text}");
}

/// Another account can start a rule through the policy of its bus, and call a stage through that of its
/// API. No role of this account shows that.
#[test]
fn the_own_policy_of_the_whole_is_shown_at_its_parts() {
    let bus_arn = "arn:aws:events:r:1:event-bus/shop";
    let api_arn = "arn:aws:apigateway:r::/restapis/a1";
    let whole = |service: &str, kind: &str, name: &str, arn: &str, statements| {
        let mut one = resource(service, kind, name);
        one.arn = Some(arn.into());
        let policy = json!({ "Policy": { "Statement": statements } });
        one.config.insert("Get".into(), policy);
        one
    };
    let part = |service: &str, kind: &str, name: &str, whole: &str| {
        let mut one = resource(service, kind, name);
        one.arn = Some(format!("{whole}/{kind}/{name}"));
        link(&mut one, "member_of", whole);
        one
    };
    let statement = |who: &str, actions: serde_json::Value, resource: &str| json!({"Effect": "Allow", "Principal": {"AWS": who}, "Action": actions, "Resource": resource});
    let other = json!({"Effect": "Allow", "Principal": "*", "NotAction": "events:Put*", "Resource": bus_arn});
    let but_tags = json!({"Effect": "Allow", "Principal": {"AWS": "777"}, "NotAction": ["events:TagResource"]});
    let bus = whole(
        "events",
        "event-bus",
        "shop",
        bus_arn,
        json!([
            statement("222", json!("events:PutEvents"), bus_arn),
            statement(
                "333",
                json!(["events:DescribeRule", "events:put*"]),
                bus_arn
            ),
            statement("444", json!("events:DescribeRule"), bus_arn),
            other,
            but_tags,
            json!({"Effect": "Deny", "Principal": {"AWS": "888"}, "Action": "events:PutEvents", "Resource": bus_arn}),
            // The right to change the rules of this bus
            statement(
                "999",
                json!(["events:PutRule", "events:DeleteRule"]),
                &format!("{bus_arn}/rule/*")
            ),
            statement(
                "555",
                json!("events:DeleteRule"),
                &format!("{bus_arn}/rule/other")
            ),
            json!({"Effect": "Allow", "Principal": {"AWS": "101"}, "Action": "events:DeleteRule", "NotResource": bus_arn}),
        ]),
    );
    let call = |stage: &str| format!("arn:aws:execute-api:r:1:a1/{stage}/GET/x");
    let api = whole(
        "apigateway",
        "rest-api",
        "a1",
        api_arn,
        json!([
            statement("222", json!("execute-api:Invoke"), &call("prod")),
            statement("333", json!("execute-api:*"), &call("*")),
            statement("444", json!("execute-api:Invoke"), &call("test")),
            statement("555", json!("execute-api:Invoke"), "execute-api:/prod/*"),
            statement("666", json!("*"), "*"),
            statement(
                "777",
                json!("execute-api:Invoke"),
                "arn:aws:execute-api:r:1:*"
            ),
            json!({"Effect": "Allow", "Principal": {"AWS": "888"}, "Action": "execute-api:Invoke", "NotResource": call("prod")}),
        ]),
    );
    let mut rule = part("events", "rule", "paid", bus_arn);
    let pattern = json!({"EventPattern": {"source": ["shop"]}});
    rule.config.insert("ListRules".into(), pattern);
    let mut nightly = part("events", "rule", "nightly", bus_arn);
    let schedule = json!({"ScheduleExpression": "rate(1 day)"});
    nightly.config.insert("ListRules".into(), schedule);
    let stage = part("apigateway", "stage", "prod", api_arn);
    let copy = Copy::write(
        "ask-own-policy-of-whole",
        vec![bus, api, rule, nightly, stage],
        Status::Ok,
    );
    for (name, of, shown, not_shown) in [
        (
            "rule/paid",
            "events/event-bus/shop",
            &["222", "333", "777", "888", "999", "101"][..],
            ["444", "NotAction\":\"events:Put", "rule/other"],
        ),
        (
            "stage/prod",
            "apigateway/rest-api/a1",
            &["222", "333", "555", "666", "777", "888"],
            ["444", "/test/", "events"],
        ),
    ] {
        let text = used_by(&copy, name);
        let line = text
            .lines()
            .find(|line| line.starts_with("Settings that also give access"));
        let line = line.unwrap_or_else(|| panic!("{text}"));
        assert!(line.contains(of), "{line}");
        for who in shown {
            assert!(line.contains(who), "{who}: {line}");
        }
        for who in not_shown {
            assert!(!line.contains(who), "{who}: {line}");
        }
    }
    // No event starts this one, but others can change it.
    let text = used_by(&copy, "rule/nightly");
    assert!(
        text.contains("\"999\"") && text.contains("\"101\""),
        "{text}"
    );
    assert!(!text.contains("PutEvents"), "{text}");
}

/// The rest of a long policy is in the file of what has it.
#[test]
fn a_policy_that_is_cut_names_its_own_file() {
    let bus_arn = "arn:aws:events:r:1:event-bus/shop";
    let mut bus = resource("events", "event-bus", "shop");
    bus.arn = Some(bus_arn.into());
    let one = |n: usize| {
        json!({"Sid": format!("statement-number-{n}"), "Effect": "Allow", "Principal": {"AWS": n.to_string()},
            "Action": "events:PutEvents", "Resource": bus_arn})
    };
    let all: Vec<_> = (0..200).map(one).collect();
    let policy = json!({ "Policy": { "Statement": all } });
    bus.config.insert("Get".into(), policy);
    let mut rule = resource("events", "rule", "paid");
    link(&mut rule, "member_of", bus_arn);
    let pattern = json!({"EventPattern": {"source": ["shop"]}});
    rule.config.insert("ListRules".into(), pattern);
    let copy = Copy::write("ask-cut-policy", vec![bus, rule], Status::Ok);
    let text = used_by(&copy, "rule/paid");
    let cut = text
        .lines()
        .find(|line| line.starts_with("CUT HERE"))
        .unwrap();
    assert!(cut.contains("event-bus") && !cut.contains("paid"), "{cut}");
}

/// Two services in different clusters can have the same short ARN, and a policy names both.
#[test]
fn a_policy_names_each_resource_with_its_arn() {
    let arn = "arn:aws:ecs:r:1:service/web";
    let service = |cluster: &str| {
        let mut one = resource("ecs", "service", cluster);
        one.arn = Some(arn.into());
        one.unique_id = Some(format!("arn:aws:ecs:r:1:service/{cluster}/web"));
        one
    };
    let all = vec![
        service("a"),
        service("b"),
        allow("x", arn, "ecs:UpdateService"),
    ];
    let copy = Copy::write("ask-same-arn", all, Status::Ok);
    for name in ["service/a", "service/b"] {
        let text = used_by(&copy, name);
        let found = section(&text, "Allowed by policies that name or match it:");
        assert_eq!(found.len(), 1, "{text}");
        // The ID in the line above has the cluster in it, and AWS does not know that one.
        assert!(text.contains(&format!("AWS calls it {arn}\n")), "{text}");
        assert!(show(&copy, name).contains(&format!("AWS calls it {arn}\n")));
    }
    assert!(!show(&copy, "role/x").contains("AWS calls it"));
}

/// These two policies are in most accounts, and say nothing about disks and addresses.
#[test]
fn a_policy_for_other_things_does_not_hide_what_is_unused() {
    let server = "ec2:DescribeInstances, ssm:DescribeAssociation, ssm:GetParameter, \
                  ssm:PutInventory, ssmmessages:OpenDataChannel";
    let network = "ec2:CreateNetworkInterface, ec2:DescribeNetworkInterfaces, ec2:DescribeSubnets, \
                   ec2:DeleteNetworkInterface, ec2:AssignPrivateIpAddresses, \
                   ec2:UnassignPrivateIpAddresses";
    let of = |kind: &str| {
        let mut one = resource("ec2", kind, kind);
        one.arn = Some(format!("arn:aws:ec2:r:1:{kind}/{kind}"));
        one
    };
    let kinds = [
        "volume",
        "address",
        "vpc",
        "security-group",
        "network-interface",
    ];
    let all = || kinds.iter().map(|kind| of(kind)).collect::<Vec<_>>();
    for (number, (actions, maybe)) in [
        (server, &[][..]),
        (network, &["network-interface"]),
        ("ssm:StartSession", &[]),
        ("ec2:*", &kinds),
        ("ec2:DeleteVolume, ec2:AttachVolume", &kinds),
    ]
    .into_iter()
    .enumerate()
    {
        let mut all = all();
        all.push(allow("r", "*", actions));
        let copy = Copy::write(&format!("ask-other-things-{number}"), all, Status::Ok);
        for kind in kinds {
            let query = format!("SELECT maybe_used_by FROM unused WHERE type = '{kind}'");
            let found = sql(&copy, &query).unwrap();
            let expected = maybe.contains(&kind);
            assert_eq!(
                found.contains("role r"),
                expected,
                "{actions} {kind}: {found}"
            );
        }
    }
    let mut server = resource("ec2", "instance", "server");
    server.arn = Some("arn:aws:ec2:r:1:instance/server".into());
    let all = vec![server, of("volume"), allow("r", "*", "ssm:StartSession")];
    let copy = Copy::write("ask-session", all, Status::Ok);
    let found = sql(
        &copy,
        "SELECT maybe_used_by FROM unused WHERE type = 'instance'",
    )
    .unwrap();
    assert!(found.contains("role r"), "{found}");
    assert!(used_by(&copy, "volume/volume").contains("No policy of a role"));

    let all = vec![of("volume"), of("security-group"), allow("r", "*", network)];
    let copy = Copy::write("ask-interface", all, Status::Ok);
    let text = used_by(&copy, "volume/volume");
    assert!(!text.contains("Interface"), "{text}");
    // Whoever may make an interface can give it any group.
    let text = used_by(&copy, "security-group/security-group");
    assert!(text.contains("ec2:CreateNetworkInterface"), "{text}");
}

/// An access point has a bucket behind it, a proxy a database, and the ID of a task a cluster and a
/// service. None of these is in the copy.
#[test]
fn a_policy_that_can_lead_anywhere_is_named() {
    let mut bucket = resource("s3", "bucket", "files");
    bucket.arn = Some("arn:aws:s3:::files".into());
    let mut db = resource("rds", "db-instance", "db");
    db.arn = Some("arn:aws:rds:r:1:db:db".into());
    let point = "arn:aws:s3:r:1:accesspoint/shared/object/*";
    let proxy = "arn:aws:rds-db:r:1:dbuser:prx-1/app";
    let mut cluster = resource("ecs", "cluster", "prod");
    cluster.arn = Some("arn:aws:ecs:r:1:cluster/prod".into());
    let mut service = resource("ecs", "service", "web");
    service.arn = Some("arn:aws:ecs:r:1:service/prod/web".into());
    let task = "arn:aws:ecs:r:1:task/0a1b";
    let all = vec![
        bucket,
        db,
        cluster,
        service,
        resource("sqs", "queue", "q"),
        allow("a", point, "s3:GetObject"),
        allow("b", proxy, "rds-db:connect"),
        allow("c", task, "ecs:ExecuteCommand"),
    ];
    let copy = Copy::write("ask-anywhere", all, Status::Ok);
    // Nothing says that somebody uses these, and nothing says that nobody does.
    let unused = open(&copy).unused(None).unwrap();
    for line in [
        "- s3/bucket: files",
        "- ecs/cluster: prod",
        "- ecs/service: web",
    ] {
        assert!(
            section(&unused, MAYBE).contains(&line.to_owned()),
            "{line}: {unused}"
        );
    }
    for (name, arn, who) in [
        ("files", point, "a"),
        ("db-instance/db", proxy, "b"),
        ("cluster/prod", task, "c"),
        ("service/web", task, "c"),
    ] {
        let text = used_by(&copy, name);
        let line = format!("(policy in iam/role/{who})");
        let title = "UNKNOWN whether these lead to it, because this copy does not have what is behind them:";
        let found = section(&text, title);
        assert!(
            found.len() == 1 && found[0].contains(arn) && found[0].contains(&line),
            "{text}"
        );
        assert!(!text.contains("No policy of a role"), "{text}");
    }
    assert!(!used_by(&copy, "queue/q").contains("UNKNOWN whether"));
}
