//! The built-in link rules on small made-up accounts. Each has what a link must not lead to next to
//! what it must lead to: the same name in another region, account or type, and a longer name.

use super::built_in::Real;
use super::*;

const ACCOUNT: &str = "111122223333";

/// A resource in the region and account of its ARN.
fn of(real: &Real, id: &str, name: &str, arn: &str, config: Value) -> Found {
    let mut found = real.sample(id, name, arn, Vec::new(), config);
    let parts: Vec<&str> = arn.split(':').collect();
    if !parts[3].is_empty() {
        found.resource.region = parts[3].into();
    }
    if !parts[4].is_empty() {
        found.resource.account = parts[4].into();
    }
    found
}

fn here(service: &str, rest: &str) -> String {
    format!("arn:aws:{service}:us-east-1:{ACCOUNT}:{rest}")
}

fn inside(mut found: Found, parent: &str) -> Found {
    found.parent = Some(FoundLink {
        kind: "member_of".into(),
        to_ref: parent.into(),
        source_field: String::new(),
        detail: String::new(),
        by_wildcard: false,
    });
    found
}

/// One with this name, one in another region, one in another account, and one with a longer name.
fn groups(real: &Real, name: &str) -> Vec<Found> {
    let arns = [
        here("logs", &format!("log-group:{name}")),
        format!("arn:aws:logs:eu-west-1:{ACCOUNT}:log-group:{name}"),
        format!("arn:aws:logs:us-east-1:999999999999:log-group:{name}"),
        here("logs", &format!("log-group:{name}-2")),
    ];
    let group = |arn: &String| {
        let name = arn.split_once("log-group:").unwrap().1;
        of(real, "logs/log-group", name, arn, json!({}))
    };
    arns.iter().map(group).collect()
}

/// The links of the first resource of this kind, as "target (detail)".
fn from_first(real: &Real, kind: &str, mut all: Vec<Found>) -> Vec<String> {
    real.connect(&mut all);
    let links = all.remove(0).resource.links.into_iter();
    let links = links.filter(|link| link.kind == kind);
    let mut links: Vec<String> = links
        .map(|link| match link.detail.as_str() {
            "" => link.to_ref,
            detail => format!("{} ({detail})", link.to_ref),
        })
        .collect();
    links.sort();
    links
}

#[test]
fn a_log_group_that_aws_named_belongs_to_what_writes_to_it() {
    let real = Real::new();
    let api = "arn:aws:apigateway:us-east-1::/restapis/a1";
    let socket = "arn:aws:apigateway:us-east-1::/apis/w1";
    let role = format!("arn:aws:iam::{ACCOUNT}:role/logs");
    let eks = |on: bool| {
        json!({"DescribeCluster": {"cluster": {"logging": {"clusterLogging": [
            {"types": ["audit", "api"], "enabled": on},
            {"types": ["scheduler"], "enabled": false},
        ]}}}})
    };
    let insights = |value: &str| json!({"DescribeClusters": {"settings": [{"name": "containerInsights", "value": value}]}});
    let stage =
        |level: &str| json!({"GetStages": {"methodSettings": {"*/*": {"loggingLevel": level}}}});
    let routes =
        |level: &str| json!({"GetStages": {"defaultRouteSettings": {"loggingLevel": level}}});
    let exports = |call: &str, logs: Value| json!({call: {"EnabledCloudwatchLogsExports": logs}});
    let topic = |config: Value| json!({"GetTopicAttributes": {"Attributes": config}});
    // (type, ARN, parent, log group, settings that write to it, settings that do not)
    let cases = [
        (
            "rds/db-instance",
            here("rds", "db:prod"),
            "",
            "/aws/rds/instance/prod/postgresql",
            exports("DescribeDBInstances", json!(["postgresql"])),
            exports("DescribeDBInstances", json!(["upgrade"])),
        ),
        (
            "rds/db-cluster",
            here("rds", "cluster:prod"),
            "",
            "/aws/rds/cluster/prod/audit",
            exports("DescribeDBClusters", json!(["audit"])),
            exports("DescribeDBClusters", json!([])),
        ),
        (
            "rds/db-cluster",
            here("rds", "cluster:prod"),
            "",
            "/aws/docdb/prod/audit",
            exports("DescribeDBClusters", json!(["audit"])),
            exports("DescribeDBClusters", json!(["profiler"])),
        ),
        (
            "eks/cluster",
            here("eks", "cluster/prod"),
            "",
            "/aws/eks/prod/cluster",
            eks(true),
            eks(false),
        ),
        (
            "ecs/cluster",
            here("ecs", "cluster/prod"),
            "",
            "/aws/ecs/containerinsights/prod/performance",
            insights("enabled"),
            insights("disabled"),
        ),
        (
            "apigateway/stage",
            format!("{api}/stages/prod"),
            api,
            "API-Gateway-Execution-Logs_a1/prod",
            stage("ERROR"),
            stage("OFF"),
        ),
        (
            "apigatewayv2/stage",
            format!("{socket}/stages/prod"),
            socket,
            "/aws/apigateway/w1/prod",
            routes("INFO"),
            routes("OFF"),
        ),
        (
            "sns/topic",
            here("sns", "prod"),
            "",
            "sns/us-east-1/111122223333/prod",
            topic(json!({"SQSSuccessFeedbackRoleArn": role})),
            topic(json!({"SQSFailureFeedbackRoleArn": role})),
        ),
        (
            "sns/topic",
            here("sns", "prod"),
            "",
            "sns/us-east-1/111122223333/prod/Failure",
            topic(json!({"LambdaFailureFeedbackRoleArn": role})),
            topic(json!({"LambdaSuccessFeedbackRoleArn": role})),
        ),
    ];
    for (id, arn, parent, group, on, off) in cases {
        let links = |config: Value| {
            let mut own = of(&real, id, "prod", &arn, config);
            if !parent.is_empty() {
                own = inside(own, parent);
            }
            let mut all = vec![own];
            all.extend(groups(&real, group));
            from_first(&real, "logs_to", all)
        };
        let expected = here("logs", &format!("log-group:{group}"));
        assert_eq!(links(on), [expected], "{id}");
        assert_eq!(links(off), [""; 0], "{id} without the setting");
    }
}

#[test]
fn an_image_below_the_prefix_of_a_cache_rule_needs_the_rule() {
    let real = Real::new();
    let registry = "111122223333.dkr.ecr.us-east-1.amazonaws.com";
    let rule = |prefix: &str| {
        let arn = here("ecr", &format!("pull-through-cache-rule/{prefix}"));
        let mut rule = of(
            &real,
            "ecr/pull-through-cache-rule",
            prefix,
            &arn,
            json!({}),
        );
        rule.refs = vec![format!("{registry}/{prefix}/")];
        rule
    };
    let hub = here("ecr", "pull-through-cache-rule/hub");
    let deeper = here("ecr", "pull-through-cache-rule/hub/library");
    for (image, expected) in [
        (format!("{registry}/hub/nginx:1"), Some(&hub)),
        (
            format!("{registry}/hub/library/nginx@sha256:ab"),
            Some(&deeper),
        ),
        (
            "111122223333.dkr-ecr.us-east-1.on.aws/hub/nginx:1".to_owned(),
            Some(&hub),
        ),
        (format!("{registry}/hub-2/nginx:1"), None),
        (format!("{registry}/hub:1"), None),
        (format!("{registry}/my/hub/nginx:1"), None),
        (
            registry.replace("us-east-1", "eu-west-1") + "/hub/nginx:1",
            None,
        ),
        (registry.replace("1111", "9999") + "/hub/nginx:1", None),
        ("hub/nginx:1".to_owned(), None),
    ] {
        let image_of = json!({"DescribeTaskDefinition": {"taskDefinition": {"containerDefinitions": [{"image": image}]}}});
        let arn = here("ecs", "task-definition/web:1");
        let task = of(&real, "ecs/task-definition", "web:1", &arn, image_of);
        let links = from_first(
            &real,
            "reads_from",
            vec![task, rule("hub"), rule("hub/library")],
        );
        assert_eq!(links, Vec::from_iter(expected.cloned()), "{image}");
    }
}

#[test]
fn an_app_leads_to_the_provider_in_its_own_pool() {
    let real = Real::new();
    let provider = |pool: &str, name: &str| {
        let arn = here("cognito-idp", &format!("identityprovider/{pool}/{name}"));
        let config = json!({"DescribeIdentityProvider": {"IdentityProvider": {"UserPoolId": pool, "ProviderName": name}}});
        of(&real, "cognito-idp/identity-provider", name, &arn, config)
    };
    let config = json!({"DescribeUserPoolClient": {"UserPoolClient": {
        "UserPoolId": "us-east-1_A", "SupportedIdentityProviders": ["COGNITO", "Google", "Gone"],
    }}});
    let arn = here("cognito-idp", "userpool/us-east-1_A/client/c1");
    let all = vec![
        of(&real, "cognito-idp/user-pool-client", "c1", &arn, config),
        provider("us-east-1_B", "Google"),
        provider("us-east-1_A", "Google"),
        provider("us-east-1_A", "GoogleWorkspace"),
    ];
    let own = here("cognito-idp", "identityprovider/us-east-1_A/Google");
    let expected = [format!("{own} (to sign people in)")];
    assert_eq!(from_first(&real, "invokes", all), expected);
}

fn alarm(real: &Real, fields: &Value) -> Found {
    let config = json!({"DescribeAlarms": fields});
    of(
        real,
        "cloudwatch/alarm",
        "a",
        &here("cloudwatch", "alarm:a"),
        config,
    )
}

#[test]
fn an_alarm_on_a_web_acl_goes_by_the_name_for_metrics() {
    let real = Real::new();
    let acl = |arn: &str, name: &str, metric: &str| {
        let config = json!({"GetWebACL": {"WebACL": {"VisibilityConfig": {"MetricName": metric}}}});
        of(&real, "wafv2/web-acl", name, arn, config)
    };
    let regional = here("wafv2", "regional/webacl/shop/1");
    let everywhere = here("wafv2", "global/webacl/shop/2");
    let abroad = regional.replace("us-east-1", "eu-west-1");
    for (region, expected) in [(Some("us-east-1"), &regional), (None, &everywhere)] {
        let mut dimensions = vec![json!({"Name": "WebACL", "Value": "shop-metrics"})];
        dimensions.extend(region.map(|region| json!({"Name": "Region", "Value": region})));
        let fields = json!({"Namespace": "AWS/WAFV2", "MetricName": "BlockedRequests", "Dimensions": dimensions});
        let mut global = acl(&everywhere, "shop", "shop-metrics");
        global.resource.region = "global".into();
        let all = vec![
            alarm(&real, &fields),
            acl(&regional, "shop", "shop-metrics"),
            global,
            acl(&abroad, "shop", "shop-metrics"),
            // Its name is what the other one has for its metrics.
            acl(
                &here("wafv2", "regional/webacl/shop-metrics/3"),
                "shop-metrics",
                "other",
            ),
        ];
        assert_eq!(
            from_first(&real, "watches", all),
            [expected.as_str()],
            "{region:?}"
        );
    }
}

#[test]
fn an_alarm_on_a_metric_filter_watches_its_log_group() {
    let real = Real::new();
    let group = |name: &str, region: &str, namespace: &str, metric: &str| {
        let arn = format!("arn:aws:logs:{region}:{ACCOUNT}:log-group:{name}");
        let change = json!([{"metricNamespace": namespace, "metricName": metric}]);
        let config = json!({"DescribeMetricFilters": [{"metricTransformations": change}]});
        of(&real, "logs/log-group", name, &arn, config)
    };
    let metric = json!({"Namespace": "Shop", "MetricName": "errors"});
    for fields in [
        metric.clone(),
        json!({"Metrics": [
            {"Id": "a", "MetricStat": {"Metric": metric}},
            {"Id": "b", "Expression": "a * 2"},
        ]}),
    ] {
        let all = vec![
            alarm(&real, &fields),
            group("app", "us-east-1", "Shop", "errors"),
            group("other-metric", "us-east-1", "Shop", "errors2"),
            group("other-namespace", "us-east-1", "Shop2", "errors"),
            group("abroad", "eu-west-1", "Shop", "errors"),
            // Only its name is like the metric.
            group("errors", "us-east-1", "Shop", "sales"),
        ];
        let expected = here("logs", "log-group:app") + " (through a metric filter)";
        assert_eq!(from_first(&real, "watches", all), [expected], "{fields}");
    }
}

#[test]
fn an_alarm_with_its_actions_off_does_not_invoke_them() {
    let real = Real::new();
    let topic = here("sns", "ops");
    for (on, invoked, mentioned) in [(true, 1, 0), (false, 0, 1)] {
        let all = || {
            let fields = json!({"ActionsEnabled": on, "AlarmActions": [topic]});
            vec![
                alarm(&real, &fields),
                of(&real, "sns/topic", "ops", &topic, json!({})),
            ]
        };
        assert_eq!(from_first(&real, "invokes", all()).len(), invoked, "{on}");
        assert_eq!(
            from_first(&real, "mentions", all()).len(),
            mentioned,
            "{on}"
        );
    }
}

#[test]
fn a_stream_does_not_send_to_what_is_off() {
    let real = Real::new();
    let config = |backup: &str, on: bool| {
        json!({"DescribeDeliveryStream": {"DeliveryStreamDescription": {"Destinations": [{
            "ExtendedS3DestinationDescription": {
                "BucketARN": "arn:aws:s3:::main",
                "S3BackupMode": backup,
                "S3BackupDescription": {"BucketARN": "arn:aws:s3:::backup"},
                "CloudWatchLoggingOptions": {"Enabled": on, "LogGroupName": "delivery"},
                "ProcessingConfiguration": {"Enabled": on, "Processors": [{
                    "Type": "Lambda",
                    "Parameters": [{"ParameterName": "LambdaArn", "ParameterValue": here("lambda", "function:change")}],
                }]},
            },
        }]}}})
    };
    let all = |config: Value| {
        let arn = here("firehose", "deliverystream/s");
        vec![
            of(&real, "firehose/delivery-stream", "s", &arn, config),
            of(&real, "s3/bucket", "main", "arn:aws:s3:::main", json!({})),
            of(
                &real,
                "s3/bucket",
                "backup",
                "arn:aws:s3:::backup",
                json!({}),
            ),
            of(
                &real,
                "logs/log-group",
                "delivery",
                &here("logs", "log-group:delivery"),
                json!({}),
            ),
            of(
                &real,
                "lambda/function",
                "change",
                &here("lambda", "function:change"),
                json!({}),
            ),
        ]
    };
    let count = |kind, config| from_first(&real, kind, all(config)).len();
    let on = config("Enabled", true);
    let off = config("Disabled", false);
    for (kind, with, without) in [("sends_to", 2, 1), ("logs_to", 1, 0), ("invokes", 1, 0)] {
        assert_eq!(count(kind, on.clone()), with, "{kind}");
        assert_eq!(count(kind, off.clone()), without, "{kind}");
    }
}

/// EFS gives the same answer for both file systems.
#[test]
fn a_replica_does_not_replicate() {
    let real = Real::new();
    let source = here("elasticfilesystem", "file-system/fs-1");
    let role = format!("arn:aws:iam::{ACCOUNT}:role/copy");
    let answer = json!({"DescribeReplicationConfigurations": {"Replications": [{
        "SourceFileSystemArn": source, "SourceFileSystemId": "fs-1",
        "Destinations": [{"FileSystemId": "fs-2", "RoleArn": role, "Status": "ENABLED"}],
    }]}});
    let replica = source.replace("fs-1", "fs-2");
    let mut all = vec![
        of(&real, "efs/file-system", "fs-1", &source, answer.clone()),
        of(&real, "efs/file-system", "fs-2", &replica, answer),
        of(&real, "iam/role", "copy", &role, json!({})),
    ];
    for (found, id) in all.iter_mut().zip(["fs-1", "fs-2"]) {
        found.refs = vec![id.into()];
    }
    real.connect(&mut all);
    let has = |of: usize, kind: &str, to: &str| {
        let mut links = all[of].resource.links.iter();
        links.any(|link| link.kind == kind && link.to_ref == to)
    };
    assert!(has(0, "sends_to", &replica));
    assert!(has(0, "assumes_role", &role));
    assert!(!has(1, "assumes_role", &role), "the replica has no role");
    assert!(!has(1, "sends_to", &replica), "it is not its own replica");
}

#[test]
fn a_cluster_logs_sessions_only_to_places_of_its_own() {
    let real = Real::new();
    let config = |logging: &str| {
        json!({"DescribeClusters": {"configuration": {"executeCommandConfiguration": {
            "logging": logging,
            "logConfiguration": {"cloudWatchLogGroupName": "exec", "s3BucketName": "exec"},
        }}}})
    };
    for (logging, expected) in [("OVERRIDE", 2), ("DEFAULT", 0), ("NONE", 0)] {
        let arn = here("ecs", "cluster/main");
        let mut all = vec![of(&real, "ecs/cluster", "main", &arn, config(logging))];
        all.extend(groups(&real, "exec"));
        all.push(of(
            &real,
            "s3/bucket",
            "exec",
            "arn:aws:s3:::exec",
            json!({}),
        ));
        let links = from_first(&real, "logs_to", all);
        assert_eq!(links.len(), expected, "{links:?}");
    }
}

#[test]
fn the_secret_of_a_connection_belongs_to_it() {
    let real = Real::new();
    for (secret, expected) in [
        ("events!connection/chat/1a2b", true),
        ("events!connection/chat-2/1a2b", false),
        ("chat", false),
    ] {
        let arn = here("events", "connection/chat/9f");
        let mut connection = of(&real, "events/connection", "chat", &arn, json!({}));
        connection.refs = vec!["events!connection/chat/".into()];
        let arn = here("secretsmanager", &format!("secret:{secret}-AbCdEf"));
        let config = json!({"ListSecrets": {"Name": secret}});
        let secret_ = of(&real, "secretsmanager/secret", secret, &arn, config);
        let links = from_first(&real, "reads_from", vec![connection, secret_]);
        assert_eq!(links, Vec::from_iter(expected.then_some(arn)), "{secret}");
    }
}

#[test]
fn a_distribution_leads_to_the_function_behind_its_address() {
    let real = Real::new();
    let function = |name: &str, address: &str| {
        let arn = here("lambda", &format!("function:{name}"));
        let mut function = of(&real, "lambda/function", name, &arn, json!({}));
        function.refs = vec![format!("https://{address}.lambda-url.us-east-1.on.aws/")];
        function
    };
    let origin = json!([{"Id": "o", "DomainName": "abc.lambda-url.us-east-1.on.aws"}]);
    let config = json!({"ListDistributions": {"Origins": {"Items": {"Origin": origin}}}});
    let arn = format!("arn:aws:cloudfront::{ACCOUNT}:distribution/E1");
    let all = vec![
        of(&real, "cloudfront/distribution", "E1", &arn, config),
        function("site", "abc"),
        function("other", "xabc"),
    ];
    let expected = here("lambda", "function:site");
    assert_eq!(from_first(&real, "routes_to", all), [expected]);
}
