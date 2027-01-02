//! Streams, alarms, schedules and what scales by itself.

use std::sync::Mutex;

use super::{gaps, nothing_leaks, query, xml};
use crate::common::FakeAws;
use serde_json::{Value, json};

const HERE: &str = "us-east-1:111122223333";

/// One Firehose stream from Kinesis to Splunk, with a copy of everything in a bucket.
fn firehose(call: &str, _: &Value) -> (u16, String) {
    let role = "arn:aws:iam::111122223333:role/r";
    let body = match call {
        "ListDeliveryStreams" => {
            json!({"DeliveryStreamNames": ["d"], "HasMoreDeliveryStreams": false})
        }
        "DescribeDeliveryStream" => json!({"DeliveryStreamDescription": {
            "DeliveryStreamName": "d", "DeliveryStreamType": "KinesisStreamAsSource",
            "DeliveryStreamARN": format!("arn:aws:firehose:{HERE}:deliverystream/d"),
            "Source": {"KinesisStreamSourceDescription": {
                "KinesisStreamARN": format!("arn:aws:kinesis:{HERE}:stream/s"), "RoleARN": role}},
            "Destinations": [{"DestinationId": "1", "SplunkDestinationDescription": {
                "HECEndpoint": "https://splunk.example.com/CANARY1?key=CANARY2",
                "HECToken": "CANARY3",
                "S3DestinationDescription": {"BucketARN": "arn:aws:s3:::archive", "RoleARN": role}}}],
            "HasMoreDestinations": false}}),
        "ListTagsForDeliveryStream" => json!({"Tags": [], "HasMoreTags": false}),
        _ => json!({}),
    };
    (200, body.to_string())
}

#[test]
fn a_firehose_stream_shows_where_data_go_and_no_token() {
    let aws = FakeAws::start(firehose);
    let sql = "SELECT kind || ' ' || to_ref FROM links ORDER BY 1";
    assert_eq!(
        query("firehose", &aws, sql, nothing_leaks),
        [
            "assumes_role arn:aws:iam::111122223333:role/r",
            &format!("reads_from arn:aws:kinesis:{HERE}:stream/s"),
            "sends_to arn:aws:s3:::archive",
        ]
    );
    let sql = "SELECT atom FROM resources, json_tree(config) WHERE key = 'HECEndpoint'";
    let found = query("firehose", &aws, sql, |_| {});
    assert!(
        found[0].starts_with("https://splunk.example.com"),
        "{found:?}"
    );
}

/// Firehose can say that there is more, and has no token to ask for it.
#[test]
fn more_than_one_answer_can_hold_is_a_gap() {
    let arn = format!("arn:aws:firehose:{HERE}:deliverystream/d");
    for (cut, field, status) in [
        (
            "ListDeliveryStreams",
            "/HasMoreDeliveryStreams",
            "- partial",
        ),
        (
            "DescribeDeliveryStream",
            "/DeliveryStreamDescription/HasMoreDestinations",
            "one",
        ),
        ("ListTagsForDeliveryStream", "/HasMoreTags", "one"),
    ] {
        let aws = FakeAws::start(move |call, input| {
            let (status, body) = firehose(call, input);
            let mut body: Value = serde_json::from_str(&body).unwrap();
            if call == cut {
                *body.pointer_mut(field).unwrap() = true.into();
            }
            (status, body.to_string())
        });
        let found = gaps("firehose", &aws);
        assert_eq!(found.len(), 1, "{found:?}");
        let parent = if status == "one" { arn.as_str() } else { "-" };
        assert!(
            found[0].starts_with(&format!("{cut} ")) && found[0].ends_with(&format!(" {parent}")),
            "{found:?}"
        );
    }
}

/// Every kind of alarm comes from one call, and the members of a composite alarm from another one.
#[test]
fn alarms_show_what_they_watch_and_not_why_they_went_off() {
    let arn = |name: &str| format!("arn:aws:cloudwatch:{HERE}:alarm:{name}");
    let aws = FakeAws::start(move |call, input| {
        let alarm = |name: &str, more: &str| {
            format!(
                "<member><AlarmName>{name}</AlarmName><AlarmArn>{}</AlarmArn>\
                 <StateReason>Threshold Crossed: CANARY1</StateReason>\
                 <StateReasonData>{{\"recentDatapoints\":[\"CANARY2\"]}}</StateReasonData>{more}</member>",
                arn(name)
            )
        };
        let slow = alarm(
            "slow",
            "<Metrics><member><Id>a</Id><MetricStat><Metric><Namespace>AWS/SQS</Namespace>\
             <MetricName>Age</MetricName><Dimensions><member><Name>QueueName</Name>\
             <Value>jobs</Value></member></Dimensions></Metric></MetricStat></member></Metrics>",
        );
        let all = alarm("all", "<AlarmRule>ALARM(slow)</AlarmRule>");
        match call {
            "DescribeAlarms" if input["ChildrenOfAlarmName"] == "all" => {
                xml(call, &format!("<MetricAlarms>{slow}</MetricAlarms>"))
            }
            "DescribeAlarms" => xml(
                call,
                &format!(
                    "<MetricAlarms>{slow}</MetricAlarms><CompositeAlarms>{all}</CompositeAlarms>"
                ),
            ),
            "ListQueues" => {
                let url = "https://sqs.us-east-1.amazonaws.com/111122223333/jobs";
                (200, json!({ "QueueUrls": [url] }).to_string())
            }
            "GetQueueAttributes" => {
                let arn = format!("arn:aws:sqs:{HERE}:jobs");
                (200, json!({"Attributes": {"QueueArn": arn}}).to_string())
            }
            "ListQueueTags" => (200, "{}".to_owned()),
            _ => xml(call, ""),
        }
    });
    let sql =
        "SELECT from_type || ' ' || from_name || ' ' || kind || ' ' || to_type || ' ' || to_name
        FROM connections ORDER BY 1";
    assert_eq!(
        query("cloudwatch,sqs", &aws, sql, nothing_leaks),
        [
            "alarm slow watches queue jobs",
            "composite-alarm all watches alarm slow"
        ]
    );
    // An alarm is no use of the queue, and nobody uses an alarm.
    let sql = "SELECT type || ' ' || name FROM unused";
    assert_eq!(query("cloudwatch,sqs", &aws, sql, |_| {}), ["queue jobs"]);
}

/// Two groups can have a schedule with the same name. What one sends to its target can be a secret.
#[test]
fn a_schedule_is_asked_for_in_its_own_group() {
    let aws = FakeAws::start(|path, _| {
        let (path, options) = path.split_once('?').unwrap_or((path, ""));
        let arn = |group: &str| format!("arn:aws:scheduler:{HERE}:schedule/{group}/nightly");
        let body = match path {
            "/schedules" => {
                let one = |group: &str| json!({"Name": "nightly", "GroupName": group, "Arn": arn(group), "State": "ENABLED"});
                json!({"Schedules": [one("a"), one("b")]})
            }
            "/schedules/nightly" => {
                let group = options.strip_prefix("groupName=").unwrap();
                json!({"Name": "nightly", "GroupName": group, "Target": {
                    "Arn": format!("arn:aws:sqs:{HERE}:{group}"),
                    "RoleArn": "arn:aws:iam::111122223333:role/r",
                    "Input": format!("{{\"token\":\"CANARY\",\"table\":\"arn:aws:dynamodb:{HERE}:table/t\"}}")}})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT from_path || ' ' || kind || ' ' || to_ref FROM connections
        WHERE kind != 'assumes_role' AND kind != 'member_of' ORDER BY to_ref, from_path";
    let found = query("scheduler", &aws, sql, nothing_leaks);
    let ends: Vec<&str> = found
        .iter()
        .map(|one| one.split_once(' ').unwrap().1)
        .collect();
    // The table is only named in what the schedule sends, which is hidden.
    assert_eq!(
        ends,
        [
            format!("mentions arn:aws:dynamodb:{HERE}:table/t"),
            format!("mentions arn:aws:dynamodb:{HERE}:table/t"),
            format!("invokes arn:aws:sqs:{HERE}:a"),
            format!("invokes arn:aws:sqs:{HERE}:b"),
        ]
    );
}

/// ECS only lists the newest version of each task definition.
#[test]
fn a_task_definition_that_only_a_schedule_starts_is_read() {
    let task = |version: u8| format!("arn:aws:ecs:{HERE}:task-definition/report:{version}");
    let aws = FakeAws::start(move |call, input| {
        let path = call.split('?').next().unwrap();
        let body = match path {
            "/schedules" => json!({"Schedules": [{"Name": "nightly", "GroupName": "default",
                "Arn": format!("arn:aws:scheduler:{HERE}:schedule/default/nightly")}]}),
            "/schedules/nightly" => json!({"Name": "nightly", "Target": {
                "Arn": format!("arn:aws:ecs:{HERE}:cluster/main"),
                "EcsParameters": {"TaskDefinitionArn": task(1)}}}),
            "ListTaskDefinitionFamilies" => json!({"families": ["report"]}),
            "DescribeTaskDefinition" => {
                let asked = input["taskDefinition"].as_str().unwrap();
                let newest = task(2);
                let arn = if asked == "report" { &newest } else { asked };
                json!({"taskDefinition": {"taskDefinitionArn": arn}})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT id FROM resources WHERE type = 'task-definition' ORDER BY id";
    let found = query("ecs,scheduler", &aws, sql, nothing_leaks);
    assert_eq!(found, [task(1), task(2)]);
}

/// AWS wants one question for each kind of service. Each answer has the whole name of the resource.
#[test]
fn what_scales_is_asked_for_each_kind_of_service() {
    let aws = FakeAws::start(|call, input| {
        let kind = input["ServiceNamespace"].as_str().unwrap_or_default();
        let id = match kind {
            "dynamodb" => "table/orders",
            "ecs" => "service/main/web",
            _ => "",
        };
        let base = json!({"ServiceNamespace": kind, "ResourceId": id});
        let with = |key: &str, more: Value| {
            let mut one = base.clone();
            one.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            let all = if id.is_empty() {
                json!([])
            } else {
                json!([one])
            };
            json!({ key: all })
        };
        let body = match call {
            "DescribeScalableTargets" => with(
                "ScalableTargets",
                json!({"ScalableTargetARN":
                format!("arn:aws:application-autoscaling:{HERE}:scalable-target/{kind}")}),
            ),
            "DescribeScalingPolicies" => with(
                "ScalingPolicies",
                json!({"PolicyName": "busy",
                "PolicyARN": format!("arn:aws:autoscaling:{HERE}:scalingPolicy:1:resource/{kind}/{id}:policyName/busy")}),
            ),
            "DescribeScheduledActions" => json!({"ScheduledActions": []}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT type || ' ' || to_ref FROM links JOIN resources ON id = from_id ORDER BY 1";
    assert_eq!(
        query("application-autoscaling", &aws, sql, |_| {}),
        [
            "scalable-target service/main/web",
            "scalable-target table/orders",
            "scaling-policy service/main/web",
            "scaling-policy table/orders",
        ]
    );
}

#[test]
fn a_file_system_without_a_policy_is_no_gap() {
    let aws = FakeAws::start(|path, _| {
        let path = path.split('?').next().unwrap();
        let arn = |rest: &str| format!("arn:aws:elasticfilesystem:{HERE}:{rest}");
        let body = match path.strip_prefix("/2015-02-01").unwrap_or(path) {
            "/file-systems" => json!({"FileSystems": [{"FileSystemId": "fs-1", "Name": "shared",
                "FileSystemArn": arn("file-system/fs-1"), "Tags": [{"Key": "a", "Value": "b"}]}]}),
            "/mount-targets" => json!({"MountTargets": [
                {"MountTargetId": "fsmt-1", "FileSystemId": "fs-1", "SubnetId": "subnet-1"}]}),
            "/mount-targets/fsmt-1/security-groups" => json!({"SecurityGroups": ["sg-1"]}),
            "/access-points" => json!({"AccessPoints": [{"AccessPointId": "fsap-1",
                "AccessPointArn": arn("access-point/fsap-1"), "FileSystemId": "fs-1"}]}),
            "/file-systems/fs-1/policy" | "/file-systems/fs-1/backup-policy" => {
                return (404, json!({"code": "PolicyNotFound"}).to_string());
            }
            "/file-systems/replication-configurations" => {
                return (404, json!({"code": "ReplicationNotFound"}).to_string());
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT call || ' ' || status FROM coverage
        WHERE status NOT IN ('ok', 'not_set', 'not_supported')";
    assert_eq!(query("efs", &aws, sql, |_| {}), [""; 0]);
    let sql =
        "SELECT from_type || ' ' || kind || ' ' || coalesce(to_type || ' ' || to_name, to_ref)
        FROM connections ORDER BY 1";
    assert_eq!(
        query("efs", &aws, sql, |_| {}),
        [
            "access-point member_of file-system shared",
            "mount-target attached_to file-system shared",
            "mount-target in_network subnet-1",
            "mount-target protected_by sg-1",
        ]
    );
}

/// Streams `a` and `b`. `is_busy` says which request Kinesis refuses, by the name of the call and how
/// often it came.
fn kinesis(is_busy: impl Fn(&str, usize) -> bool + Send + Sync + 'static) -> FakeAws {
    let seen = Mutex::new(Vec::new());
    FakeAws::start(move |call, _| {
        let count = {
            let mut seen = seen.lock().unwrap();
            seen.push(call.to_owned());
            seen.iter().filter(|other| *other == call).count()
        };
        if is_busy(call, count) {
            let body = json!({"__type": "LimitExceededException", "message": "Rate exceeded"});
            return (400, body.to_string());
        }
        let body = match call {
            "ListStreams" => {
                let all = ["a", "b"].map(|name| {
                    let arn = format!("arn:aws:kinesis:{HERE}:stream/{name}");
                    json!({"StreamName": name, "StreamStatus": "ACTIVE", "StreamARN": arn})
                });
                json!({"HasMoreStreams": false, "StreamNames": ["a", "b"], "StreamSummaries": all})
            }
            "ListStreamConsumers" => json!({"Consumers": []}),
            "DescribeStreamSummary" => json!({"StreamDescriptionSummary": {"OpenShardCount": 1}}),
            _ => json!({}),
        };
        (200, body.to_string())
    })
}

/// Kinesis has a code of its own for too many requests.
#[test]
fn a_busy_kinesis_is_asked_again() {
    let busy = kinesis(|_, count| count == 1);
    assert_eq!(gaps("kinesis", &busy), [""; 0]);
    let streams = query("kinesis", &busy, "SELECT name FROM resources", |_| {});
    assert_eq!(streams, ["a", "b"]);
}

/// The same code can mean a limit that stays. Then the tries end, and there is a gap.
#[test]
fn a_kinesis_that_is_always_busy_is_a_gap() {
    let busy = kinesis(|call, _| call == "ListStreams");
    assert!(gaps("kinesis", &busy).contains(&"ListStreams failed -".to_owned()));
    let calls = busy.calls();
    let tries = calls.iter().filter(|call| *call == "ListStreams");
    assert_eq!(tries.count(), 8);
}
