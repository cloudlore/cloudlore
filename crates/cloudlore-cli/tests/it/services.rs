//! What is special about single services, against a stand-in for AWS.

mod access;
mod firewall;
mod functions;
mod keys;
mod secrets;
mod sign_in;
mod streams;
mod unseen;

use std::path::Path;
use std::sync::{Arc, Mutex};

use super::common::{FakeAws, TempDir, contains, everything, sync_only};
use rusqlite::Connection;
use serde_json::{Value, json};

const FUNCTION: &str = "arn:aws:lambda:us-east-1:111122223333:function:worker";

const KEY: &str = "arn:aws:kms:us-east-1:111122223333:key/1234";

/// Runs one sync and returns the first column of a query on the result.
fn query(services: &str, aws: &FakeAws, sql: &str, check: impl Fn(&Path)) -> Vec<String> {
    let home = TempDir::new();
    let output = sync_only(services, home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    check(&out);
    let db = Connection::open(out.join("cloudlore.db")).unwrap();
    let mut query = db.prepare(sql).unwrap();
    let rows = query.query_map([], |row| row.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

fn gaps(services: &str, aws: &FakeAws) -> Vec<String> {
    let sql = "SELECT call || ' ' || status || ' ' || coalesce(parent, '-') FROM coverage
        WHERE status NOT IN ('ok', 'not_supported')";
    query(services, aws, sql, |_| {})
}

/// One function called worker, and `mappings`.
fn lambda(function: Value, mappings: Value) -> FakeAws {
    FakeAws::start(move |path, _| {
        let body = match path.split('?').next().unwrap() {
            "/2015-03-31/functions" => {
                let mut all = json!({"FunctionName": "worker", "FunctionArn": FUNCTION});
                all.as_object_mut()
                    .unwrap()
                    .extend(function.as_object().unwrap().clone());
                json!({ "Functions": [all], "NextMarker": null })
            }
            "/2015-03-31/event-source-mappings" => json!({ "EventSourceMappings": mappings }),
            "/2015-03-31/functions/worker/policy" => {
                return (
                    404,
                    json!({"Type": "User", "code": "ResourceNotFoundException"}).to_string(),
                );
            }
            "/2017-03-31/tags/arn%3Aaws%3Alambda%3Aus-east-1%3A111122223333%3Afunction%3Aworker" => {
                json!({"Tags": {"team": "blue"}})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    })
}

fn iam(details: &'static str) -> FakeAws {
    FakeAws::start(move |call, input| {
        assert_eq!(input["Version"], "2010-05-08");
        let result = match call {
            "GetAccountAuthorizationDetails" if input["Marker"].is_null() => details,
            "GetAccountAuthorizationDetails" => "<IsTruncated>false</IsTruncated>",
            "ListPolicyTags" => "<IsTruncated>false</IsTruncated><Tags/>",
            _ => "<IsTruncated>false</IsTruncated><Roles/><InstanceProfiles/>",
        };
        (
            200,
            format!("<{call}Response><{call}Result>{result}</{call}Result></{call}Response>"),
        )
    })
}

/// An answer of a service that writes XML.
fn xml(call: &str, result: &str) -> (u16, String) {
    let text = format!("<{call}Response><{call}Result>{result}</{call}Result></{call}Response>");
    (200, text)
}

fn nothing_leaks(out: &Path) {
    let all = everything(out);
    assert!(contains(&all, "[hidden]"));
    assert!(!contains(&all, "CANARY"));
}

#[test]
fn a_topic_deleted_during_the_sync_is_one_partial_gap_for_each_call() {
    let aws = FakeAws::start(|call, input| match call {
        "ListTopics" => xml(
            call,
            "<Topics><member><TopicArn>arn:aws:sns:us-east-1:111122223333:t</TopicArn></member>\
             <member><TopicArn>arn:aws:sns:us-east-1:111122223333:gone</TopicArn></member></Topics>",
        ),
        _ if input.to_string().contains(":gone") => (
            404,
            "<ErrorResponse><Error><Code>NotFound</Code></Error></ErrorResponse>".to_owned(),
        ),
        "GetTopicAttributes" => xml(
            call,
            "<Attributes><entry><key>Policy</key><value>{\"Statement\":[{\"Condition\":\
             {\"StringEquals\":{\"sns:Endpoint\":\"https://x.example.com/CANARY\"}}}]}</value>\
             </entry></Attributes>",
        ),
        _ => xml(call, ""),
    });
    let sql = "SELECT DISTINCT status || ' ' || reason FROM coverage WHERE parent LIKE '%:gone'";
    let found = query("sns", &aws, sql, nothing_leaks);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("partial "), "{found:?}");
}

/// The answer only has the name of the group, so nobody can tell which one is meant.
#[test]
fn a_name_that_two_have_says_nothing() {
    let aws = FakeAws::start(|call, _| match call {
        "DescribeAutoScalingGroups" => {
            let one = |id: &str| {
                format!(
                    "<member><AutoScalingGroupName>web</AutoScalingGroupName><AutoScalingGroupARN>\
                     arn:aws:autoscaling:us-east-1:111122223333:autoScalingGroup:{id}:\
                     autoScalingGroupName/web</AutoScalingGroupARN></member>"
                )
            };
            let all = one("1") + &one("2");
            xml(
                call,
                &format!("<AutoScalingGroups>{all}</AutoScalingGroups>"),
            )
        }
        "DescribePolicies" => xml(
            call,
            "<ScalingPolicies><member><AutoScalingGroupName>web</AutoScalingGroupName>\
             <PolicyName>p</PolicyName></member></ScalingPolicies>",
        ),
        _ => xml(call, ""),
    });
    let sql = "SELECT name || ' ' || (config ->> 'DescribePolicies' IS NULL) FROM resources
        UNION ALL SELECT call || ' ' || status FROM coverage WHERE call = 'DescribePolicies'
            AND status != 'ok'";
    assert_eq!(
        query("autoscaling", &aws, sql, |_| {}),
        ["web 1", "web 1", "DescribePolicies partial"]
    );
}

/// The list only has their addresses.
#[test]
fn two_resources_with_one_arn_are_a_gap() {
    let aws = FakeAws::start(|call, _| {
        let body = match call {
            "ListQueues" => json!({"QueueUrls": ["https://sqs.x/1/a", "https://sqs.x/1/b"]}),
            "GetQueueAttributes" => {
                json!({"Attributes": {"QueueArn": "arn:aws:sqs:us-east-1:111122223333:a"}})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT name FROM resources
        UNION ALL SELECT parent || ' ' || status FROM coverage WHERE call = '-'";
    assert_eq!(query("sqs", &aws, sql, |_| {}), ["a", "b partial"]);
}

/// The same rule name can exist on several buses.
#[test]
fn a_rule_is_asked_for_on_its_own_bus() {
    let arn = "arn:aws:events:us-east-1:111122223333";
    let aws = FakeAws::start(move |call, input| {
        let bus = input["EventBusName"].as_str().unwrap_or("default");
        let body = match call {
            "ListEventBuses" => {
                let one =
                    |name: &str| json!({"Name": name, "Arn": format!("{arn}:event-bus/{name}")});
                json!({"EventBuses": [one("default"), one("orders")]})
            }
            "ListRules" => json!({"Rules": [
                {"Name": "r", "Arn": format!("{arn}:rule/{bus}/r"), "EventBusName": bus}]}),
            "ListTargetsByRule" => json!({"Targets": [{"Id": format!("on-{bus}")}]}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT arn || ' ' || (config ->> '$.ListTargetsByRule.Targets[0].Id')
        FROM resources WHERE type = 'rule' ORDER BY 1";
    assert_eq!(
        query("events", &aws, sql, |_| {}),
        [
            format!("{arn}:rule/default/r on-default"),
            format!("{arn}:rule/orders/r on-orders"),
        ]
    );
}

/// Records with weights need all three of these to go on, and other records only two.
#[test]
fn the_next_page_of_records_starts_where_the_last_one_ended() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let aws = FakeAws::start(move |path, _| {
        let (path, options) = path.split_once('?').unwrap_or((path, ""));
        let body = match path {
            "/2013-04-01/hostedzone" => {
                "<HostedZones><HostedZone><Id>/hostedzone/Z1</Id><Name>x.com.</Name></HostedZone>\
                 </HostedZones><IsTruncated>false</IsTruncated>"
            }
            "/2013-04-01/hostedzone/Z1/rrset" => {
                let form = url::form_urlencoded::parse(options.as_bytes());
                let mut start: Vec<String> = form
                    .filter(|(name, _)| name != "maxitems")
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect();
                start.sort();
                let mut all = log.lock().unwrap();
                all.push(start.join(" "));
                match all.len() {
                    1 => {
                        "<IsTruncated>true</IsTruncated><NextRecordName>a</NextRecordName>\
                         <NextRecordType>A</NextRecordType>\
                         <NextRecordIdentifier>blue</NextRecordIdentifier>"
                    }
                    2 => {
                        "<IsTruncated>true</IsTruncated><NextRecordName>b</NextRecordName>\
                         <NextRecordType>TXT</NextRecordType>"
                    }
                    _ => "<IsTruncated>false</IsTruncated>",
                }
            }
            _ => "",
        };
        (200, format!("<R>{body}</R>"))
    });
    query("route53", &aws, "SELECT name FROM resources", |_| {});
    let asked = asked.lock().unwrap();
    assert_eq!(
        *asked,
        ["", "identifier=blue name=a type=A", "name=b type=TXT"]
    );
}

/// Auto Scaling groups and security groups can have the same name.
#[test]
fn a_bare_name_only_leads_to_its_own_type() {
    let aws = FakeAws::start(|call, _| match call {
        "DescribeAutoScalingGroups" => xml(
            call,
            "<AutoScalingGroups><member><AutoScalingGroupName>web</AutoScalingGroupName>\
             <AutoScalingGroupARN>arn:aws:autoscaling:us-east-1:111122223333:autoScalingGroup:1:\
             autoScalingGroupName/web</AutoScalingGroupARN></member></AutoScalingGroups>",
        ),
        "DescribeLaunchConfigurations" => xml(
            call,
            "<LaunchConfigurations><member><LaunchConfigurationName>lc</LaunchConfigurationName>\
             <LaunchConfigurationARN>arn:aws:autoscaling:us-east-1:111122223333:\
             launchConfiguration:2:launchConfigurationName/lc</LaunchConfigurationARN>\
             <SecurityGroups><member>web</member></SecurityGroups></member></LaunchConfigurations>",
        ),
        // The calls that only know the name of the group still find it.
        "DescribePolicies" => xml(
            call,
            "<ScalingPolicies><member><AutoScalingGroupName>web</AutoScalingGroupName>\
             <PolicyName>p</PolicyName></member></ScalingPolicies>",
        ),
        _ => xml(call, ""),
    });
    let sql = "SELECT to_ref || ' ' || coalesce(to_id, '-') FROM links";
    assert_eq!(query("autoscaling", &aws, sql, |_| {}), ["web -"]);
    let sql = "SELECT json_extract(config, '$.DescribePolicies[0].PolicyName') FROM resources
        WHERE type = 'group'";
    assert_eq!(query("autoscaling", &aws, sql, |_| {}), ["p"]);
}

#[test]
fn subnet_groups_have_tags() {
    let aws = FakeAws::start(|call, _| match call {
        "DescribeDBSubnetGroups" => xml(
            call,
            "<DBSubnetGroups><DBSubnetGroup><DBSubnetGroupName>g</DBSubnetGroupName>\
             <DBSubnetGroupArn>arn:aws:rds:us-east-1:111122223333:subgrp:g</DBSubnetGroupArn>\
             </DBSubnetGroup></DBSubnetGroups>",
        ),
        "ListTagsForResource" => xml(
            call,
            "<TagList><Tag><Key>team</Key><Value>blue</Value></Tag></TagList>",
        ),
        _ => xml(call, ""),
    });
    let sql = "SELECT name || ' ' || tags FROM resources";
    let found = query("rds", &aws, sql, |_| {});
    assert_eq!(found, [r#"g {"team":"blue"}"#]);
}

/// With private DNS, an endpoint also has the address that everyone uses for that service. A queue's
/// address starts with it, and that does not mean that the endpoint is used.
#[test]
fn the_shared_address_of_a_service_is_not_its_endpoint() {
    let own = "vpce-1-abc.sqs.us-east-1.vpce.amazonaws.com";
    let aws = FakeAws::start(move |call, _| match call {
        "DescribeVpcEndpoints" => (
            200,
            format!(
                "<{call}Response><vpcEndpointSet><item><vpcEndpointId>vpce-1</vpcEndpointId>
                <ownerId>111122223333</ownerId><dnsEntrySet><item><dnsName>{own}</dnsName></item>
                <item><dnsName>sqs.us-east-1.amazonaws.com</dnsName></item></dnsEntrySet>
                </item></vpcEndpointSet></{call}Response>"
            ),
        ),
        "/2015-03-31/functions" => {
            let variables = json!({
                "SHARED": "https://sqs.us-east-1.amazonaws.com/111122223333/jobs",
                "HOST": "sqs.us-east-1.amazonaws.com",
                "OWN": format!("https://{own}/111122223333/jobs"),
            });
            let arn = "arn:aws:lambda:us-east-1:111122223333:function:f";
            let function = json!({"FunctionName": "f", "FunctionArn": arn,
                "Environment": {"Variables": variables}});
            (200, json!({"Functions": [function]}).to_string())
        }
        call if call.starts_with("Describe") => (200, format!("<{call}Response/>")),
        _ => (200, "{}".to_owned()),
    });
    let sql = "SELECT source_field FROM links WHERE to_id LIKE '%vpce-1' ORDER BY 1";
    let found = query("ec2,lambda", &aws, sql, |_| {});
    assert_eq!(found, ["ListFunctions.Environment.Variables.OWN"]);
}
