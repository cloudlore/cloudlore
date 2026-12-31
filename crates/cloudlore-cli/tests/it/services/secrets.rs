//! Secrets in places that only one service has.

use super::{nothing_leaks, query, xml};
use crate::common::{FakeAws, contains, everything};
use serde_json::json;

#[test]
fn a_stack_shows_no_signed_links_values_or_error_texts() {
    let aws = FakeAws::start(|call, _| match call {
        "DescribeStacks" => xml(
            call,
            "<Stacks><member><StackName>s</StackName>\
             <StackId>arn:aws:cloudformation:us-east-1:111122223333:stack/s/1</StackId>\
             <StackStatusReason>Value 'CANARY1' at 'masterUserPassword' failed</StackStatusReason>\
             <Parameters><member><ParameterKey>p</ParameterKey><ParameterValue>CANARY2\
             </ParameterValue></member></Parameters></member></Stacks>",
        ),
        "ListStackResources" => xml(
            call,
            concat!(
                "<StackResourceSummaries><member>\
             <ResourceType>AWS::CloudFormation::WaitConditionHandle</ResourceType>\
             <ResourceStatusReason>The value CANARY3 is not valid</ResourceStatusReason>\
             <PhysicalResourceId>https://waitcondition.s3.amazonaws.com/x?AWSAccessKeyId=AKIA",
                "ABCDEFGHIJKLMNOP&amp;Expires=1700000000&amp;Signature=CANARY4%2Babc%3D\
             </PhysicalResourceId></member></StackResourceSummaries>"
            ),
        ),
        _ => (400, String::new()),
    });
    let sql = "SELECT name FROM resources";
    let found = query("cloudformation", &aws, sql, nothing_leaks);
    assert_eq!(found, ["s"]);
}

#[test]
fn an_api_shows_no_keys_and_its_callers_are_not_a_link() {
    let aws = FakeAws::start(|path, _| {
        let path = path.split('?').next().unwrap();
        let body = match path {
            "/restapis" => json!({"item": [{"id": "r1", "name": "shop"}]}),
            "/restapis/r1/resources" => {
                json!({"item": [{"id": "x", "resourceMethods": {"GET": {"methodIntegration": {
                    "uri": "https://f.azurewebsites.net/api/CANARY1?code=CANARY2",
                    "credentials": "arn:aws:iam::*:user/*",
                }}}}]})
            }
            "/restapis/r1/authorizers" => {
                json!({"item": [{"id": "a", "identityValidationExpression": "^CANARY3$"}]})
            }
            "/v2/apis" => json!({"items": [{"apiId": "h1", "name": "http"}]}),
            "/v2/apis/h1/integrations" => {
                json!({"items": [{"integrationUri": "https://hooks.example.com/CANARY4"}]})
            }
            "/v2/apis/h1/authorizers" => {
                json!({"items": [{"identityValidationExpression": "^CANARY5$"}]})
            }
            "GetAccountAuthorizationDetails" => {
                let users = "<UserDetailList><member><UserName>ann</UserName>\
                    <Arn>arn:aws:iam::111122223333:user/ann</Arn></member></UserDetailList>";
                return xml(path, users);
            }
            "ListInstanceProfiles" => return xml(path, ""),
            _ => json!({"item": [], "items": []}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT kind || ' ' || to_ref FROM links";
    let links = query("apigateway,apigatewayv2,iam", &aws, sql, nothing_leaks);
    assert!(links.is_empty(), "{links:?}");
}

/// API Gateway escapes the policy twice, and it can hold a header that only a CDN should know.
#[test]
fn a_secret_in_the_policy_of_an_api_is_hidden() {
    let policy = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
        "Resource": "arn:aws:execute-api:us-east-1:111122223333:r1/*",
        "Condition": {"StringEquals": {"aws:Referer": "CANARY1"}}}]});
    let inner = policy.to_string().replace('/', "\\/");
    let escaped = json!(inner).to_string();
    let escaped = escaped[1..escaped.len() - 1].to_owned();
    let aws = FakeAws::start(move |path, _| {
        let body = match path.split('?').next().unwrap() {
            "/restapis" => json!({"item": [{"id": "r1", "name": "shop", "policy": escaped}]}),
            _ => json!({"item": []}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT json_extract(config, '$.GetRestApis.policy.Statement[0].Condition') \
        FROM resources WHERE type = 'rest-api'";
    let found = query("apigateway", &aws, sql, nothing_leaks);
    assert_eq!(found, [r#"{"StringEquals":{"aws:Referer":"[hidden]"}}"#]);
}

/// The host can say as much as the rest: the name of a company, or an address of one person.
#[test]
fn the_address_of_a_subscription_is_hidden_completely() {
    let topic = "arn:aws:sns:us-east-1:111122223333:alerts";
    let aws = FakeAws::start(move |call, _| match call {
        "ListTopics" => xml(
            call,
            &format!("<Topics><member><TopicArn>{topic}</TopicArn></member></Topics>"),
        ),
        "ListSubscriptionsByTopic" => {
            let one = |(at, end): (usize, &&str)| {
                format!(
                    "<member><SubscriptionArn>{topic}:{at}</SubscriptionArn>\
                     <Endpoint>{end}</Endpoint></member>"
                )
            };
            let ends = [
                "https://canary-host.example.com/x",
                "ann@canary-host.example.com",
                "+15550100",
            ];
            let all: String = ends.iter().enumerate().map(one).collect();
            xml(call, &format!("<Subscriptions>{all}</Subscriptions>"))
        }
        _ => xml(call, ""),
    });
    let sql = "SELECT DISTINCT atom FROM resources, json_tree(config) WHERE key = 'Endpoint'";
    let found = query("sns", &aws, sql, |out| {
        for part in ["canary-host", "5550100"] {
            assert!(!contains(&everything(out), part), "{part}");
        }
    });
    assert_eq!(found, ["[hidden]"]);
}
