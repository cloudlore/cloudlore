//! What is special about KMS.

use super::{KEY, gaps, query};
use crate::common::FakeAws;
use serde_json::json;

#[test]
fn keys_are_named_after_their_alias_and_found_by_it() {
    let aws = FakeAws::start(|call, input| {
        let body = match call {
            "ListKeys" => json!({"Keys": [{"KeyId": "1234", "KeyArn": KEY}], "Truncated": false}),
            "ListAliases" => json!({"Aliases": [
                {"AliasName": "alias/zebra", "TargetKeyId": "1234"},
                {"AliasName": "alias/main", "TargetKeyId": "1234"},
                {"AliasName": "alias/aws/unused"},
            ]}),
            "GetKeyRotationStatus" => {
                return (
                    400,
                    json!({"__type": "UnsupportedOperationException"}).to_string(),
                );
            }
            "ListQueues" => json!({"QueueUrls": ["https://sqs/1/jobs"]}),
            "GetQueueAttributes" => json!({"Attributes": {
                "QueueArn": "arn:aws:sqs:us-east-1:111122223333:jobs",
                "KmsMasterKeyId": "alias/zebra",
            }}),
            "GetKeyPolicy" => {
                // Keys of other accounts can only be read by their ARN.
                assert_eq!(input["KeyId"], KEY);
                json!({"Policy": "{}"})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT r.name || ' ' || kind FROM links JOIN resources r ON r.id = to_id";
    assert_eq!(query("kms,sqs", &aws, sql, |_| {}), ["main encrypted_by"]);
    assert_eq!(
        gaps("kms,sqs", &aws),
        ["ListAliases skipped -", "GetKeyRotationStatus not_set -"]
    );
}

#[test]
fn keys_managed_by_aws_are_listed_but_not_asked_about() {
    let aws = FakeAws::start(|call, input| {
        let body = match call {
            "ListKeys" => {
                let owners = json!(["SELF", "OTHER_ACCOUNTS_VIA_RAM"]);
                assert_eq!(input["ResourceOwners"], owners);
                json!({"Keys": [{"KeyId": "1234", "KeyArn": KEY}], "Truncated": false})
            }
            "ListAliases" => json!({"Aliases": [
                {"AliasName": "alias/aws/sqs", "TargetKeyId": "1234"},
            ]}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT call || ' ' || status || ' ' || count FROM coverage
        WHERE status != 'not_supported' ORDER BY call";
    let calls = query("kms", &aws, sql, |out| {
        let text = std::fs::read_to_string(out.join("COVERAGE.md")).unwrap();
        assert!(text.contains("Every planned call worked."), "{text}");
    });
    assert_eq!(
        calls,
        [
            "DescribeKey skipped 1",
            "GetKeyPolicy skipped 1",
            "GetKeyPolicyOfRam skipped 1",
            "GetKeyRotationStatus skipped 1",
            "GetResources ok 0",
            "ListAliases ok 1",
            "ListGrants skipped 1",
            "ListKeys ok 1",
            "ListResourceTags skipped 1",
        ]
    );
    assert_eq!(
        aws.sorted_calls(),
        [
            "GetCallerIdentity",
            "GetResources",
            "ListAliases",
            "ListKeys"
        ]
    );
}

/// Sharing a key with another account through AWS RAM writes a second policy.
#[test]
fn both_policies_of_a_key_are_read() {
    let aws = FakeAws::start(|call, input| {
        let body = match call {
            "ListKeys" => json!({"Keys": [{"KeyId": "1234", "KeyArn": KEY}], "Truncated": false}),
            "GetKeyPolicy" if input["PolicyName"] == "AWS_RAM" => {
                let who = json!({"AWS": "arn:aws:iam::444455556666:root"});
                let policy = json!({"Statement": [{"Effect": "Allow", "Principal": who}]});
                json!({"Policy": policy.to_string()})
            }
            "GetKeyPolicy" => json!({"Policy": "{\"Statement\": [{\"Sid\": \"own\"}]}"}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT config FROM resources WHERE type = 'key'";
    let config = query("kms", &aws, sql, |_| {}).remove(0);
    assert!(config.contains("444455556666"), "{config}");
    assert!(config.contains(r#""Sid":"own""#), "{config}");
}

#[test]
fn a_key_that_is_not_shared_is_not_a_gap() {
    let aws = FakeAws::start(|call, input| {
        let body = match call {
            "ListKeys" => json!({"Keys": [{"KeyId": "1234", "KeyArn": KEY}], "Truncated": false}),
            "GetKeyPolicy" if input["PolicyName"] == "AWS_RAM" => {
                return (400, json!({"__type": "NotFoundException"}).to_string());
            }
            "GetKeyPolicy" => json!({"Policy": "{}"}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    assert_eq!(gaps("kms", &aws), ["GetKeyPolicyOfRam not_set -"]);
}

/// Settings and policies can use any alias of a key, and AWS gives a log group an ARN with `:*`.
#[test]
fn a_second_alias_leads_to_its_key() {
    let home = crate::common::TempDir::new();
    let at = |rest: &str| format!("arn:aws:{rest}").replace("::", ":us-east-1:111122223333:");
    let aws = FakeAws::start(move |call, _| {
        let alias = |name: &str| {
            json!({"AliasName": format!("alias/{name}"), "TargetKeyId": "k1",
                "AliasArn": at(&format!("kms::alias/{name}"))})
        };
        let answer = match call.split('?').next().unwrap() {
            "ListKeys" => json!({"Keys": [{"KeyId": "k1", "KeyArn": at("kms::key/k1")}]}),
            "ListAliases" => json!({"Aliases": [alias("main1"), alias("zzz-payments")]}),
            "/2015-03-31/functions" => json!({"Functions": [{"FunctionName": "tools",
                "FunctionArn": at("lambda::function:tools"),
                "KMSKeyArn": at("kms::alias/zzz-payments")}]}),
            "DescribeLogGroups" => json!({"logGroups": [{"logGroupName": "/tools/app",
                "arn": at("logs::log-group:/tools/app:*"),
                "logGroupArn": at("logs::log-group:/tools/app")}]}),
            _ => json!({}),
        };
        (200, answer.to_string())
    });
    let done = crate::common::sync_only("kms,lambda,logs", home.path(), &aws.url);
    assert!(done.status.success(), "{done:?}");
    for (name, own, user) in [
        (
            at("kms::alias/zzz-payments"),
            "kms/key/main1",
            "lambda/function/tools",
        ),
        (
            "alias/zzz-payments".to_owned(),
            "kms/key/main1",
            "lambda/function/tools",
        ),
        (
            at("lambda::function:tools:live"),
            "lambda/function/tools",
            "",
        ),
        (
            at("logs::log-group:/tools/app:*"),
            "logs/log-group//tools/app",
            "",
        ),
    ] {
        let output = crate::common::cloudlore(home.path(), &aws.url)
            .args(["used-by", &name, "--from", "out"])
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(" This is about "), "{text}");
        assert!(text.contains(&format!("\n## {own}\n")), "{text}");
        assert!(text.contains(user), "{text}");
        assert!(!text.contains("Nothing in this copy"), "{text}");
    }
}
