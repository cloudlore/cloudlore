//! Web ACLs, which WAF keeps in each region and once more for CloudFront.

use std::sync::{Arc, Mutex};

use super::{nothing_leaks, query};
use crate::common::FakeAws;
use serde_json::{Value, json};

fn waf(call: &str, input: &Value) -> (u16, String) {
    let scope = input["Scope"].as_str().unwrap_or_default();
    let place = if scope == "CLOUDFRONT" {
        "global"
    } else {
        "regional"
    };
    let arn = |kind: &str, name: &str| {
        format!("arn:aws:wafv2:us-east-1:111122223333:{place}/{kind}/{name}/1")
    };
    let body = match call {
        "ListWebACLs" => json!({"WebACLs": [
            {"Name": "front", "Id": "1", "ARN": arn("webacl", "front"), "LockToken": "t"}]}),
        "ListIPSets" => json!({"IPSets": [
            {"Name": "office", "Id": "1", "ARN": arn("ipset", "office"), "LockToken": "t"}]}),
        "ListRegexPatternSets" => json!({"RegexPatternSets": [
            {"Name": "bots", "Id": "1", "ARN": arn("regexpatternset", "bots")}]}),
        "GetRegexPatternSet" => json!({"RegexPatternSet": {"Name": "bots",
            "RegularExpressionList": [{"RegexString": "^CANARY1$"}]}}),
        "GetWebACL" => {
            let secret = json!({"ByteMatchStatement": {"SearchString": "Q0FOQVJZ-CANARY2",
                "FieldToMatch": {"SingleHeader": {"Name": "x-from-cdn"}}}});
            let set = json!({"IPSetReferenceStatement": {"ARN": arn("ipset", "office")}});
            let header = json!([{"Name": "x-checked", "Value": "CANARY3"}]);
            json!({"WebACL": {"Name": "front", "Rules": [
                {"Name": "deep", "Statement": {"AndStatement": {"Statements": [
                    {"NotStatement": {"Statement": set}},
                    {"OrStatement": {"Statements": [secret, secret]}}]}},
                 "Action": {"Allow": {"CustomRequestHandling": {"InsertHeaders": header}}}}]}})
        }
        "ListResourcesForWebACL" => {
            let is_global = input["WebACLArn"].as_str().unwrap().contains(":global/");
            let arns = match input["ResourceType"].as_str().unwrap() {
                "APPSYNC" => json!(["arn:aws:appsync:us-east-1:111122223333:apis/g"]),
                "AMPLIFY" if is_global => json!(["arn:aws:amplify:us-east-1:111122223333:apps/a"]),
                _ => json!([]),
            };
            json!({ "ResourceArns": arns })
        }
        // One tag on each page.
        "ListTagsForResource" => {
            let arn = &input["ResourceARN"];
            let page =
                |key: &str| json!({"ResourceARN": arn, "TagList": [{"Key": key, "Value": "x"}]});
            if input["NextMarker"].is_null() {
                json!({"TagInfoForResource": page("one"), "NextMarker": "more"})
            } else {
                json!({ "TagInfoForResource": page("two") })
            }
        }
        _ => json!({}),
    };
    (200, body.to_string())
}

#[test]
fn web_acls_of_the_region_and_of_cloudfront_are_both_read() {
    let scopes = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&scopes);
    let aws = FakeAws::start(move |call, input| {
        if call == "ListWebACLs" {
            log.lock().unwrap().push(input["Scope"].to_string());
        }
        waf(call, input)
    });
    let sql = "SELECT type || ' ' || region || ' ' || tags FROM resources ORDER BY 1";
    let found = query("wafv2", &aws, sql, nothing_leaks);
    let tags = r#"{"one":"x","two":"x"}"#;
    let expected = ["ip-set", "regex-pattern-set", "web-acl"]
        .into_iter()
        .flat_map(|kind| ["global", "us-east-1"].map(|place| format!("{kind} {place} {tags}")));
    assert_eq!(found, Vec::from_iter(expected));
    let mut scopes = scopes.lock().unwrap();
    scopes.sort();
    assert_eq!(*scopes, [r#""CLOUDFRONT""#, r#""REGIONAL""#]);
    assert!(aws.scopes().contains(&"us-east-1/wafv2".to_owned()));
}

#[test]
fn a_web_acl_shows_its_sets_and_what_it_protects() {
    let aws = FakeAws::start(waf);
    let sql = "SELECT iif(from_path LIKE '%/global/%', 'global ', 'regional ') || from_name || ' ' || kind
            || ' ' || to_ref FROM connections WHERE kind != 'mentions' ORDER BY 1";
    let arn = |place: &str| format!("arn:aws:wafv2:us-east-1:111122223333:{place}/ipset/office/1");
    assert_eq!(
        query("wafv2", &aws, sql, nothing_leaks),
        [
            format!("global front contains {}", arn("global")),
            "global front used_by arn:aws:amplify:us-east-1:111122223333:apps/a".to_owned(),
            format!("regional front contains {}", arn("regional")),
            "regional front used_by arn:aws:appsync:us-east-1:111122223333:apis/g".to_owned(),
        ]
    );
    // What the rules look at stays visible.
    let sql = "SELECT count(*) || '' FROM resources, json_tree(config)
        WHERE key = 'Name' AND atom = 'x-from-cdn'";
    assert_eq!(query("wafv2", &aws, sql, |_| {}), ["4"]);
}

/// WAF has its own way to write that something does not exist.
#[test]
fn a_web_acl_that_was_deleted_in_between_is_said_to_be_gone() {
    let aws = FakeAws::start(|call, input| match call {
        "GetWebACL" => (
            400,
            json!({"__type": "WAFNonexistentItemException"}).to_string(),
        ),
        _ => waf(call, input),
    });
    let sql = "SELECT DISTINCT status || ' ' || reason FROM coverage
        WHERE status IN ('failed', 'partial')";
    let gone = "partial AWS no longer finds it. It may have been deleted during the sync.";
    assert_eq!(query("wafv2", &aws, sql, |_| {}), [gone]);
}
