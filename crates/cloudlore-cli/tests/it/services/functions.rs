//! What is special about Lambda.

use super::{FUNCTION, KEY, gaps, lambda, query};
use crate::common::{FakeAws, TempDir, contains, everything, sync_only};
use serde_json::json;

#[test]
fn environment_values_are_hidden_but_their_links_are_kept() {
    let queue = "arn:aws:sqs:us-east-1:111122223333:jobs";
    let environment = json!({"Variables": {"PLAIN": "CANARY-plain", "QUEUE": queue}});
    let aws = lambda(json!({ "Environment": environment }), json!([]));
    let sql = "SELECT to_ref || ' ' || source_field FROM links";
    let links = query("lambda", &aws, sql, |out| {
        assert!(!contains(&everything(out), "CANARY"));
        assert!(contains(&everything(out), "PLAIN"));
    });
    assert_eq!(
        links,
        [format!("{queue} ListFunctions.Environment.Variables.QUEUE")]
    );
}

#[test]
fn a_function_without_a_policy_is_not_a_gap() {
    let aws = lambda(json!({}), json!([]));
    assert_eq!(
        gaps("lambda", &aws),
        [
            "GetPolicy not_set -",
            // The published versions, and the image.
            "ListFunctions skipped -",
            "ListFunctions skipped -",
            "GetPolicy skipped -"
        ]
    );
    let tags = query("lambda", &aws, "SELECT tags FROM resources", |_| {});
    assert_eq!(tags, [r#"{"team":"blue"}"#]);
}

#[test]
fn settings_that_lambda_could_not_decrypt_are_a_gap() {
    let error = json!({"Error": {"ErrorCode": "AccessDenied", "Message": "CANARY"}});
    for field in ["Environment", "ImageConfigResponse", "RuntimeVersionConfig"] {
        let aws = lambda(json!({ field: error }), json!([]));
        let sql = "SELECT call || ' ' || status || ' ' || coalesce(parent, '-') FROM coverage
            WHERE status NOT IN ('ok', 'not_supported')";
        let gaps = query("lambda", &aws, sql, |out| {
            assert!(!contains(&everything(out), "CANARY"), "{field}");
        });
        assert_eq!(
            gaps,
            [
                "ListFunctions partial arn:aws:lambda:us-east-1:111122223333:function:worker",
                "GetPolicy not_set -",
                "ListFunctions skipped -",
                "ListFunctions skipped -",
                "GetPolicy skipped -"
            ]
        );
    }
}

#[test]
fn triggers_are_matched_to_their_function() {
    let stream = "arn:aws:dynamodb:us-east-1:111122223333:table/orders/stream/1";
    let mapping = |function: &str| json!({"FunctionArn": function, "EventSourceArn": stream});
    let live = mapping(&format!("{FUNCTION}:live"));
    let aws = lambda(json!({}), json!([live]));
    let sql = "SELECT kind || ' ' || to_ref FROM links WHERE kind != 'mentions'";
    assert_eq!(
        query("lambda", &aws, sql, |_| {}),
        [format!("reads_from {stream}")]
    );

    let gone = "arn:aws:lambda:us-east-1:111122223333:function:gone";
    let mut other = mapping(gone);
    other["UUID"] = json!("11112222-3333-4444-5555-666677778888");
    // Must not look like words of cloudlore.
    let odd = "arn:aws:kafka:us-east-1:111122223333:topic/a, but all is fine";
    other["EventSourceArn"] = json!(odd);
    let aws = lambda(json!({}), json!([live, other]));
    let sql = "SELECT call || ' ' || parent || ' ' || reason FROM coverage
        WHERE status = 'left_behind'";
    assert_eq!(
        query("lambda", &aws, sql, |_| {}),
        [format!(
            "ListEventSourceMappings {gone} the function does not exist, \
             UUID: 11112222-3333-4444-5555-666677778888, EventSourceArn: `{odd}`"
        )]
    );
}

/// The function could be one that the list did not return.
#[test]
fn a_trigger_is_only_left_behind_if_all_functions_are_known() {
    let gone = "arn:aws:lambda:us-east-1:111122223333:function:gone";
    let aws = FakeAws::start(move |path, _| match path.split('?').next().unwrap() {
        "/2015-03-31/functions" => (403, json!({"code": "AccessDeniedException"}).to_string()),
        "/2015-03-31/event-source-mappings" => (
            200,
            json!({ "EventSourceMappings": [{ "FunctionArn": gone }] }).to_string(),
        ),
        _ => (200, "{}".to_owned()),
    });
    let gaps = gaps("lambda", &aws);
    let row = format!("ListEventSourceMappings partial {gone}");
    assert!(gaps.contains(&row), "{gaps:?}");
}

#[test]
fn a_trigger_left_behind_does_not_block_the_next_sync() {
    let home = TempDir::new();
    let sync = |mappings| {
        let aws = lambda(json!({}), mappings);
        let output = sync_only("lambda", home.path(), &aws.url);
        assert!(output.status.success(), "{output:?}");
        assert!(contains(&output.stdout, " 0 gaps"), "{output:?}");
    };
    sync(json!([]));
    let gone = json!([{"FunctionArn": "arn:aws:lambda:us-east-1:111122223333:function:gone"}]);
    sync(gone.clone());
    sync(gone);
}

#[test]
fn a_hidden_value_only_leaves_the_start_of_an_unknown_link() {
    let queue = "arn:aws:sqs:us-east-1:111122223333:jobs";
    let environment = json!({"Variables": {
        "A": format!("{queue}|CANARY"),
        "B": format!("{queue}:CANARY"),
        "C": "https://abc.execute-api.us-east-1.amazonaws.com/prod/hook/CANARY",
    }});
    let aws = lambda(json!({ "Environment": environment }), json!([]));
    let links = query(
        "lambda",
        &aws,
        "SELECT to_ref FROM links ORDER BY 1",
        |out| {
            assert!(!contains(&everything(out), "CANARY"));
        },
    );
    assert_eq!(
        links,
        [
            queue,
            &format!("{queue}:*"),
            "https://abc.execute-api.us-east-1.amazonaws.com"
        ]
    );
}

/// The ID of a resource can be the whole value, without anything that says what it is.
#[test]
fn bare_ids_in_hidden_variables_are_links() {
    let aws = FakeAws::start(|call, _| {
        let body = match call {
            "ListKeys" => json!({"Keys": [{"KeyId": "1234", "KeyArn": KEY}], "Truncated": false}),
            "ListAliases" => json!({"Aliases": [
                {"AliasName": "alias/app", "TargetKeyId": "1234"}]}),
            "ListEventBuses" => json!({"EventBuses": [
                {"Name": "orders", "Arn": "arn:aws:events:us-east-1:111122223333:event-bus/orders"},
                {"Name": "prod", "Arn": "arn:aws:events:us-east-1:111122223333:event-bus/prod"},
            ]}),
            path if path.starts_with("/2015-03-31/functions") && !path.contains("policy") => {
                json!({"Functions": [{
                    "FunctionName": "f",
                    "FunctionArn": "arn:aws:lambda:us-east-1:111122223333:function:f",
                    "Environment": {"Variables": {
                        "KEYS": "x, 1234", "BUS": "orders", "STAGE": "prod"}},
                }]})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT t.name || ' ' || l.kind || ' ' || l.source_field FROM links l \
        JOIN resources f ON f.id = l.from_id JOIN resources t ON t.id = l.to_id \
        WHERE f.type = 'function' ORDER BY 1";
    assert_eq!(
        query("events,kms,lambda", &aws, sql, |_| {}),
        [
            "app mentions ListFunctions.Environment.Variables.KEYS",
            "orders mentions ListFunctions.Environment.Variables.BUS",
        ]
    );
}
