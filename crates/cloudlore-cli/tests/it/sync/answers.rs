//! Answers that are long, odd, incomplete or refused.

use super::{BASE, arn, database, error, status_of, text};
use crate::common::{FakeAws, TempDir, contains, everything, sync};
use serde_json::json;

#[test]
fn denied_calls_are_reported_without_their_message() {
    let home = TempDir::new();
    let aws = FakeAws::start(|call, _| match call {
        "ListQueues" => (
            200,
            json!({"QueueUrls": [format!("{BASE}jobs")]}).to_string(),
        ),
        "ListQueueTags" => (200, "{}".to_owned()),
        _ => error("AccessDeniedException"),
    });
    let output = sync(home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    let db = database(&out);
    let sql = "SELECT status || ' ' || parent FROM coverage WHERE call = 'GetQueueAttributes'";
    assert_eq!(
        text(&db, sql),
        "denied arn:aws:sqs:us-east-1:111122223333:jobs"
    );
    assert_eq!(
        text(&db, "SELECT id FROM resources"),
        "arn:aws:sqs:us-east-1:111122223333:jobs"
    );
    assert!(!contains(&everything(&out), "CANARY"));
}

#[test]
fn pages_are_followed_and_a_broken_page_is_partial() {
    for (last_page_works, status) in [(true, "ok"), (false, "partial")] {
        let home = TempDir::new();
        let aws = FakeAws::start(
            move |call, input| match (call, input["NextToken"].as_str()) {
                ("ListQueues", None) => {
                    assert_eq!(input["MaxResults"], 1000);
                    let page = json!({"QueueUrls": [format!("{BASE}a")], "NextToken": "2"});
                    (200, page.to_string())
                }
                ("ListQueues", Some("2")) if last_page_works => {
                    (200, json!({"QueueUrls": [format!("{BASE}b")]}).to_string())
                }
                ("ListQueues", _) => error("InvalidParameterValue"),
                _ => (200, "{}".to_owned()),
            },
        );
        assert!(sync(home.path(), &aws.url).status.success());
        let db = database(&home.path().join("out"));
        let sql = "SELECT status || ' ' || count FROM coverage WHERE call = 'ListQueues'";
        let count = if last_page_works { 2 } else { 1 };
        assert_eq!(text(&db, sql), format!("{status} {count}"));
    }
}

#[test]
fn a_long_list_is_read_to_its_end() {
    let aws = FakeAws::start(|call, input| {
        let page: usize = input["NextToken"]
            .as_str()
            .map_or(0, |text| text.parse().unwrap());
        let body = match call {
            "ListQueues" if page < 300 => {
                json!({"QueueUrls": [], "NextToken": (page + 1).to_string()})
            }
            "ListQueues" => json!({"QueueUrls": [format!("{BASE}last")]}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    assert!(sync(home.path(), &aws.url).status.success());
    let db = database(&home.path().join("out"));
    let sql = "SELECT status || ' ' || count FROM coverage WHERE call = 'ListQueues'";
    assert_eq!(text(&db, sql), "ok 1");
}

#[test]
fn a_list_that_goes_in_circles_is_a_gap() {
    let aws = FakeAws::start(|call, _| {
        let body = match call {
            "ListQueues" => json!({"QueueUrls": [format!("{BASE}a")], "NextToken": "same"}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    assert!(sync(home.path(), &aws.url).status.success());
    let lists = aws.calls();
    let lists = lists.iter().filter(|call| *call == "ListQueues");
    assert_eq!(lists.count(), 2);
    let db = database(&home.path().join("out"));
    let sql = "SELECT status || ' ' || reason FROM coverage WHERE call = 'ListQueues'";
    assert_eq!(text(&db, sql), "partial the list never ended");
}

#[test]
fn odd_answers_are_never_reported_as_complete() {
    let url = || format!("{BASE}jobs");
    let pages = [
        json!({"QueueUrls": [url()], "NextToken": 7}),
        // The same page for ever.
        json!({"QueueUrls": [url()], "NextToken": "again"}),
        json!({"QueueUrls": [url(), 7]}),
    ];
    for page in pages {
        let status = status_of("ListQueues", move |call, _| match call {
            "ListQueues" => (200, page.to_string()),
            _ => (200, "{}".to_owned()),
        });
        assert_eq!(status, "partial");
    }
    // Without the list, only an answer that says nothing else can mean that there is none.
    for (page, expected) in [
        (json!({"message": "oops"}), "partial"),
        (json!({"queueUrls": [url()]}), "partial"),
        (json!({}), "ok"),
    ] {
        let status = status_of("ListQueues", move |_, _| (200, page.to_string()));
        assert_eq!(status, expected);
    }
    for attributes in [
        json!({}),
        json!({"QueueArn": arn("jobs"), "RedrivePolicy": "not json"}),
    ] {
        let status = status_of("GetQueueAttributes", move |call, _| match call {
            "ListQueues" => (200, json!({"QueueUrls": [url()]}).to_string()),
            _ => (200, json!({"Attributes": attributes}).to_string()),
        });
        assert_eq!(status, "partial");
    }
}

#[test]
fn detail_calls_are_not_ok_when_the_list_failed() {
    let status = status_of("GetQueueAttributes", |_, _| error("AccessDenied"));
    assert_eq!(status, "denied");
    let status = status_of("GetQueueAttributes", |_, _| (200, "{}".to_owned()));
    assert_eq!(status, "ok", "there really are no queues");
}

#[test]
fn a_denied_resource_keeps_its_incoming_links() {
    let home = TempDir::new();
    let aws = FakeAws::start(|call, input| match call {
        "ListQueues" => {
            let urls = ["jobs", "dlq"].map(|name| format!("{BASE}{name}"));
            (200, json!({ "QueueUrls": urls }).to_string())
        }
        "GetQueueAttributes" if input["QueueUrl"] == format!("{BASE}dlq") => error("AccessDenied"),
        "GetQueueAttributes" => {
            let redrive = json!({"deadLetterTargetArn": arn("dlq")}).to_string();
            let attributes = json!({"QueueArn": arn("jobs"), "RedrivePolicy": redrive});
            (200, json!({"Attributes": attributes}).to_string())
        }
        _ => (200, "{}".to_owned()),
    });
    assert!(sync(home.path(), &aws.url).status.success());
    let sql = "SELECT to_id FROM links WHERE kind = 'sends_failures_to'";
    assert_eq!(text(&database(&home.path().join("out")), sql), arn("dlq"));
}

#[test]
fn a_later_page_without_the_list_is_a_gap() {
    let home = TempDir::new();
    let aws = FakeAws::start(|call, input| {
        let body = match call {
            "ListQueues" if input["NextToken"].is_null() => {
                json!({"QueueUrls": ["https://sqs/1/jobs"], "NextToken": "t"})
            }
            "ListQueues" => json!({"message": "oops"}),
            "GetQueueAttributes" => json!({"Attributes":
                {"QueueArn": "arn:aws:sqs:us-east-1:111122223333:jobs"}}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let output = crate::common::sync_only("sqs", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let db = rusqlite::Connection::open(home.path().join("out/cloudlore.db")).unwrap();
    let sql = "SELECT status || ' ' || count FROM coverage WHERE call = 'ListQueues'";
    let row: String = db.query_row(sql, [], |row| row.get(0)).unwrap();
    assert_eq!(row, "partial 1");
}
