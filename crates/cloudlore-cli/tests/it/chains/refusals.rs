//! Refused calls that can mean that the login ended.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::{column, refuse};
use crate::common::{FakeAws, TempDir, cloudlore, contains, sync_only};
use serde_json::json;

/// `region` has a bucket whose settings are refused as if the login was bad. AWS still knows the
/// login if it was asked for less than `known` times before.
fn refused_buckets(region: &'static str, known: usize) -> FakeAws {
    let asked = AtomicUsize::new(0);
    FakeAws::start_in_regions(move |_, path, _| {
        let error = "<Error><Code>InvalidAccessKeyId</Code></Error>".to_owned();
        if path == "GetCallerIdentity" {
            let is_known = asked.fetch_add(1, Ordering::SeqCst) < known;
            return (!is_known).then_some((403, error));
        }
        if path.starts_with("/?") {
            let bucket = format!(
                "<Bucket><Name>b</Name><BucketRegion>{region}</BucketRegion>\
                 <BucketArn>arn:aws:s3:::b</BucketArn></Bucket>"
            );
            return Some((200, format!("<R><Buckets>{bucket}</Buckets></R>")));
        }
        Some(if path.starts_with("/b") {
            (403, error)
        } else {
            (200, "<R/>".to_owned())
        })
    })
}

/// A region that is not switched on, or a service that does not take these keys, refuses a good
/// login with the same error as a bad one. So AWS is asked whether it still knows the login.
#[test]
fn a_login_only_ends_if_aws_does_not_know_it_any_more() {
    for region in ["eu-west-1", "us-east-1"] {
        let aws = refused_buckets(region, usize::MAX);
        let home = TempDir::new();
        let output = sync_only("s3", home.path(), &aws.url);
        assert!(output.status.success(), "{region}: {output:?}");
        let out = home.path().join("out");
        let sql = "SELECT status || ' ' || reason FROM coverage WHERE call = 'GetBucketPolicy'";
        let gaps = column(&out, sql);
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(
            gaps[0].starts_with("failed s3 refused this login"),
            "{gaps:?}"
        );
        // Not once for each of the refused calls. The first is the one at the start.
        let asked = |aws: &FakeAws| {
            let calls = aws.calls();
            calls
                .iter()
                .filter(|call| *call == "GetCallerIdentity")
                .count()
        };
        assert!((2..=3).contains(&asked(&aws)), "{:?}", aws.calls());

        // The login ends, right away or after AWS said that it still knows it.
        for known in [1, 2] {
            let aws = refused_buckets(region, known);
            let output = sync_only("s3", home.path(), &aws.url);
            assert!(!output.status.success(), "{region}, {known}: {output:?}");
            assert!(
                contains(&output.stderr, "the AWS login stopped working"),
                "{region}, {known}: {output:?}"
            );
            assert_eq!(column(&out, sql), gaps, "the earlier copy was replaced");
        }
    }
}

/// A busy AWS says nothing about the login. The sync still cannot tell what the refused
/// calls mean, so it stops, but it must not blame the login.
#[test]
fn a_busy_answer_about_the_login_does_not_mean_that_it_ended() {
    let asked = std::sync::atomic::AtomicU32::new(0);
    let aws = FakeAws::start_in_regions(move |_, call, _| match call {
        "GetCallerIdentity" if asked.fetch_add(1, Ordering::SeqCst) > 0 => {
            refuse("ServiceUnavailable").map(|(_, body)| (503, body))
        }
        "ListQueues" => Some((400, json!({"__type": "InvalidClientTokenId"}).to_string())),
        _ => None,
    });
    let home = TempDir::new();
    let output = sync_only("sqs", home.path(), &aws.url);
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.contains("login stopped working"), "{error}");
    assert!(
        error.contains("could not find out whether the login still works"),
        "{error}"
    );
    assert!(!home.path().join("out").exists());
}

/// Hundreds of refused calls are one question about the login, not hundreds.
#[test]
fn many_refused_calls_ask_about_the_login_once() {
    let aws = FakeAws::start(|path, _| {
        if path.starts_with("/?") {
            let bucket = |n| {
                format!(
                    "<Bucket><Name>b{n}</Name><BucketRegion>us-east-1</BucketRegion>\
                     <BucketArn>arn:aws:s3:::b{n}</BucketArn></Bucket>"
                )
            };
            let all: String = (0..40).map(bucket).collect();
            return (200, format!("<R><Buckets>{all}</Buckets></R>"));
        }
        let error = "<Error><Code>InvalidAccessKeyId</Code></Error>";
        (403, error.to_owned())
    });
    let home = TempDir::new();
    let output = sync_only("s3", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let (about_login, others): (Vec<String>, Vec<String>) = aws
        .calls()
        .into_iter()
        .partition(|call| call == "GetCallerIdentity");
    assert!(others.len() > 400, "{}", others.len());
    // At the start, after the first refused call, and at the end.
    assert_eq!(about_login.len(), 3);

    let plan = cloudlore(home.path(), &aws.url)
        .args(["sync", "--dry-run", "--only", "s3"])
        .output()
        .unwrap();
    assert!(
        contains(&plan.stdout, "or a service refuses the login"),
        "{plan:?}"
    );
}

/// Keys from `sts:GetSessionToken` without an MFA code work everywhere except IAM.
#[test]
fn one_service_that_refuses_the_login_is_a_gap() {
    let answer = |iam_works: bool| {
        FakeAws::start(move |call, _| {
            let empty = format!("<{call}Response><{call}Result/></{call}Response>");
            let error =
                "<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>";
            match call {
                "GetAccountAuthorizationDetails" | "ListInstanceProfiles" if !iam_works => {
                    (403, error.to_owned())
                }
                "GetAccountAuthorizationDetails" => (
                    200,
                    format!(
                        "<{call}Response><{call}Result><UserDetailList><member><UserName>ann</UserName>\
                         <Arn>arn:aws:iam::111122223333:user/ann</Arn></member></UserDetailList>\
                         </{call}Result></{call}Response>"
                    ),
                ),
                "ListQueues" => (
                    200,
                    json!({"QueueUrls": ["https://sqs/1/jobs"]}).to_string(),
                ),
                "GetQueueAttributes" => {
                    let arn = "arn:aws:sqs:us-east-1:111122223333:jobs";
                    (200, json!({"Attributes": {"QueueArn": arn}}).to_string())
                }
                "ListQueueTags" => (200, "{}".to_owned()),
                _ => (200, empty),
            }
        })
    };
    let home = TempDir::new();
    let output = sync_only("iam,sqs", home.path(), &answer(false).url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    assert_eq!(column(&out, "SELECT name FROM resources"), ["jobs"]);
    let sql = "SELECT reason FROM coverage WHERE call = 'GetAccountAuthorizationDetails'";
    let reasons = column(&out, sql);
    assert!(reasons[0].contains("sts:GetSessionToken"), "{reasons:?}");
    // A better copy is not replaced by one without IAM.
    let home = TempDir::new();
    assert!(
        sync_only("iam,sqs", home.path(), &answer(true).url)
            .status
            .success()
    );
    assert!(
        !sync_only("iam,sqs", home.path(), &answer(false).url)
            .status
            .success()
    );
    let names = column(
        &home.path().join("out"),
        "SELECT name FROM resources ORDER BY 1",
    );
    assert_eq!(names, ["ann", "jobs"]);
}
