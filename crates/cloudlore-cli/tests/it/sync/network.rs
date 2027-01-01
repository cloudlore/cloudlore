//! Lost connections, throttling, and what cloudlore sends over the network.

use std::time::{Duration, Instant};

use super::{BASE, answer, database, error, queues, status_of, text};
use crate::common::{FakeAws, HANGS_UP, OFFLINE, TempDir, cloudlore, contains, sync, workspace};
use serde_json::json;

#[test]
fn a_closed_port_says_that_it_could_not_connect() {
    let home = TempDir::new();
    // Port 1 needs special rights, so nothing listens there.
    let output = cloudlore(home.path(), "http://127.0.0.1:1")
        .args(["sync", "--only", "sqs", "--region", "us-east-1"])
        .args(["--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(contains(&output.stderr, "could not connect"));
}

#[test]
fn throttled_calls_are_tried_again() {
    let home = TempDir::new();
    let tries = std::sync::atomic::AtomicU32::new(0);
    let aws = FakeAws::start(move |call, _| {
        if call == "ListQueues" && tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            return error("ThrottlingException");
        }
        (200, "{}".to_owned())
    });
    assert!(sync(home.path(), &aws.url).status.success());
    assert_eq!(
        aws.sorted_calls(),
        [
            "GetCallerIdentity",
            "GetResources",
            "ListQueues",
            "ListQueues"
        ]
    );
}

/// The account's own systems share its limits, so one refusal must slow down every request.
#[test]
fn a_throttled_call_holds_back_all_others() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let home = TempDir::new();
    let names: Vec<String> = (0..40).map(|number| format!("q{number}")).collect();
    // When each request came, and when one was refused.
    let times = Arc::new(Mutex::new((Vec::new(), None::<Instant>)));
    let log = Arc::clone(&times);
    let aws = FakeAws::start(move |call, input| {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let answer = answer(&names, call, input);
        if call != "GetQueueAttributes" {
            return answer;
        }
        let now = Instant::now();
        {
            let mut log = log.lock().unwrap();
            log.0.push(now);
            // The last of the first ten, so that others would go on without it.
            if log.1.is_none() && input["QueueUrl"].as_str().unwrap().ends_with("/q9") {
                log.1 = Some(now);
                return error("ThrottlingException");
            }
        }
        std::thread::sleep(Duration::from_millis(150));
        answer
    });
    assert!(sync(home.path(), &aws.url).status.success());
    let (all, refused) = &*times.lock().unwrap();
    assert_eq!(all.len(), 41);
    // The first wait is 400 ms. What was on its way at that moment may still arrive.
    let after = |time: &&Instant| time.saturating_duration_since(refused.unwrap()).as_millis();
    let early = all.iter().filter(|time| (100..350).contains(&after(time)));
    assert_eq!(early.count(), 0);
}

#[test]
fn a_lost_network_stops_the_sync_and_keeps_the_old_copy() {
    let (home, good) = (TempDir::new(), queues(&["jobs"]));
    let out = home.path().join("out");
    assert!(sync(home.path(), &good.url).status.success());

    let bad = FakeAws::start(|call, _| match call {
        "ListQueues" => {
            let urls: Vec<_> = (0..100).map(|i| format!("{BASE}new{i}")).collect();
            (200, json!({ "QueueUrls": urls }).to_string())
        }
        _ => (OFFLINE, String::new()),
    });
    let output = sync(home.path(), &bad.url);
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("AWS stopped answering"), "{error}");
    assert_eq!(text(&database(&out), "SELECT name FROM resources"), "jobs");
    // Only the calls that were already on their way, not all 100.
    let mut calls = bad.calls();
    calls.retain(|call| call == "GetQueueAttributes");
    assert!(calls.len() <= 60, "{}", calls.len());
}

#[test]
fn one_address_that_does_not_answer_is_only_a_gap() {
    let status = status_of("ListQueues", |call, _| match call {
        "ListQueues" => (HANGS_UP, String::new()),
        _ => (200, "{}".to_owned()),
    });
    assert_eq!(status, "failed");
}

/// A laptop that changes its network is offline for some seconds. That is longer than all tries of
/// one request, but the network is back when the question about it gets an answer.
#[test]
fn a_short_outage_leaves_no_gap() {
    let names = || (0..30).map(|i| format!("q{i:02}"));
    let start = std::sync::OnceLock::new();
    let aws = FakeAws::start_in_regions(move |_, call, input| {
        if call == "GetQueueAttributes" {
            start.get_or_init(Instant::now);
        }
        // All tries of one request take 6 seconds.
        let is_out = |start: &Instant| start.elapsed() < Duration::from_millis(7500);
        if start.get().is_some_and(is_out) {
            return Some((HANGS_UP, String::new()));
        }
        let names: Vec<String> = names().collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let is_queue_call = !["GetCallerIdentity", "GetResources"].contains(&call);
        is_queue_call.then(|| answer(&names, call, input))
    });
    let home = TempDir::new();
    let output = sync(home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let copy = database(&home.path().join("out"));
    let gaps = "SELECT count(*) || '' FROM coverage WHERE status IN ('failed', 'partial')";
    assert_eq!(text(&copy, gaps), "0", "{output:?}");
    let read = "SELECT count(*) || '' FROM resources WHERE config LIKE '%RedrivePolicy%'";
    assert_eq!(text(&copy, read), "30");
}

#[test]
fn server_errors_are_tried_again_whatever_their_name() {
    let tries = std::sync::atomic::AtomicU32::new(0);
    let status = status_of("ListQueues", move |call, _| {
        if call == "ListQueues" && tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            return (503, error("SomethingNewException").1);
        }
        (200, "{}".to_owned())
    });
    assert_eq!(status, "ok");
}

/// Names what was sent and what came of it. Never what is in an answer, or whom a call is about.
#[test]
fn verbose_shows_each_request_and_nothing_secret() {
    let run = |verbose: bool| {
        let tries = std::sync::atomic::AtomicU32::new(0);
        let aws = FakeAws::start(move |call, input| match call {
            "ListQueues" if tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 => {
                error("ThrottlingException")
            }
            "ListQueueTags" => error("AccessDenied"),
            _ => answer(&["canary-queue"], call, input),
        });
        let home = TempDir::new();
        let mut command = cloudlore(home.path(), &aws.url);
        command
            .args(["sync", "--only", "sqs", "--region", "us-east-1"])
            .args(["--out", "out", "--test-allowlist"])
            .arg(workspace("testdata/allowlist.toml"));
        if verbose {
            command.arg("--verbose");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        (String::from_utf8(output.stderr).unwrap(), aws.calls().len())
    };
    let (text, sent) = run(true);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), sent, "{text}");
    let of = |call: &str| {
        let found = lines.iter().filter(|line| line.contains(call));
        found.copied().collect::<Vec<_>>()
    };
    let lists = of(" sqs:ListQueues us-east-1 ");
    assert_eq!(lists.len(), 2, "{text}");
    let busy = "AWS said ThrottlingException, try 1, trying again";
    assert!(lists[0].ends_with(busy), "{text}");
    assert!(lists[1].contains(" ok, try 2, held back 0."), "{text}");
    assert!(of(" sts:GetCallerIdentity ")[0].ends_with(" ok"), "{text}");
    let denied = of(" sqs:ListQueueTags ");
    assert!(denied[0].ends_with("AWS said AccessDenied"), "{text}");
    for secret in [
        "canary",
        "CANARY",
        "TESTKEY",
        "TESTSECRETKEY",
        "TESTSESSION",
        "111122223333",
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert_eq!(run(false).0, "");
}

#[test]
fn redirects_are_not_followed() {
    let (home, other) = (TempDir::new(), queues(&["jobs"]));
    let target = other.url.clone();
    let aws = FakeAws::start(move |_, _| (307, target.clone()));
    assert!(sync(home.path(), &aws.url).status.success());
    assert!(other.calls().is_empty());
}

#[test]
fn local_requests_never_go_through_a_proxy() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let output = cloudlore(home.path(), &aws.url)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("http_proxy", "http://127.0.0.1:1")
        .args(["sync", "--only", "sqs", "--region", "us-east-1"])
        .args(["--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// The systems of the account share the quotas of AWS, so cloudlore only takes half of one.
#[test]
fn calls_with_a_known_quota_are_spread_out() {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    let home = TempDir::new();
    let times = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&times);
    let aws = FakeAws::start(move |call, _| {
        let body = match call {
            "DescribeLogGroups" => {
                let group = |n| {
                    json!({"logGroupName": format!("g{n}"), "logGroupArn":
                    format!("arn:aws:logs:us-east-1:111122223333:log-group:g{n}")})
                };
                json!({"logGroups": (0..4).map(group).collect::<Vec<_>>()})
            }
            "DescribeSubscriptionFilters" => {
                log.lock().unwrap().push(Instant::now());
                json!({"subscriptionFilters": []})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let output = crate::common::sync_only("logs", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let times = times.lock().unwrap();
    assert_eq!(times.len(), 4);
    // Half of 5 per second leaves 400 ms between two.
    let took = times[3].duration_since(times[0]).as_millis();
    assert!((1000..5000).contains(&took), "{took} ms");
}

/// While all requests wait after "too many requests", their turns must not pile up.
#[test]
fn a_known_quota_also_holds_after_throttling() {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    let home = TempDir::new();
    let times = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&times);
    let aws = FakeAws::start(move |call, _| {
        let body = match call {
            "DescribeLogGroups" => {
                let group = |n| {
                    json!({"logGroupName": format!("g{n}"), "logGroupArn":
                    format!("arn:aws:logs:us-east-1:111122223333:log-group:g{n}")})
                };
                json!({"logGroups": (0..10).map(group).collect::<Vec<_>>()})
            }
            "DescribeSubscriptionFilters" => {
                let mut log = log.lock().unwrap();
                log.push(Instant::now());
                if log.len() <= 12 {
                    return error("ThrottlingException");
                }
                json!({"subscriptionFilters": []})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let output = crate::common::sync_only("logs", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let times = times.lock().unwrap();
    assert_eq!(times.len(), 22);
    for pair in times.windows(2) {
        let gap = pair[1].duration_since(pair[0]).as_millis();
        assert!(gap > 200, "{gap} ms between two calls");
    }
}

#[test]
fn a_call_that_is_throttled_for_long_is_not_given_up_soon() {
    let home = TempDir::new();
    let tries = std::sync::atomic::AtomicU32::new(0);
    let aws = FakeAws::start(move |call, _| {
        if call == "ListQueues" && tries.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 5 {
            return error("ThrottlingException");
        }
        (200, "{}".to_owned())
    });
    assert!(sync(home.path(), &aws.url).status.success());
    assert_eq!(
        aws.calls()
            .iter()
            .filter(|call| *call == "ListQueues")
            .count(),
        6
    );
}
