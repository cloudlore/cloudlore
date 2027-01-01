//! What cloudlore asks at the same time, and that this changes nothing in the copy.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{arn, database, text};
use crate::common::{FakeAws, HANGS_UP, TempDir, sync_only};

/// When each request came and when it was answered.
type Times = Arc<Mutex<Vec<(Instant, Instant)>>>;

/// The most answers that had to be there before the next request was sent.
fn in_a_row(times: &Times) -> usize {
    let mut times = times.lock().unwrap().clone();
    times.sort_by_key(|(_, end)| *end);
    let mut last: Option<Instant> = None;
    let mut count = 0;
    for (start, end) in times {
        if last.is_none_or(|last| start >= last) {
            count += 1;
            last = Some(end);
        }
    }
    count
}

/// Application Auto Scaling needs 45 questions, also if nothing scales.
#[test]
fn lists_that_need_nothing_from_each_other_do_not_wait() {
    let times = Times::default();
    let log = Arc::clone(&times);
    let aws = FakeAws::start(move |_, _| {
        let start = Instant::now();
        std::thread::sleep(Duration::from_millis(100));
        log.lock().unwrap().push((start, Instant::now()));
        (200, "{}".to_owned())
    });
    let home = TempDir::new();
    let output = sync_only("application-autoscaling", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(times.lock().unwrap().len(), 45);
    let rounds = in_a_row(&times);
    // Ten at once. A busy machine can need some more.
    assert!((5..=12).contains(&rounds), "{rounds}");
}

/// Never more than ten requests to one service, however many calls can run at the same time.
#[test]
fn a_service_never_gets_more_than_ten_requests_at_once() {
    let times = Times::default();
    let log = Arc::clone(&times);
    let aws = FakeAws::start(move |path, _| {
        let start = Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        log.lock().unwrap().push((start, Instant::now()));
        if path.starts_with("/?") {
            let bucket = |n| {
                format!("<Bucket><Name>b{n}</Name><BucketRegion>us-east-1</BucketRegion></Bucket>")
            };
            let all: String = (0..20).map(bucket).collect();
            return (200, format!("<R><Buckets>{all}</Buckets></R>"));
        }
        (200, "<R/>".to_owned())
    });
    let home = TempDir::new();
    let output = sync_only("s3", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let times = times.lock().unwrap();
    assert!(times.len() > 200, "{}", times.len());
    let at_once = |at: &Instant| {
        let open = times.iter();
        open.filter(|(start, end)| start <= at && at < end).count()
    };
    let most = times.iter().map(|(start, _)| at_once(start)).max().unwrap();
    assert!((2..=10).contains(&most), "{most}");
}

/// Answers in another order each time, with some that fail and some tags that only the bulk call has.
fn account(seed: u64) -> FakeAws {
    let wait = move |call: &str, input: &Value| {
        let mut hasher = DefaultHasher::new();
        (seed, call, input.to_string()).hash(&mut hasher);
        std::thread::sleep(Duration::from_millis(hasher.finish() % 40));
    };
    let aws = FakeAws::start(move |call, input| {
        wait(call, input);
        let name = |field: &str| {
            let text = input[field].as_str().unwrap_or_default();
            text.rsplit(['/', ':']).next().unwrap().to_owned()
        };
        let body = match call {
            "ListQueues" => {
                let url = |n| format!("https://sqs.us-east-1.amazonaws.com/111122223333/q{n}");
                json!({"QueueUrls": (0..12).map(url).collect::<Vec<_>>()})
            }
            "GetQueueAttributes" if name("QueueUrl") == "q3" => return refused(),
            "GetQueueAttributes" => json!({"Attributes": {"QueueArn": arn(&name("QueueUrl"))}}),
            "ListQueueTags" if name("QueueUrl") == "q5" => return refused(),
            "ListQueueTags" => json!({"Tags": {"from": "sqs"}}),
            "ListTables" => json!({"TableNames": ["t1", "t2", "t3", "t4"]}),
            "DescribeTable" => {
                let arn = format!(
                    "arn:aws:dynamodb:us-east-1:111122223333:table/{}",
                    name("TableName")
                );
                json!({"Table": {"TableName": name("TableName"), "TableArn": arn}})
            }
            "DescribeTimeToLive" if name("TableName") == "t2" => return refused(),
            "GetResourcePolicy" | "DescribeContinuousBackups" if name("TableName") == "t4" => {
                return refused();
            }
            "ListKeys" => {
                let key = |n| {
                    json!({"KeyId": format!("k{n}"),
                        "KeyArn": format!("arn:aws:kms:us-east-1:111122223333:key/k{n}")})
                };
                json!({"Keys": (0..5).map(key).collect::<Vec<_>>()})
            }
            "GetKeyPolicy" if name("KeyId") == "k1" => return refused(),
            "DescribeScalableTargets" if input["ServiceNamespace"] == "kafka" => return refused(),
            "DescribeScalableTargets" => json!({"ScalableTargets": [{
                "ResourceId": format!("x/{}", name("ServiceNamespace")),
                "ScalableTargetARN": format!("arn:aws:application-autoscaling:us-east-1:\
                    111122223333:scalable-target/{}", name("ServiceNamespace"))}]}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    aws.answer_tags_with(move |_| {
        std::thread::sleep(Duration::from_millis(seed * 60));
        let tagged = [arn("q1"), arn("q2")];
        let tagged = tagged
            .map(|arn| json!({"ResourceARN": arn, "Tags": [{"Key": "from", "Value": "bulk"}]}));
        let body = json!({ "ResourceTagMappingList": tagged });
        (200, body.to_string())
    });
    aws
}

fn refused() -> (u16, String) {
    (400, json!({"__type": "ValidationException"}).to_string())
}

/// Two syncs of the same account give the same copy, also the same order of the gaps.
#[test]
fn the_order_of_the_answers_changes_nothing() {
    let run = |seed| {
        let (home, aws) = (TempDir::new(), account(seed));
        let output = sync_only(
            "sqs,dynamodb,kms,application-autoscaling",
            home.path(),
            &aws.url,
        );
        assert!(output.status.success(), "{output:?}");
        let db = database(&home.path().join("out"));
        let all = |sql: &str| text(&db, sql);
        (
            all(
                "SELECT group_concat(r, char(10)) FROM (SELECT id || ' ' || name || ' ' || tags
                || ' ' || config AS r FROM resources ORDER BY rowid)",
            ),
            all(
                "SELECT group_concat(r, char(10)) FROM (SELECT service || ' ' || call || ' ' ||
                coalesce(parent, '-') || ' ' || status || ' ' || reason || ' ' || count AS r
                FROM coverage ORDER BY rowid)",
            ),
            aws.sorted_calls(),
        )
    };
    let first = run(0);
    assert!(
        first.0.contains("bulk") && first.0.contains("sqs"),
        "{}",
        first.0
    );
    for seed in 1..5 {
        let other = run(seed);
        assert_eq!(first.0, other.0, "{seed}");
        assert_eq!(first.1, other.1, "{seed}");
        assert_eq!(first.2, other.2, "{seed}");
    }
}

/// What came of the queues, and of the tables next to them.
struct Mixed {
    /// How often it was asked for the attributes of a queue.
    asked: usize,
    /// One for each queue, also those that nobody asked about.
    gaps: String,
    other_gaps: String,
    /// Until the last request about a table, and about a queue.
    others: Duration,
    queues: Duration,
}

/// `answer` is what SQS says about the attributes of a queue, by how many such requests came before.
/// Nothing means that it works.
fn with_odd_queues(
    answer: impl Fn(usize) -> Option<(u16, String)> + Send + Sync + 'static,
) -> Mixed {
    let start = Instant::now();
    let times = Arc::new(Mutex::new((Vec::new(), Vec::new())));
    let log = Arc::clone(&times);
    let aws = FakeAws::start(move |call, input| {
        let body = match call {
            "ListQueues" => {
                let url = |n| format!("https://sqs.us-east-1.amazonaws.com/111122223333/q{n}");
                json!({"QueueUrls": (0..100).map(url).collect::<Vec<_>>()})
            }
            "GetQueueAttributes" => {
                let before = {
                    let mut log = log.lock().unwrap();
                    log.1.push(start.elapsed());
                    log.1.len() - 1
                };
                if let Some(answer) = answer(before) {
                    return answer;
                }
                let name = input["QueueUrl"].as_str().unwrap().rsplit('/').next();
                json!({"Attributes": {"QueueArn": arn(name.unwrap())}})
            }
            "ListTables" => {
                let names = (0..30).map(|n| format!("t{n}"));
                json!({"TableNames": names.collect::<Vec<_>>()})
            }
            "DescribeTable" => {
                let name = input["TableName"].as_str().unwrap();
                let arn = format!("arn:aws:dynamodb:us-east-1:111122223333:table/{name}");
                json!({"Table": {"TableName": name, "TableArn": arn}})
            }
            _ => json!({}),
        };
        if input["TableName"].is_string() {
            log.lock().unwrap().0.push(start.elapsed());
        }
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("sqs,dynamodb", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let db = database(&home.path().join("out"));
    let gaps = |what: &str| {
        let sql = "SELECT count(*) || '' FROM coverage WHERE status IN ('failed', 'partial') AND ";
        text(&db, &format!("{sql}{what}"))
    };
    let times = times.lock().unwrap();
    Mixed {
        asked: times.1.len(),
        gaps: gaps("call = 'GetQueueAttributes'"),
        other_gaps: gaps("service = 'dynamodb'"),
        others: *times.0.last().unwrap(),
        queues: *times.1.last().unwrap(),
    }
}

/// It costs 6 seconds for each request, so thousands of queues would take hours.
#[test]
fn a_service_that_is_broken_is_not_asked_for_ever_and_holds_up_nobody() {
    let found = with_odd_queues(|_| Some((500, super::error("InternalFailure").1)));
    assert_eq!(
        (found.gaps.as_str(), found.other_gaps.as_str()),
        ("100", "0")
    );
    // Ten fail, and up to nine more are on their way by then. Each is tried five times.
    assert!((50..=95).contains(&found.asked), "{}", found.asked);
    assert!(found.others < found.queues, "{:?}", found.others);
}

#[test]
fn a_busy_service_gets_slower_and_holds_up_nobody() {
    let found = with_odd_queues(|before| (before < 15).then(|| super::error("Throttling")));
    assert_eq!((found.gaps.as_str(), found.other_gaps.as_str()), ("0", "0"));
    assert_eq!(found.asked, 115);
    assert!(found.others < found.queues, "{:?}", found.others);
}

/// A list that gets no answer ends after all others that run next to it. That says nothing about the
/// rest of the service.
#[test]
fn some_lists_without_an_answer_do_not_stop_the_service() {
    let aws = FakeAws::start(|call, input| {
        let namespace = input["ServiceNamespace"].as_str().unwrap_or_default();
        if ["ecs", "dynamodb", "lambda", "rds"].contains(&namespace) {
            return (HANGS_UP, String::new());
        }
        let body = match call {
            "DescribeScalableTargets" if namespace == "kafka" => json!({"ScalableTargets": [{
                "ResourceId": "x", "ScalableTargetARN":
                "arn:aws:application-autoscaling:us-east-1:111122223333:scalable-target/1"}]}),
            "ListTagsForResource" => json!({"Tags": {"team": "blue"}}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("application-autoscaling", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let db = database(&home.path().join("out"));
    assert_eq!(
        text(&db, "SELECT tags FROM resources"),
        r#"{"team":"blue"}"#
    );
}
