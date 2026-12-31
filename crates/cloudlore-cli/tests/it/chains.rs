//! Calls that depend on other calls: per parent, in batches, and in other regions.

mod groups;
mod refusals;
mod s3;
mod versions;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::common::{FakeAws, TempDir, cloudlore, contains, everything, sync, sync_only};
use rusqlite::Connection;
use serde_json::json;

fn column(out: &Path, sql: &str) -> Vec<String> {
    let db = Connection::open(out.join("cloudlore.db")).unwrap();
    let mut query = db.prepare(sql).unwrap();
    let rows = query.query_map([], |row| row.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

const GAPS: &str = "SELECT call || ' ' || status || ' ' || coalesce(parent, count) FROM coverage
    WHERE status NOT IN ('ok', 'not_set', 'skipped', 'not_supported') ORDER BY 1";

fn ecs(kind: &str, name: &str) -> String {
    format!("arn:aws:ecs:us-east-1:111122223333:{kind}/{name}")
}

/// Two load balancers. `answer` decides about a request for the tags of some of them.
fn balancers(
    names: &'static [&'static str],
    answer: impl Fn(&[&str]) -> Option<(u16, String)> + Send + Sync + 'static,
) -> FakeAws {
    const START: &str = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/";
    FakeAws::start(move |call, input| {
        let result = match call {
            "DescribeLoadBalancers" => {
                let one = |name: &&str| {
                    format!(
                        "<member><LoadBalancerName>{name}</LoadBalancerName>\
                         <LoadBalancerArn>{START}{name}</LoadBalancerArn></member>"
                    )
                };
                let all: String = names.iter().map(one).collect();
                format!("<LoadBalancers>{all}</LoadBalancers>")
            }
            "DescribeTags" => {
                let asked: Vec<&str> = (1..=20)
                    .filter_map(|n| input[format!("ResourceArns.member.{n}")].as_str())
                    .filter_map(|arn| arn.strip_prefix(START))
                    .collect();
                if let Some(answer) = answer(&asked) {
                    return answer;
                }
                let one = |name: &&str| {
                    format!("<member><ResourceArn>{START}{name}</ResourceArn><Tags/></member>")
                };
                let all: String = asked.iter().map(one).collect();
                format!("<TagDescriptions>{all}</TagDescriptions>")
            }
            _ => String::new(),
        };
        (
            200,
            format!("<{call}Response><{call}Result>{result}</{call}Result></{call}Response>"),
        )
    })
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the made-up server wants an `Option`"
)]
fn refuse(code: &str) -> Option<(u16, String)> {
    let error = format!("<ErrorResponse><Error><Code>{code}</Code></Error></ErrorResponse>");
    Some((400, error))
}

/// Between two calls, someone can delete a resource. That must not cost the whole new copy.
#[test]
fn a_resource_deleted_during_the_sync_does_not_stop_it() {
    let home = TempDir::new();
    let first = balancers(&["a", "b"], |_| None);
    assert!(sync_only("elbv2", home.path(), &first.url).status.success());
    let second = balancers(&["a", "b", "c"], |asked| {
        let gone = asked.contains(&"b");
        gone.then(|| refuse("LoadBalancerNotFound")).flatten()
    });
    let output = sync_only("elbv2", home.path(), &second.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    assert_eq!(
        column(&out, GAPS),
        [
            "DescribeTags partial arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/b"
        ]
    );
    let count = "SELECT count(*) || '' FROM resources";
    assert_eq!(column(&out, count), ["3"]);
}

/// A resource that never works must not stop every sync from the day it appears.
#[test]
fn a_new_resource_that_does_not_work_does_not_block_the_sync() {
    let home = TempDir::new();
    let first = balancers(&["a", "b"], |_| None);
    assert!(sync_only("elbv2", home.path(), &first.url).status.success());
    let second = balancers(&["a", "b", "odd"], |asked| {
        let odd = asked.contains(&"odd");
        odd.then(|| refuse("ValidationError")).flatten()
    });
    assert!(
        sync_only("elbv2", home.path(), &second.url)
            .status
            .success()
    );
    let gaps = column(&home.path().join("out"), GAPS);
    assert_eq!(
        gaps,
        [
            "DescribeTags failed arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/odd"
        ]
    );
}

/// ECS needs the rules of EventBridge, and nothing else. When something is slow, the copy stays the
/// same.
#[test]
fn a_service_waits_only_for_those_it_needs() {
    let sync_with = |slow: &'static str| {
        let logs_done = Arc::new(AtomicBool::new(false));
        let ecs_was_late = Arc::new(AtomicBool::new(false));
        let (done, late) = (Arc::clone(&logs_done), Arc::clone(&ecs_was_late));
        let aws = FakeAws::start(move |call, input| {
            if call == slow {
                std::thread::sleep(std::time::Duration::from_millis(1500));
            }
            let bus = "arn:aws:events:us-east-1:111122223333:event-bus/default";
            let rule = "arn:aws:events:us-east-1:111122223333:rule/daily";
            let body = match call {
                "DescribeLogGroups" => {
                    done.store(true, Ordering::SeqCst);
                    json!({"logGroups": []})
                }
                "ListTaskDefinitionFamilies" => {
                    late.store(done.load(Ordering::SeqCst), Ordering::SeqCst);
                    json!({"families": ["web"]})
                }
                "ListEventBuses" => json!({"EventBuses": [{"Name": "default", "Arn": bus}]}),
                "ListRules" => json!({"Rules": [{"Name": "daily", "Arn": rule}]}),
                "ListTargetsByRule" => json!({"Targets": [{"Id": "1", "Arn": ecs("cluster", "a"),
                    "EcsParameters": {"TaskDefinitionArn": ecs("task-definition", "web:1")}}]}),
                "DescribeTaskDefinition" => {
                    let asked = input["taskDefinition"].as_str().unwrap();
                    let newest = ecs("task-definition", "web:2");
                    let arn = if asked == "web" { &newest } else { asked };
                    json!({"taskDefinition": {"taskDefinitionArn": arn}})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        let output = sync_only("ecs,events,logs,sqs", home.path(), &aws.url);
        assert!(output.status.success(), "{output:?}");
        let out = home.path().join("out");
        let mut copy = column(&out, "SELECT id FROM resources ORDER BY rowid");
        let sql = "SELECT service || ' ' || call || ' ' || status FROM coverage ORDER BY rowid";
        copy.extend(column(&out, sql));
        (copy, ecs_was_late.load(Ordering::SeqCst))
    };
    let (copy, waited) = sync_with("DescribeLogGroups");
    assert!(!waited, "ECS waited for the logs");
    for version in ["web:1", "web:2"] {
        assert!(
            copy.contains(&ecs("task-definition", version)),
            "{version}: {copy:?}"
        );
    }
    for slow in ["ListRules", "ListTargetsByRule", "ListClusters", "-"] {
        assert_eq!(sync_with(slow).0, copy, "{slow}");
    }
}

/// Names end up in folder names and pages, where nothing is hidden.
#[test]
fn a_tag_with_a_secret_is_not_used_as_a_name() {
    let aws = FakeAws::start(|call, _| {
        let volume = concat!(
            "<item><volumeId>vol-1</volumeId><tagSet><item><key>Name</key>\
                      <value>AKIA",
            "CANARY08A7Q2M9XK</value></item></tagSet></item>"
        );
        let inside = match call {
            "DescribeVolumes" => format!("<volumeSet>{volume}</volumeSet>"),
            _ => "<x/>".to_owned(),
        };
        (200, format!("<{call}Response>{inside}</{call}Response>"))
    });
    let home = TempDir::new();
    let output = sync_only("ec2", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    let names = "SELECT name FROM resources";
    assert_eq!(column(&out, names), ["vol-1"]);
    assert!(!contains(&everything(&out), "CANARY"));
}

/// Reads 40 queues, slowly, and counts how many requests wait at the same time.
#[test]
fn several_requests_are_sent_at_once_but_not_too_many() {
    let open = Arc::new(Mutex::new((0, 0)));
    let count = Arc::clone(&open);
    let aws = FakeAws::start(move |call, _| {
        if call == "ListQueues" {
            let url = |n| format!("https://sqs.us-east-1.amazonaws.com/111122223333/q{n}");
            let urls: Vec<String> = (0..40).map(url).collect();
            return (200, json!({ "QueueUrls": urls }).to_string());
        }
        let change = |by: i32| {
            let mut open = count.lock().unwrap();
            open.0 += by;
            open.1 = open.0.max(open.1);
        };
        change(1);
        std::thread::sleep(std::time::Duration::from_millis(20));
        change(-1);
        (400, json!({"__type": "Other"}).to_string())
    });
    let home = TempDir::new();
    assert!(sync(home.path(), &aws.url).status.success());
    assert_eq!(open.lock().unwrap().1, 10);
}

/// The first service or region is slow, and more wait than are read at the same time.
#[test]
fn something_slow_does_not_hold_up_the_others() {
    const SERVICES: &str = "acm,dynamodb,ecr,ecs,events,kms,logs,secretsmanager,sfn,sqs,ssm";
    const REGIONS: &str = "us-east-1,eu-north-1,eu-west-1,eu-west-2,eu-west-3,sa-east-1";
    // Which region and call are slow, and which must not wait for them.
    for (services, regions, slow, last) in [
        (
            SERVICES,
            "us-east-1",
            "ListCertificates",
            ("us-east-1", "ListQueues"),
        ),
        ("sqs", REGIONS, "ListQueues", ("sa-east-1", "ListQueues")),
    ] {
        let order = |is_slow: bool| {
            let is_done = Arc::new(AtomicBool::new(false));
            let waited = Arc::new(AtomicBool::new(false));
            let (done, late) = (Arc::clone(&is_done), Arc::clone(&waited));
            let aws = FakeAws::start_in_regions(move |region, call, _| {
                if (region, call) == last {
                    late.store(done.load(Ordering::SeqCst), Ordering::SeqCst);
                }
                if (region, call) == ("us-east-1", slow) && is_slow {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    done.store(true, Ordering::SeqCst);
                }
                Some(match call {
                    "GetCallerIdentity" | "GetResources" => return None,
                    // So that each service and region has something to put in order.
                    _ if call == slow => (400, json!({"__type": "Other"}).to_string()),
                    _ => (200, "{}".to_owned()),
                })
            });
            let home = TempDir::new();
            let output = cloudlore(home.path(), &aws.url)
                .args([
                    "sync", "--out", "out", "--only", services, "--region", regions,
                ])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(!waited.load(Ordering::SeqCst), "{last:?} waited for {slow}");
            let sql = "SELECT region || ' ' || service || ' ' || call FROM coverage ORDER BY rowid";
            column(&home.path().join("out"), sql)
        };
        assert_eq!(order(true), order(false));
    }
}

#[test]
fn a_gap_that_was_there_before_does_not_block_the_next_sync() {
    // `denied` counts how many clusters refuse to list their services.
    let start = |denied: usize| {
        FakeAws::start(move |call, input| {
            let body = match call {
                "ListClusters" => {
                    json!({"clusterArns": [ecs("cluster", "0"), ecs("cluster", "1")]})
                }
                "ListServices" => {
                    let refused =
                        (0..denied).any(|n| input["cluster"] == ecs("cluster", &n.to_string()));
                    if refused {
                        return (400, json!({"__type": "AccessDeniedException"}).to_string());
                    }
                    json!({"serviceArns": []})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        })
    };
    let home = TempDir::new();
    let works = |denied| {
        let aws = start(denied);
        sync_only("ecs", home.path(), &aws.url).status.success()
    };
    assert!(works(1));
    assert!(works(1));
    assert!(!works(2));
}

fn two_queues() -> FakeAws {
    FakeAws::start(|call, input| {
        let url = "https://sqs.us-east-1.amazonaws.com/111122223333/";
        let body = match call {
            "ListQueues" => json!({"QueueUrls": [format!("{url}a"), format!("{url}b")]}),
            "GetQueueAttributes" => {
                let name = input["QueueUrl"]
                    .as_str()
                    .unwrap()
                    .strip_prefix(url)
                    .unwrap();
                let arn = format!("arn:aws:sqs:us-east-1:111122223333:{name}");
                json!({"Attributes": {"QueueArn": arn}})
            }
            _ => json!({"Tags": {"from": "own call"}}),
        };
        (200, body.to_string())
    })
}

const TAGS: &str = "SELECT name || ' ' || tags FROM resources ORDER BY 1";

/// The bulk call may leave a resource out, so what it did not return is asked for.
#[test]
fn bulk_tags_are_used_where_there_are_any() {
    let (home, aws) = (TempDir::new(), two_queues());
    let tags = json!([{"Key": "from", "Value": "bulk"}, {"Key": "db-password", "Value": "CANARY"}]);
    aws.answer_tags(
        200,
        &json!({"PaginationToken": "", "ResourceTagMappingList": [
            {"ResourceARN": "arn:aws:sqs:us-east-1:111122223333:a", "Tags": tags},
        ]}),
    );
    assert!(sync(home.path(), &aws.url).status.success());
    let out = home.path().join("out");
    assert_eq!(
        column(&out, TAGS),
        [
            r#"a {"db-password":"[hidden]","from":"bulk"}"#,
            r#"b {"from":"own call"}"#
        ]
    );
    assert!(!contains(&everything(&out), "CANARY"));
    let calls = aws.calls();
    assert_eq!(
        calls.iter().filter(|call| *call == "ListQueueTags").count(),
        1
    );
}

#[test]
fn without_bulk_tags_each_resource_is_asked() {
    let (home, aws) = (TempDir::new(), two_queues());
    aws.answer_tags(400, &json!({"__type": "AccessDeniedException"}));
    assert!(sync(home.path(), &aws.url).status.success());
    let out = home.path().join("out");
    let own = r#"{"from":"own call"}"#;
    assert_eq!(column(&out, TAGS), [format!("a {own}"), format!("b {own}")]);
    assert_eq!(column(&out, GAPS), Vec::<String>::new());
}
