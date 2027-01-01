//! A copy that is worse than the one before it, and gaps that nobody would see.

mod lists;
mod pages;

use std::fs;
use std::path::Path;

use super::common::{
    FakeAws, HANGS_UP, TempDir, cloudlore, sync, sync_only, sync_verbose, undisturbed, workspace,
};
use rusqlite::Connection;
use serde_json::{Value, json};

const QUEUES: &str = "https://sqs.us-east-1.amazonaws.com/111122223333/";

const LOAD_BALANCING: &str = "arn:aws:elasticloadbalancing:us-east-1:111122223333";

fn error(code: &str) -> (u16, String) {
    (400, json!({ "__type": code }).to_string())
}

fn xml(call: &str, result: &str) -> (u16, String) {
    let text = format!("<{call}Response><{call}Result>{result}</{call}Result></{call}Response>");
    (200, text)
}

/// The first column of all rows, in order.
fn rows(home: &Path, sql: &str) -> Vec<String> {
    let db = Connection::open(home.join("out/cloudlore.db")).unwrap();
    let mut query = db.prepare(sql).unwrap();
    let mut rows: Vec<String> = query
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows.sort();
    rows
}

fn names(home: &Path) -> Vec<String> {
    rows(home, "SELECT name FROM resources")
}

fn gaps(home: &Path) -> Vec<String> {
    let sql = "SELECT call || ' ' || coalesce(parent, '-') || ' ' || status FROM coverage \
               WHERE status NOT IN ('ok', 'not_set', 'not_supported', 'skipped')";
    rows(home, sql)
}

fn queues() -> FakeAws {
    FakeAws::start(|call, input| match call {
        "ListQueues" => (
            200,
            json!({"QueueUrls": [format!("{QUEUES}a"), format!("{QUEUES}b")]}).to_string(),
        ),
        "GetQueueAttributes" => {
            let name = input["QueueUrl"].as_str().unwrap().rsplit('/').next();
            let arn = format!("arn:aws:sqs:us-east-1:111122223333:{}", name.unwrap());
            (200, json!({"Attributes": {"QueueArn": arn}}).to_string())
        }
        _ => (200, "{}".into()),
    })
}

fn denied() -> FakeAws {
    FakeAws::start(|_, _| error("AccessDenied"))
}

#[test]
fn a_failed_sync_of_another_region_does_not_replace_a_good_copy() {
    let home = TempDir::new();
    assert!(sync(home.path(), &queues().url).status.success());
    let failed = cloudlore(home.path(), &denied().url)
        .env("AWS_REGION", "eu-west-1")
        .args(["sync", "--only", "sqs", "--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert_eq!(names(home.path()), ["a", "b"]);
}

/// Queues whose settings can only be read if the name is not in `refused`.
fn queues_without(refused: &'static [&'static str]) -> FakeAws {
    FakeAws::start(move |call, input| {
        let name = input["QueueUrl"].as_str().unwrap_or_default();
        let name = name.rsplit('/').next().unwrap_or_default();
        match call {
            "ListQueues" => {
                let urls = ["a", "b", "c"].map(|name| format!("{QUEUES}{name}"));
                (200, json!({ "QueueUrls": urls }).to_string())
            }
            "GetQueueAttributes" if refused.contains(&name) => error("AccessDenied"),
            "GetQueueAttributes" => {
                let arn = format!("arn:aws:sqs:us-east-1:111122223333:{name}");
                (200, json!({"Attributes": {"QueueArn": arn}}).to_string())
            }
            _ => (200, "{}".into()),
        }
    })
}

/// The queues are all there, but not what they are set to.
#[test]
fn settings_that_are_refused_now_do_not_replace_a_good_copy() {
    let home = TempDir::new();
    let with_settings =
        "SELECT name FROM resources WHERE config -> '$.GetQueueAttributes' IS NOT NULL";
    assert!(sync(home.path(), &queues_without(&[]).url).status.success());

    let worse = sync(home.path(), &queues_without(&["a", "b", "c"]).url);
    let shown = String::from_utf8(worse.stderr).unwrap();
    assert!(!worse.status.success(), "{shown}");
    assert!(
        shown.contains("sqs:GetQueueAttributes worked last time but not now"),
        "{shown}"
    );
    assert_eq!(rows(home.path(), with_settings), ["a", "b", "c"]);

    // One of three can have a policy of its own. That must not block every sync, but it is said.
    let some = sync(home.path(), &queues_without(&["a"]).url);
    assert!(some.status.success(), "{some:?}");
    let shown = String::from_utf8(some.stdout).unwrap();
    let note = "The copy before this one had answers that AWS refuses now: \
                sqs:GetQueueAttributes for 1 resource.";
    assert!(shown.contains(note), "{shown}");
    let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    assert!(coverage.contains(note), "{coverage}");
    assert_eq!(rows(home.path(), with_settings), ["b", "c"]);

    // Neither must an account with only one or two of something.
    let few = TempDir::new();
    for refused in [false, true] {
        let aws = FakeAws::start(move |call, _| match call {
            "ListQueues" => (
                200,
                json!({"QueueUrls": [format!("{QUEUES}a")]}).to_string(),
            ),
            "GetQueueAttributes" if refused => error("AccessDenied"),
            "GetQueueAttributes" => {
                let arn = "arn:aws:sqs:us-east-1:111122223333:a";
                (200, json!({"Attributes": {"QueueArn": arn}}).to_string())
            }
            _ => (200, "{}".into()),
        });
        let output = sync(few.path(), &aws.url);
        assert!(output.status.success(), "{output:?}");
        let shown = String::from_utf8(output.stdout).unwrap();
        assert_eq!(shown.contains(note), refused, "{shown}");
    }

    // The same gap again is nothing new, and neither is one that was always there.
    let again = sync(home.path(), &queues_without(&["a"]).url);
    assert!(!String::from_utf8(again.stdout).unwrap().contains(note));
    let other = TempDir::new();
    for _ in 0..2 {
        let never = sync(other.path(), &queues_without(&["a", "b", "c"]).url);
        assert!(never.status.success(), "{never:?}");
    }
}

#[test]
fn a_partial_copy_is_still_better_than_an_empty_one() {
    let home = TempDir::new();
    let partial = FakeAws::start(|call, input| match (call, input["NextToken"].as_str()) {
        ("ListQueues", None) => (
            200,
            json!({"QueueUrls": [format!("{QUEUES}a")], "NextToken": "2"}).to_string(),
        ),
        ("ListQueues", _) => error("InvalidParameterValue"),
        _ => (200, "{}".into()),
    });
    assert!(sync(home.path(), &partial.url).status.success());
    assert!(!sync(home.path(), &denied().url).status.success());
    assert_eq!(names(home.path()), ["a"]);
    // The same gap again is nothing new.
    assert!(sync(home.path(), &partial.url).status.success());
}

#[test]
fn a_partial_copy_does_not_replace_one_with_much_more() {
    let partial = |count: usize| {
        FakeAws::start(
            move |call, input| match (call, input["NextToken"].as_str()) {
                ("ListQueues", None) => {
                    let urls: Vec<String> = (0..count).map(|n| format!("{QUEUES}q{n}")).collect();
                    (
                        200,
                        json!({"QueueUrls": urls, "NextToken": "2"}).to_string(),
                    )
                }
                ("ListQueues", _) => error("InvalidParameterValue"),
                _ => (200, "{}".into()),
            },
        )
    };
    let home = TempDir::new();
    // A few less can mean that they were deleted.
    for (count, works, now) in [(6, true, 6), (2, false, 6), (4, true, 4)] {
        let result = sync(home.path(), &partial(count).url);
        assert_eq!(result.status.success(), works, "{count}");
        assert_eq!(names(home.path()).len(), now);
    }
}

#[test]
fn a_new_listener_with_a_known_name_does_not_block_the_sync() {
    let load_balancers = |names: &'static [&'static str], code: &'static str| {
        FakeAws::start(move |call, input: &Value| {
            let text = |name: &str| input[name].as_str().unwrap_or_default().to_owned();
            match call {
                "DescribeLoadBalancers" => {
                    let list: String = names
                        .iter()
                        .map(|name| {
                            format!(
                                "<member><LoadBalancerName>{name}</LoadBalancerName><LoadBalancerArn>\
                                 {LOAD_BALANCING}:loadbalancer/app/{name}/1</LoadBalancerArn></member>"
                            )
                        })
                        .collect();
                    xml(call, &format!("<LoadBalancers>{list}</LoadBalancers>"))
                }
                "DescribeListeners" => {
                    let name = text("LoadBalancerArn");
                    let name = name.split('/').nth(2).unwrap();
                    let arn = format!("{LOAD_BALANCING}:listener/app/{name}/1/9");
                    xml(
                        call,
                        &format!(
                            "<Listeners><member><Port>443</Port><ListenerArn>{arn}</ListenerArn>\
                             </member></Listeners>"
                        ),
                    )
                }
                "DescribeRules" if text("ListenerArn").contains("/b/") => (
                    403,
                    format!("<ErrorResponse><Error><Code>{code}</Code></Error></ErrorResponse>"),
                ),
                "DescribeTags" => {
                    let tags: String = (1..=20)
                        .map(|n| text(&format!("ResourceArns.member.{n}")))
                        .filter(|arn| !arn.is_empty())
                        .map(|arn| {
                            format!("<member><ResourceArn>{arn}</ResourceArn><Tags/></member>")
                        })
                        .collect();
                    xml(call, &format!("<TagDescriptions>{tags}</TagDescriptions>"))
                }
                _ => xml(call, ""),
            }
        })
    };
    let home = TempDir::new();
    for (names, code) in [
        (&["a"][..], "AccessDenied"),
        (&["a", "b"], "AccessDenied"),
        // One was deleted, and what never worked now fails in another way.
        (&["b"], "ValidationError"),
        // One was deleted, and the new one does not work.
        (&["a"], "AccessDenied"),
        (&["b"], "AccessDenied"),
    ] {
        let result = sync_only("elbv2", home.path(), &load_balancers(names, code).url);
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{error}");
    }
    // Both listeners are called 443, so only the ARN says which one.
    let wanted = format!("DescribeRules {LOAD_BALANCING}:listener/app/b/1/9 denied");
    assert!(
        gaps(home.path()).contains(&wanted),
        "{:?}",
        gaps(home.path())
    );
}

#[test]
fn syncs_at_the_same_time_leave_one_good_copy() {
    let home = TempDir::new();
    let aws = queues();
    for _ in 0..5 {
        let worked = std::thread::scope(|scope| {
            let syncs: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| sync(home.path(), &aws.url)))
                .collect();
            let results = syncs.into_iter().map(|sync| sync.join().unwrap());
            results
                .filter(|result| {
                    let error = String::from_utf8_lossy(&result.stderr);
                    assert!(
                        result.status.success() || error.contains("another sync is writing"),
                        "{error}"
                    );
                    result.status.success()
                })
                .count()
        });
        assert!(worked > 0);
        assert_eq!(names(home.path()), ["a", "b"]);
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
    }
}

#[test]
fn a_folder_that_cannot_be_written_stops_before_any_call() {
    let home = TempDir::new();
    let aws = queues();
    let result = cloudlore(home.path(), &aws.url)
        .args(["sync", "--only", "sqs", "--out", ".", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(aws.calls().is_empty());
}

#[test]
fn every_page_says_that_a_copy_is_incomplete() {
    let home = TempDir::new();
    let read = |path: &str| fs::read_to_string(home.path().join("out").join(path)).unwrap();
    let index = "aws/111122223333/us-east-1/sqs/index.md";
    let good = sync(home.path(), &queues().url);
    assert!(String::from_utf8(good.stdout).unwrap().contains(" 0 gaps "));
    assert!(read("COVERAGE.md").contains("Every planned call worked."));
    assert!(!read(index).contains("incomplete"));

    fs::remove_dir_all(home.path().join("out")).unwrap();
    let aws = FakeAws::start(|call, _| match call {
        "ListQueues" => (
            200,
            json!({"QueueUrls": [format!("{QUEUES}a")]}).to_string(),
        ),
        "GetQueueAttributes" => error("AccessDenied"),
        _ => (200, "{}".into()),
    });
    let bad = sync(home.path(), &aws.url);
    let output = String::from_utf8(bad.stdout).unwrap();
    assert!(
        output.contains("Done: 1 resource, 1 gap -> out") && output.contains("See out/COVERAGE.md"),
        "{output}"
    );
    assert!(read("COVERAGE.md").contains("**This copy is incomplete.**"));
    assert!(read(index).contains("This copy is incomplete."));
}

#[test]
fn a_link_as_the_output_folder_is_refused() {
    let home = TempDir::new();
    let aws = queues();
    assert!(sync(home.path(), &aws.url).status.success());
    fs::rename(home.path().join("out"), home.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", home.path().join("out")).unwrap();
    assert!(!sync(home.path(), &aws.url).status.success());
    assert!(home.path().join("elsewhere/cloudlore.db").is_file());
}

/// Names of clusters, and whether `DescribeClusters` is allowed.
fn clusters(names: &'static [&'static str], allowed: bool) -> FakeAws {
    let arn = |name: &str| format!("arn:aws:ecs:us-east-1:111122223333:cluster/{name}");
    FakeAws::start(move |call, input| {
        let body = match call {
            "ListClusters" => {
                json!({"clusterArns": names.iter().map(|name| arn(name)).collect::<Vec<_>>()})
            }
            "DescribeClusters" if !allowed => return error("AccessDeniedException"),
            "DescribeClusters" => {
                let asked = input["clusters"].as_array().unwrap().iter();
                let all: Vec<Value> = asked.map(|arn| json!({ "clusterArn": arn })).collect();
                json!({ "clusters": all })
            }
            _ => json!({}),
        };
        (200, body.to_string())
    })
}

/// Without clusters nobody asks about them, so nobody knows whether the call is allowed.
#[test]
fn a_call_that_was_never_made_does_not_block_the_sync() {
    let home = TempDir::new();
    for names in [&[][..], &["a"], &["b"]] {
        let result = sync_only("ecs", home.path(), &clusters(names, false).url);
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{names:?}: {error}");
    }
    assert_eq!(names(home.path()), ["b"]);
    assert_eq!(gaps(home.path()), ["DescribeClusters - denied"]);
    // Once it worked, a refusal is a loss.
    assert!(
        sync_only("ecs", home.path(), &clusters(&["b"], true).url)
            .status
            .success()
    );
    let result = sync_only("ecs", home.path(), &clusters(&["b"], false).url);
    assert!(!result.status.success());
}

/// The resources are all there, but nobody can say anymore what the policies allow.
#[test]
fn policies_that_can_no_longer_be_read_block_the_sync() {
    let iam = |broken: usize| {
        FakeAws::start(move |call, _| {
            let policy = |n| {
                let text = if n < broken { "oops" } else { "{}" };
                format!(
                    "<member><PolicyName>p{n}</PolicyName>\
                     <Arn>arn:aws:iam::111122223333:policy/p{n}</Arn><PolicyVersionList><member>\
                     <Document>{text}</Document></member></PolicyVersionList></member>"
                )
            };
            let policies: String = (0..3).map(policy).collect();
            match call {
                "GetAccountAuthorizationDetails" => {
                    xml(call, &format!("<Policies>{policies}</Policies>"))
                }
                _ => xml(call, ""),
            }
        })
    };
    let home = TempDir::new();
    for (broken, works) in [(0, true), (3, false), (1, true), (3, false)] {
        let result = sync_only("iam", home.path(), &iam(broken).url);
        assert_eq!(result.status.success(), works, "{broken}");
    }
}

/// A service that never answers costs minutes for each request, so it is not asked for ever.
#[test]
fn a_service_that_does_not_answer_is_not_asked_for_ever() {
    let queues = |silent: &'static [&'static str]| {
        FakeAws::start(move |call, input| {
            let body = match call {
                "ListQueues" => {
                    let url = |n| format!("https://sqs/1/q{n:02}");
                    json!({"QueueUrls": (0..40).map(url).collect::<Vec<_>>()})
                }
                call if silent.contains(&call) => return (HANGS_UP, String::new()),
                "GetQueueAttributes" => {
                    let name = input["QueueUrl"]
                        .as_str()
                        .unwrap()
                        .rsplit('/')
                        .next()
                        .unwrap();
                    let arn = format!("arn:aws:sqs:us-east-1:111122223333:{name}");
                    json!({"Attributes": {"QueueArn": arn}})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        })
    };
    let run = || {
        let (home, aws) = (TempDir::new(), queues(&["GetQueueAttributes"]));
        let (output, sent) = sync_verbose("sqs", home.path(), &aws.url);
        let (sent, others): (Vec<_>, Vec<_>) = sent
            .into_iter()
            .partition(|line| line.contains(" sqs:GetQueueAttributes "));
        (home, aws, output, sent.len(), others)
    };
    let (home, aws, output, sent, _) = undisturbed(run, |(.., others)| {
        others.iter().any(|line| !line.contains(" ok"))
    });
    assert!(output.status.success(), "{output:?}");
    let sql = "SELECT count(*) || ' ' || status || ' ' || (reason LIKE 'not asked%')
        FROM coverage WHERE call = 'GetQueueAttributes' GROUP BY status, reason ORDER BY 1";
    let gaps = rows(home.path(), sql);
    let asked = |aws: &FakeAws, name: &str| {
        let calls = aws.calls();
        let calls: std::collections::HashSet<&String> = calls.iter().collect();
        calls.contains(&name.to_owned())
    };
    // Each request is tried five times, and once more after AWS answered another question. At most
    // 12 are sent before three went unanswered. A busy machine can lose some on their way.
    assert!((18..=72).contains(&sent) && sent % 6 == 0, "{sent}");
    let calls = aws.calls();
    let arrived = calls.iter().filter(|call| *call == "GetQueueAttributes");
    assert!((1..=sent).contains(&arrived.count()));
    let silent = sent / 6;
    let mut expected = [
        format!("{} failed 1", 40 - silent),
        format!("{silent} failed 0"),
    ];
    expected.sort();
    assert_eq!(gaps, expected);
    // Another call can still work.
    assert!(asked(&aws, "ListQueueTags"));
}

/// The bulk call for tags has no plan entry that names its list.
#[test]
fn a_strange_answer_with_the_tags_is_not_taken_for_an_empty_one() {
    for (answer, status) in [(json!({}), "ok"), (json!({"Other": 1}), "skipped")] {
        let (home, aws) = (TempDir::new(), queues());
        aws.answer_tags(200, &answer);
        assert!(sync(home.path(), &aws.url).status.success());
        let sql = "SELECT status FROM coverage WHERE call = 'GetResources'";
        assert_eq!(rows(home.path(), sql), [status], "{answer}");
    }
}

/// EKS refuses to list the access entries of a cluster that still uses a config map. The answer is
/// made up, because AWS only documents that such a cluster cannot use them.
#[test]
fn a_setting_that_is_switched_off_is_not_a_failure() {
    let aws = |mode: &'static str| {
        FakeAws::start(move |path, _| {
            let body = match path.split('?').next().unwrap() {
                "/clusters" => json!({"clusters": ["c"]}),
                "/clusters/c" => json!({"cluster": {
                    "name": "c",
                    "arn": "arn:aws:eks:us-east-1:111122223333:cluster/c",
                    "accessConfig": {"authenticationMode": mode},
                }}),
                "/clusters/c/access-entries" => {
                    let body = json!({"code": "InvalidRequestException", "message": "CANARY"});
                    return (400, body.to_string());
                }
                _ => json!({}),
            };
            (200, body.to_string())
        })
    };
    let sql = "SELECT call || ' ' || coalesce(parent, '-') || ' ' || status || ' ' || reason
        FROM coverage WHERE status NOT IN ('ok', 'not_supported') OR call LIKE '%AccessEntr%'";
    let cluster = "arn:aws:eks:us-east-1:111122223333:cluster/c";
    let home = TempDir::new();
    let output = sync_only("eks", home.path(), &aws("CONFIG_MAP").url);
    assert!(output.status.success(), "{output:?}");
    let found = rows(home.path(), sql);
    let off = format!(
        "ListAccessEntries {cluster} skipped this cluster uses the config map, so who has access \
         inside is not known"
    );
    assert!(found.contains(&off), "{found:?}");
    // With several clusters, the reason alone would not say which one.
    let mut command = cloudlore(home.path(), "");
    let output = command
        .args(["coverage", "--from", "out"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let line = format!("inside is not known. This is about {cluster}.\n");
    assert!(text.contains(&line), "{text}");
    assert_eq!(gaps(home.path()), Vec::<String>::new());

    // With another mode, the same error is one.
    let home = TempDir::new();
    assert!(
        sync_only("eks", home.path(), &aws("API").url)
            .status
            .success()
    );
    let found = gaps(home.path());
    assert!(
        found.contains(&format!("ListAccessEntries {cluster} failed")),
        "{found:?}"
    );
}
