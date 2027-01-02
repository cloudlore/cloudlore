//! Resources that AWS lists and that are not in the copy.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

use super::common::{
    FakeAws, TempDir, cloudlore, contains, everything, sync, sync_only, workspace,
};

const QUEUE: &str = "arn:aws:sqs:us-east-1:111122223333:";
const DENIED: &str = r#"{"__type": "AccessDeniedException"}"#;

/// Has the queues `a` and `b` and the log group `/app`. Every other call is refused.
fn account() -> FakeAws {
    FakeAws::start(|call, input| {
        let url = "https://sqs.us-east-1.amazonaws.com/111122223333/";
        let body = match call {
            "ListQueues" => json!({"QueueUrls": [format!("{url}a"), format!("{url}b")]}),
            "GetQueueAttributes" => {
                let name = input["QueueUrl"].as_str().unwrap().strip_prefix(url);
                json!({"Attributes": {"QueueArn": format!("{QUEUE}{}", name.unwrap())}})
            }
            "ListQueueTags" => json!({"Tags": {"from": "own call"}}),
            "DescribeLogGroups" => json!({"logGroups": [
                {"logGroupName": "/app", "logGroupArn": other("logs", "log-group:/app")},
            ]}),
            "ListTaskDefinitionFamilies" => json!({"families": []}),
            _ => return (400, DENIED.to_owned()),
        };
        (200, body.to_string())
    })
}

fn other(service: &str, name: &str) -> String {
    format!("arn:aws:{service}:us-east-1:111122223333:{name}")
}

fn listed(arns: &[String]) -> Value {
    let one = |arn| json!({"ResourceARN": arn, "Tags": [{"Key": "from", "Value": "bulk"}]});
    json!({"PaginationToken": "", "ResourceTagMappingList": arns.iter().map(one).collect::<Vec<_>>()})
}

fn sync_all(home: &Path, url: &str) {
    let output = cloudlore(home, url)
        .args(["sync", "--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn text(home: &Path, sql: &str) -> Option<String> {
    let db = Connection::open(home.join("out/cloudlore.db")).unwrap();
    db.query_row(sql, [], |row| row.get(0)).optional().unwrap()
}

fn meta(home: &Path, key: &str) -> Value {
    let sql = format!("SELECT value FROM meta WHERE key = '{key}'");
    text(home, &sql).map_or(Value::Null, |text| serde_json::from_str(&text).unwrap())
}

fn tags(home: &Path) -> Option<String> {
    let sql = "SELECT group_concat(name || ' ' || (tags ->> 'from'), ', ' ORDER BY name)
        FROM resources WHERE type = 'queue'";
    text(home, sql)
}

fn tag_row(home: &Path) -> String {
    let sql = "SELECT status || ': ' || reason FROM coverage WHERE call = 'GetResources'
        AND service = 'tag'";
    text(home, sql).unwrap()
}

#[test]
fn unread_types_and_missing_resources_are_reported() {
    let (home, aws) = (TempDir::new(), account());
    aws.answer_tags(
        200,
        &listed(&[
            format!("{QUEUE}a"),
            format!("{QUEUE}lost"),
            format!("{QUEUE}AKIA{}", "ABCDEFGHIJKLMNOP"),
            other("logs", "log-group:/app:*"),
            other("ecs", "task-definition/web:3"),
            // The list of topics was refused, which is already a gap.
            other("sns", "topic"),
            other("ec2", "key-pair/key-1"),
            other("redshift", "cluster:a"),
            other("redshift", "cluster:b"),
            other("rds", "snapshot:s"),
            other("elasticloadbalancing", "loadbalancer/old"),
        ]),
    );
    sync_all(home.path(), &aws.url);
    let home = home.path();
    let hidden = format!("{QUEUE}[hidden]");
    let lost = format!("{QUEUE}lost");
    assert_eq!(meta(home, "not_found"), json!([hidden, lost]));
    assert_eq!(
        meta(home, "not_read"),
        json!({
            "ec2/key-pair": 1, "redshift/cluster": 2,
            "elbv2/classic-load-balancer": 1, "rds/snapshot": 1,
        })
    );
    assert!(!contains(
        &everything(home),
        concat!("AKIA", "ABCDEFGHIJKLMNOP")
    ));
    assert_eq!(tags(home).unwrap(), "a bulk, b own call");
    assert_eq!(tag_row(home), "ok: ");
}

/// The answer that failed has the real ARN, so nobody can say that this one is missing.
#[test]
fn a_resource_whose_arn_was_not_read_is_not_called_missing() {
    let lost = format!("{QUEUE}lost");
    for (works, expected) in [(true, json!([lost])), (false, Value::Null)] {
        let home = TempDir::new();
        let aws = FakeAws::start(move |call, _| {
            let body = match call {
                "ListQueues" => json!({"QueueUrls": ["https://sqs.x/1/a"]}),
                "GetQueueAttributes" if works => {
                    json!({"Attributes": {"QueueArn": format!("{QUEUE}a")}})
                }
                _ => return (400, DENIED.to_owned()),
            };
            (200, body.to_string())
        });
        aws.answer_tags(200, &listed(std::slice::from_ref(&lost)));
        sync_all(home.path(), &aws.url);
        assert_eq!(meta(home.path(), "not_found"), expected);
    }
}

/// Someone deletes a cluster during the sync. AWS can still list what was in it for a while.
#[test]
fn what_was_in_something_deleted_is_not_called_missing() {
    let service = other("ecs", "service/a/web");
    for (is_gone, expected) in [(false, json!([service])), (true, Value::Null)] {
        let home = TempDir::new();
        let aws = FakeAws::start(move |call, _| {
            let cluster = other("ecs", "cluster/a");
            let body = match call {
                "ListClusters" => json!({"clusterArns": [cluster]}),
                "DescribeClusters" => json!({"clusters": [{"clusterArn": cluster}]}),
                "ListServices" if is_gone => {
                    return (400, r#"{"__type": "ClusterNotFoundException"}"#.to_owned());
                }
                "ListServices" => json!({"serviceArns": []}),
                _ => return (400, DENIED.to_owned()),
            };
            (200, body.to_string())
        });
        aws.answer_tags(200, &listed(std::slice::from_ref(&service)));
        sync_all(home.path(), &aws.url);
        assert_eq!(meta(home.path(), "not_found"), expected);
    }
}

#[test]
fn nothing_is_written_if_nothing_is_missing() {
    let (home, aws) = (TempDir::new(), account());
    aws.answer_tags(200, &listed(&[format!("{QUEUE}a")]));
    sync_all(home.path(), &aws.url);
    for key in ["not_read", "not_found"] {
        assert_eq!(meta(home.path(), key), Value::Null, "{key}");
    }
}

#[test]
fn a_service_that_was_left_out_is_not_missing() {
    let (home, aws) = (TempDir::new(), account());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    aws.answer_tags_with(move |input| {
        log.lock()
            .unwrap()
            .push(input["ResourceTypeFilters"].clone());
        let arns = [
            format!("{QUEUE}lost"),
            other("sns", "topic"),
            other("ec2", "image/ami-1"),
        ];
        (200, listed(&arns).to_string())
    });
    assert!(sync(home.path(), &aws.url).status.success());
    assert_eq!(*asked.lock().unwrap(), [json!(["sqs"])]);
    assert_eq!(
        meta(home.path(), "not_found"),
        json!([format!("{QUEUE}lost")])
    );
    assert_eq!(meta(home.path(), "not_read"), Value::Null);

    // Its tags come with the list, so nothing is asked.
    assert!(!sync_only("ec2", home.path(), &aws.url).stdout.is_empty());
    assert_eq!(asked.lock().unwrap().len(), 1);
}

#[test]
fn nothing_is_said_if_the_call_is_refused() {
    let (home, aws) = (TempDir::new(), account());
    aws.answer_tags_with(|_| (400, DENIED.to_owned()));
    sync_all(home.path(), &aws.url);
    let home = home.path();
    assert_eq!(meta(home, "not_read"), Value::Null);
    assert_eq!(meta(home, "not_found"), Value::Null);
    assert_eq!(tags(home).unwrap(), "a own call, b own call");
    let calls = aws.calls();
    assert_eq!(calls.iter().filter(|c| *c == "GetResources").count(), 1);
    let mut command = cloudlore(home, "");
    let output = command
        .args(["coverage", "--from", "out"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let title =
        "\n## Did not work, but nothing in this copy is missing for it\n- tag:GetResources: ";
    assert!(text.contains(title), "{text}");
    let row = tag_row(home);
    assert!(row.contains("nobody checked"), "{row}");
    assert!(row.contains("one resource at a time"), "{row}");
}

/// The shorter list still gives the tags, but says nothing about all other types.
#[test]
fn a_list_that_is_cut_short_loses_no_tags_and_says_nothing() {
    let (home, aws) = (TempDir::new(), account());
    aws.answer_tags_with(|input| {
        let filter = input["ResourceTypeFilters"].as_array();
        if let Some(filter) = filter {
            assert!(filter.contains(&json!("sqs")), "{filter:?}");
            assert!(input["PaginationToken"].is_null());
            let arns = [
                format!("{QUEUE}a"),
                format!("{QUEUE}b"),
                format!("{QUEUE}lost"),
            ];
            return (200, listed(&arns).to_string());
        }
        if input["PaginationToken"] == "2" {
            return (
                400,
                r#"{"__type": "PaginationTokenExpiredException"}"#.to_owned(),
            );
        }
        let mut page = listed(&[other("ec2", "image/ami-1"), format!("{QUEUE}lost")]);
        page["PaginationToken"] = "2".into();
        (200, page.to_string())
    });
    sync_all(home.path(), &aws.url);
    let home = home.path();
    assert_eq!(meta(home, "not_read"), Value::Null);
    assert_eq!(meta(home, "not_found"), Value::Null);
    assert_eq!(tags(home).unwrap(), "a bulk, b bulk");
    assert!(!aws.calls().contains(&"ListQueueTags".to_owned()));
    let row = tag_row(home);
    assert!(
        row.starts_with("skipped: ") && row.contains("nobody checked"),
        "{row}"
    );
    assert!(!row.contains("one resource at a time"), "{row}");
}

#[test]
fn an_item_without_an_arn_means_that_the_list_is_not_whole() {
    let (home, aws) = (TempDir::new(), account());
    let mut answer = listed(&[format!("{QUEUE}lost"), other("ec2", "image/ami-1")]);
    answer["ResourceTagMappingList"][1]["ResourceARN"] = Value::Null;
    aws.answer_tags(200, &answer);
    sync_all(home.path(), &aws.url);
    assert_eq!(meta(home.path(), "not_found"), Value::Null);
}

#[test]
fn the_dry_run_says_what_the_tag_call_returns() {
    let home = TempDir::new();
    let run = |only: &[&str]| {
        let output = cloudlore(home.path(), "http://127.0.0.1:1")
            .args(["sync", "--dry-run"])
            .args(only)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(run(&[]).contains("tag:GetResources, once, all pages, for every resource"));
    let some = run(&["--only", "sqs"]);
    assert!(some.contains("tag:GetResources, once, all pages, for the chosen services"));
}

/// AWS can name the same thing with and without `:*`. The copy names one of the two, and always
/// the same one, or two copies of the same account would differ.
#[test]
fn what_is_missing_has_the_same_name_in_every_sync() {
    let home = TempDir::new();
    let aws = account();
    let names: Vec<String> = (10..22)
        .map(|n| other("logs", &format!("log-group:/gone{n}")))
        .collect();
    let both = names
        .iter()
        .flat_map(|arn| [format!("{arn}:*"), arn.clone()]);
    aws.answer_tags(200, &listed(&both.collect::<Vec<_>>()));
    sync_all(home.path(), &aws.url);
    assert_eq!(meta(home.path(), "not_found"), json!(names));
}
