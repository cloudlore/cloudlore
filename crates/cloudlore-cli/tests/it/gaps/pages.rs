//! What a later page or a second parent says must not hide that something is missing.

use serde_json::json;

use super::{error, gaps, names, rows};
use crate::common::{FakeAws, TempDir, sync_only};

/// This error means that nothing is set, but not behind a page that had something.
#[test]
fn nothing_is_set_is_only_an_answer_on_the_first_page() {
    let run = |first_page: bool| {
        let aws = FakeAws::start(move |path, _| {
            let path = path.trim_start_matches("/2015-02-01");
            let (path, query) = path.split_once('?').unwrap_or((path, ""));
            let body = match path {
                "/file-systems" => json!({"FileSystems": [{"FileSystemId": "fs-1",
                    "FileSystemArn": "arn:aws:elasticfilesystem:us-east-1:111122223333:file-system/fs-1"}]}),
                "/file-systems/replication-configurations" => {
                    if !first_page || query.contains("NextToken") {
                        return error("ReplicationNotFound");
                    }
                    json!({"Replications": [{"SourceFileSystemId": "fs-1"}], "NextToken": "2"})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        assert!(sync_only("efs", home.path(), &aws.url).status.success());
        let sql = "SELECT status FROM coverage WHERE call = 'DescribeReplicationConfigurations'";
        rows(home.path(), sql)
    };
    assert_eq!(run(false), ["not_set"]);
    assert_eq!(run(true), ["partial"]);
}

/// Only one of them can be in the copy. Without a word about it, the other would just be missing.
#[test]
fn two_parents_with_the_same_item_are_a_gap() {
    let account = "arn:aws:events:us-east-1:111122223333";
    let run = |same: bool| {
        let aws = FakeAws::start(move |call, input| {
            let body = match call {
                "ListEventBuses" => {
                    let bus =
                        |name| json!({"Name": name, "Arn": format!("{account}:event-bus/{name}")});
                    json!({"EventBuses": [bus("a"), bus("b")]})
                }
                "ListRules" => {
                    let bus = input["EventBusName"].as_str().unwrap();
                    let of = if same { "a" } else { bus };
                    let arn = format!("{account}:rule/{of}/daily");
                    json!({"Rules": [{"Name": "daily", "Arn": arn, "EventBusName": bus}]})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        assert!(sync_only("events", home.path(), &aws.url).status.success());
        let rules = names(home.path())
            .into_iter()
            .filter(|name| name.contains("daily"));
        (rules.count(), gaps(home.path()))
    };
    let (rules, gaps) = run(false);
    assert_eq!(rules, 2);
    assert!(!gaps.iter().any(|gap| gap.contains("daily")), "{gaps:?}");
    let (rules, gaps) = run(true);
    assert_eq!(rules, 1);
    assert!(gaps.contains(&"- daily partial".to_owned()), "{gaps:?}");
}
