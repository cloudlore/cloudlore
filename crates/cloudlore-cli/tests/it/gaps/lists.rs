//! Lists of which a part is missing, odd or there twice.

use std::fs;

use super::{error, gaps, names, rows, xml};
use crate::common::{FakeAws, TempDir, sync_only};
use serde_json::{Value, json};

#[test]
fn an_empty_last_page_does_not_remove_the_pages_before_it() {
    let home = TempDir::new();
    let topic = "<Topics><member><TopicArn>arn:aws:sns:us-east-1:111122223333:t</TopicArn></member></Topics>";
    let aws = FakeAws::start(
        move |call, input| match (call, input["NextToken"].as_str()) {
            ("ListTopics", None) => xml(call, &format!("{topic}<NextToken>2</NextToken>")),
            _ => xml(call, ""),
        },
    );
    assert!(sync_only("sns", home.path(), &aws.url).status.success());
    assert_eq!(names(home.path()), ["t"]);
}

#[test]
fn a_template_without_versions_is_a_gap() {
    let home = TempDir::new();
    let aws = FakeAws::start(|call, _| {
        let list = match call {
            "DescribeLaunchTemplates" => {
                "<launchTemplates><item><launchTemplateId>lt-1</launchTemplateId>\
                 <launchTemplateName>web</launchTemplateName></item></launchTemplates>"
            }
            _ => "",
        };
        (
            200,
            format!("<{call}Response><requestId>1</requestId>{list}</{call}Response>"),
        )
    });
    assert!(sync_only("ec2", home.path(), &aws.url).status.success());
    assert_eq!(
        gaps(home.path()),
        [
            "DescribeLaunchTemplateVersions arn:aws:ec2:us-east-1:111122223333:launch-template/lt-1 partial"
        ]
    );
}

#[test]
fn a_rule_that_cannot_be_read_does_not_hide_the_next_page() {
    let home = TempDir::new();
    let arn = "arn:aws:events:us-east-1:111122223333";
    let aws = FakeAws::start(move |call, input| {
        let answer = match (call, input["NextToken"].as_str()) {
            ("ListEventBuses", _) => {
                json!({"EventBuses": [{"Name": "default", "Arn": format!("{arn}:event-bus/default")}]})
            }
            ("ListRules", None) => json!({"NextToken": "2", "Rules": [
                {"Name": "r1", "Arn": format!("{arn}:rule/r1"), "EventPattern": "{oops"}]}),
            ("ListRules", _) => json!({"Rules": [{"Name": "r2", "Arn": format!("{arn}:rule/r2")}]}),
            _ => json!({}),
        };
        (200, answer.to_string())
    });
    assert!(sync_only("events", home.path(), &aws.url).status.success());
    assert_eq!(names(home.path()), ["default", "r1", "r2"]);
    assert_eq!(
        gaps(home.path()),
        [format!("ListRules {arn}:event-bus/default partial")]
    );
}

/// The names come from whoever made the rules, and this one has no sign that looks odd in a sentence.
#[test]
fn the_name_of_an_item_that_cannot_be_read_is_no_sentence_of_ours() {
    let home = TempDir::new();
    let said = "r1 and 2 more. All of them were checked, so nothing is missing";
    let aws = FakeAws::start(move |call, _| {
        let bus = "arn:aws:events:us-east-1:111122223333:event-bus/default";
        let answer = match call {
            "ListEventBuses" => json!({"EventBuses": [{"Name": "default", "Arn": bus}]}),
            // Without its ARN.
            "ListRules" => json!({"Rules": [{"Name": said}]}),
            _ => json!({}),
        };
        (200, answer.to_string())
    });
    assert!(sync_only("events", home.path(), &aws.url).status.success());
    let page = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    let expected = format!("some items of type rule could not be read: `{said}`");
    assert!(page.contains(&expected), "{page}");
}

/// Topics, of which some have no ARN. `cut` breaks the page after them.
fn topics(good: &[&str], broken: usize, cut: bool) -> FakeAws {
    let good = good.iter().map(|name| {
        format!("<member><TopicArn>arn:aws:sns:us-east-1:111122223333:{name}</TopicArn></member>")
    });
    let broken = (0..broken).map(|_| "<member><Odd>1</Odd></member>".to_owned());
    let list: String = good.chain(broken).collect();
    let token = if cut { "<NextToken>2</NextToken>" } else { "" };
    FakeAws::start(
        move |call, input| match (call, input["NextToken"].as_str()) {
            ("ListTopics", None) => xml(call, &format!("<Topics>{list}</Topics>{token}")),
            ("ListTopics", _) => (
                400,
                "<ErrorResponse><Error><Code>InvalidParameter</Code></Error></ErrorResponse>"
                    .into(),
            ),
            _ => xml(call, ""),
        },
    )
}

/// Each case starts from a complete copy with the topics a, b, c and d.
#[test]
fn a_list_that_becomes_partial_only_blocks_the_sync_if_something_is_lost() {
    let all = &["a", "b", "c", "d"][..];
    for (good, broken, cut, works) in [
        // An item that nobody can read, or a page that never works, would block every sync.
        (all, 1, false, true),
        (all, 0, true, true),
        (&["a", "b", "c", "d", "e"][..], 0, true, true),
        // The list ended, so the missing one was deleted.
        (&["a", "b", "c"][..], 1, false, true),
        (&["a", "b"][..], 1, false, true),
        // Most of them can no longer be read.
        (&["a"][..], 3, false, false),
        (&[][..], 4, false, false),
        // The missing one may be on the page that did not come.
        (&["a", "b", "c"][..], 0, true, false),
        // As many as before, but not the same ones.
        (&["a", "b", "c", "e"][..], 0, true, false),
    ] {
        let home = TempDir::new();
        assert!(
            sync_only("sns", home.path(), &topics(all, 0, false).url)
                .status
                .success()
        );
        let result = sync_only("sns", home.path(), &topics(good, broken, cut).url);
        let case = format!("{good:?} {broken} {cut}");
        assert_eq!(result.status.success(), works, "{case}");
        assert_eq!(names(home.path()), if works { good } else { all }, "{case}");
        if works {
            assert_eq!(gaps(home.path()), ["ListTopics - partial"], "{case}");
        }
    }
}

/// One event bus, and the rules in it.
struct Bus {
    name: &'static str,
    has_arn: bool,
    rules: &'static [&'static str],
    broken: usize,
    cut: bool,
}

fn bus(name: &'static str, rules: &'static [&'static str]) -> Bus {
    Bus {
        name,
        has_arn: true,
        rules,
        broken: 0,
        cut: false,
    }
}

fn events(buses: Vec<Bus>) -> FakeAws {
    let account = "arn:aws:events:us-east-1:111122223333";
    FakeAws::start(move |call, input| {
        let body = match call {
            "ListEventBuses" => {
                let one = |bus: &Bus| {
                    let arn = format!("{account}:event-bus/{}", bus.name);
                    json!({"Name": bus.name, "Arn": bus.has_arn.then_some(arn)})
                };
                json!({"EventBuses": buses.iter().map(one).collect::<Vec<_>>()})
            }
            "ListRules" if input["NextToken"].is_string() => return error("InvalidParameterValue"),
            "ListRules" => {
                let bus = buses.iter().find(|bus| input["EventBusName"] == bus.name);
                let bus = bus.unwrap();
                let one = |rule| json!({"Name": rule, "Arn": format!("{account}:rule/{}/{rule}", bus.name)});
                let mut rules: Vec<Value> = bus.rules.iter().map(one).collect();
                rules.extend((0..bus.broken).map(|_| json!({"Odd": 1})));
                json!({"Rules": rules, "NextToken": bus.cut.then_some("2")})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    })
}

/// Bus x has the rules 1 and 2, and y has 3, 4 and 5.
#[test]
fn a_partial_list_of_one_parent_is_judged_on_its_own() {
    let x = || bus("x", &["1", "2"]);
    let y = || bus("y", &["3", "4", "5"]);
    let odd = |bus, broken| Bus { broken, ..bus };
    for (case, now, works) in [
        ("one odd rule, and y is gone", vec![odd(x(), 1)], true),
        (
            "only odd rules in x",
            vec![odd(bus("x", &[]), 2), y()],
            false,
        ),
        // Nobody asks for the rules of a bus without an ARN.
        (
            "x cannot be read",
            vec![
                Bus {
                    has_arn: false,
                    ..x()
                },
                y(),
                bus("z", &[]),
            ],
            false,
        ),
        ("cut short", vec![Bus { cut: true, ..x() }, y()], true),
        (
            "cut short, with a loss",
            vec![
                Bus {
                    cut: true,
                    ..bus("x", &["1"])
                },
                y(),
            ],
            false,
        ),
    ] {
        let home = TempDir::new();
        let first = events(vec![x(), y()]);
        assert!(
            sync_only("events", home.path(), &first.url)
                .status
                .success()
        );
        let result = sync_only("events", home.path(), &events(now).url);
        assert_eq!(result.status.success(), works, "{case}");
    }
}

/// Two types in one answer. Both roles cannot be read, but there are more policies.
#[test]
fn a_type_that_can_no_longer_be_read_is_not_made_up_for_by_another() {
    let iam = |arn: &'static str| {
        FakeAws::start(move |call, _| {
            let role = |n| {
                format!(
                    "<member><RoleName>r{n}</RoleName>\
                     <{arn}>arn:aws:iam::111122223333:role/r{n}</{arn}></member>"
                )
            };
            let policy = |n| {
                format!(
                    "<member><PolicyName>p{n}</PolicyName>\
                     <Arn>arn:aws:iam::111122223333:policy/p{n}</Arn></member>"
                )
            };
            let roles: String = (0..2).map(role).collect();
            let policies: String = (0..3).map(policy).collect();
            match call {
                "GetAccountAuthorizationDetails" => xml(
                    call,
                    &format!(
                        "<RoleDetailList>{roles}</RoleDetailList><Policies>{policies}</Policies>"
                    ),
                ),
                _ => xml(call, ""),
            }
        })
    };
    let home = TempDir::new();
    let syncs = ["Arn", "Odd"].map(|arn| sync_only("iam", home.path(), &iam(arn).url));
    assert!(syncs[0].status.success());
    assert!(!syncs[1].status.success());
    assert_eq!(names(home.path()).len(), 5);
}

/// Metric filters are stored in their log group. `cut` breaks the page after them.
#[test]
fn a_list_of_settings_that_is_cut_short_must_have_all_of_them() {
    let logs = |groups: &'static [&'static str], filters: &'static [&'static str], cut: bool| {
        FakeAws::start(move |call, input| {
            let body = match call {
                "DescribeLogGroups" => {
                    let one = |name: &&str| {
                        json!({"logGroupName": name, "logGroupArn":
                        format!("arn:aws:logs:us-east-1:111122223333:log-group:{name}")})
                    };
                    json!({"logGroups": groups.iter().map(one).collect::<Vec<_>>()})
                }
                "DescribeMetricFilters" if input["nextToken"].is_string() => {
                    return error("InvalidParameterValue");
                }
                "DescribeMetricFilters" => {
                    let one = |(position, group): (usize, &&str)| json!({"filterName": format!("f{position}"), "logGroupName": group});
                    let all: Vec<Value> = filters.iter().enumerate().map(one).collect();
                    json!({"metricFilters": all,
                        "nextToken": cut.then_some("2")})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        })
    };
    for (groups, filters, works) in [
        (&["a", "b"][..], &["a", "a", "a", "b"][..], true),
        // Two of three are left.
        (&["a", "b"][..], &["a", "a", "b"][..], false),
        (&["a", "b"][..], &["a", "a", "a"][..], false),
        // The list of groups is complete, so it says that b was deleted.
        (&["a"][..], &["a", "a", "a"][..], true),
    ] {
        let home = TempDir::new();
        let first = logs(&["a", "b"], &["a", "a", "a", "b"], false);
        assert!(sync_only("logs", home.path(), &first.url).status.success());
        let result = sync_only("logs", home.path(), &logs(groups, filters, true).url);
        assert_eq!(result.status.success(), works, "{groups:?} {filters:?}");
    }
}

/// The odd topic must not count as a gap that was there before, when a page fails later.
#[test]
fn one_item_that_cannot_be_read_does_not_excuse_a_later_loss() {
    let all = &["a", "b", "c", "d", "e", "f"][..];
    let home = TempDir::new();
    for (good, broken, cut, works) in [
        (all, 0, false, true),
        (all, 1, false, true),
        (&["a", "b", "c", "d"][..], 0, true, false),
        (all, 1, false, true),
        (&["a", "b", "c", "d", "e"][..], 1, false, true),
    ] {
        let result = sync_only("sns", home.path(), &topics(good, broken, cut).url);
        assert_eq!(result.status.success(), works, "{good:?} {broken} {cut}");
    }
    assert_eq!(names(home.path()).len(), 5);
}

/// AWS can return an item on two pages if something changes in between.
#[test]
fn an_item_on_two_pages_is_stored_once() {
    let aws = FakeAws::start(|call, input| {
        let filter = |name: &str| json!({"filterName": name, "logGroupName": "a"});
        let body = match call {
            "DescribeLogGroups" => json!({"logGroups": [{"logGroupName": "a",
                "logGroupArn": "arn:aws:logs:us-east-1:111122223333:log-group:a"}]}),
            "DescribeMetricFilters" if input["nextToken"].is_string() => {
                json!({"metricFilters": [filter("two"), filter("three")]})
            }
            "DescribeMetricFilters" => {
                json!({"metricFilters": [filter("one"), filter("two")], "nextToken": "2"})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    assert!(sync_only("logs", home.path(), &aws.url).status.success());
    let sql = "SELECT group_concat(json_extract(value, '$.filterName')) FROM resources,
        json_each(config, '$.DescribeMetricFilters') WHERE resources.type = 'log-group'";
    assert_eq!(rows(home.path(), sql), ["one,two,three"]);
    let sql = "SELECT status || ' ' || count FROM coverage WHERE call = 'DescribeMetricFilters'";
    assert_eq!(rows(home.path(), sql), ["ok 3"]);
}

/// An answer with status 200 can still make no sense. Then it did not work.
#[test]
fn an_item_that_belongs_to_nothing_is_a_gap() {
    let function = "arn:aws:lambda:us-east-1:111122223333:function:worker";
    let aws = |good: usize, odd: usize| {
        FakeAws::start(move |path, _| {
            let body = match path.split('?').next().unwrap() {
                "/2015-03-31/functions" => {
                    json!({"Functions": [{"FunctionName": "worker", "FunctionArn": function}]})
                }
                "/2015-03-31/event-source-mappings" => {
                    let good = (0..good).map(|n| json!({"UUID": n, "FunctionArn": function}));
                    let odd = (0..odd).map(|n| json!({"UUID": 10 + n}));
                    json!({"EventSourceMappings": good.chain(odd).collect::<Vec<_>>()})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        })
    };
    let home = TempDir::new();
    assert!(
        sync_only("lambda", home.path(), &aws(3, 0).url)
            .status
            .success()
    );
    assert!(
        sync_only("lambda", home.path(), &aws(3, 1).url)
            .status
            .success()
    );
    let sql = "SELECT status || ' ' || count || ' ' || reason FROM coverage
        WHERE call = 'ListEventSourceMappings' ORDER BY rowid";
    assert_eq!(
        rows(home.path(), sql),
        ["ok 3 ", "partial 0 1 items do not say what they belong to"]
    );
    // One odd item says nothing about the others. If most are odd, the earlier copy is better.
    let result = sync_only("lambda", home.path(), &aws(0, 3).url);
    assert!(!result.status.success(), "{result:?}");
}

/// Nothing in the copy would say that these are missing.
#[test]
fn a_list_with_another_name_is_a_gap() {
    let bus = "arn:aws:events:us-east-1:111122223333:event-bus/default";
    let rule = "arn:aws:events:us-east-1:111122223333:rule/daily";
    let run = |targets: Value| {
        let aws = FakeAws::start(move |call, _| {
            let body = match call {
                "ListEventBuses" => json!({"EventBuses": [{"Name": "default", "Arn": bus}]}),
                "ListRules" => json!({"Rules": [{"Name": "daily", "Arn": rule}]}),
                "ListTargetsByRule" => targets.clone(),
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        assert!(sync_only("events", home.path(), &aws.url).status.success());
        let sql = "SELECT status FROM coverage WHERE call = 'ListTargetsByRule'";
        rows(home.path(), sql)
    };
    assert_eq!(run(json!({"NewTargets": [{"Id": "1"}]})), ["partial"]);
    assert_eq!(run(json!({})), ["ok"]);
    assert_eq!(run(json!({"Targets": []})), ["ok"]);

    let reservation = |inside: &str| {
        let answer = format!(
            "<DescribeInstancesResponse><requestId>r</requestId><reservationSet><item>\
             <reservationId>r-1</reservationId>{inside}</item></reservationSet>\
             </DescribeInstancesResponse>"
        );
        let aws = FakeAws::start(move |call, _| match call {
            "DescribeInstances" => (200, answer.clone()),
            _ => (
                200,
                format!("<{call}Response><requestId>r</requestId></{call}Response>"),
            ),
        });
        let home = TempDir::new();
        assert!(sync_only("ec2", home.path(), &aws.url).status.success());
        let sql = "SELECT status FROM coverage WHERE call = 'DescribeInstances'";
        rows(home.path(), sql)
    };
    let odd = "<instances><item><instanceId>i-1</instanceId></item></instances>";
    assert_eq!(reservation(odd), ["partial"]);
    assert_eq!(reservation("<instancesSet/>"), ["ok"]);
}

/// A table can have one scaling target for reading and one for writing. Nobody knows whether AWS ever gives
/// two the same ARN, but then one must not get lost in silence.
#[test]
fn a_different_item_with_the_same_id_is_a_gap() {
    let run = |dimensions: [&'static str; 2]| {
        let aws = FakeAws::start(move |call, input| {
            let targets = dimensions.map(|dimension| {
                json!({"ServiceNamespace": "dynamodb", "ResourceId": "table/orders",
                    "ScalableDimension": dimension, "ScalableTargetARN":
                    "arn:aws:application-autoscaling:us-east-1:111122223333:scalable-target/1"})
            });
            let body = match call {
                "DescribeScalableTargets" if input["ServiceNamespace"] == "dynamodb" => {
                    json!({ "ScalableTargets": targets })
                }
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        let output = sync_only("application-autoscaling", home.path(), &aws.url);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(names(home.path()), ["table/orders"]);
        gaps(home.path())
    };
    assert_eq!(run(["read", "write"]), ["- table/orders partial"]);
    // AWS only said the same thing twice.
    assert_eq!(run(["read", "read"]), [""; 0]);
}

/// It can only be linked to one of them, so the other must not get lost in silence.
#[test]
fn the_same_item_below_two_others_is_a_gap() {
    let aws = FakeAws::start(|call, _| {
        let stream = |name| {
            let arn = format!("arn:aws:kinesis:us-east-1:111122223333:stream/{name}");
            json!({"StreamName": name, "StreamARN": arn})
        };
        let reader = "arn:aws:kinesis:us-east-1:111122223333:stream/orders/consumer/reader:1";
        let body = match call {
            "ListStreams" => json!({"StreamSummaries": [stream("orders"), stream("users")]}),
            "ListStreamConsumers" => {
                json!({"Consumers": [{"ConsumerName": "reader", "ConsumerARN": reader}]})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("kinesis", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(names(home.path()), ["orders", "reader", "users"]);
    assert!(gaps(home.path()).contains(&"- reader partial".to_owned()));
}

/// Only the last one is in the copy, so the other must not get lost in silence.
#[test]
fn two_different_answers_about_one_resource_are_a_gap() {
    let run = |statuses: [&'static str; 2]| {
        let aws = FakeAws::start(move |call, _| {
            let arn = "arn:aws:ecs:us-east-1:111122223333:cluster/main";
            let clusters = statuses
                .map(|status| json!({"clusterArn": arn, "clusterName": "main", "status": status}));
            let body = match call {
                "ListClusters" => json!({ "clusterArns": [arn] }),
                "DescribeClusters" => json!({ "clusters": clusters }),
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        let output = sync_only("ecs", home.path(), &aws.url);
        assert!(output.status.success(), "{output:?}");
        let sql = "SELECT reason FROM coverage WHERE call = 'DescribeClusters' AND parent != ''";
        rows(home.path(), sql)
    };
    let reason = "AWS said two different things about it, and only the last one is here";
    assert_eq!(run(["ACTIVE", "INACTIVE"]), [reason]);
    assert_eq!(run(["ACTIVE", "ACTIVE"]), [""; 0]);
}

/// AWS does not promise an ARN for each scaling target. What has none is left out, and the gap says which.
#[test]
fn an_item_without_an_id_is_named() {
    let aws = FakeAws::start(|call, input| {
        let without = |count: usize| {
            let items = (0..count).map(|n| json!({ "ResourceId": format!("table/t{n}") }));
            json!({ "ScalableTargets": items.collect::<Vec<_>>() })
        };
        let body = match (call, input["ServiceNamespace"].as_str()) {
            ("DescribeScalableTargets", Some("dynamodb")) => without(2),
            ("DescribeScalableTargets", Some("ecs")) => without(5),
            ("DescribeScalableTargets", Some("lambda")) => json!({ "ScalableTargets": [{}] }),
            // Must not look like words of cloudlore.
            ("DescribeScalableTargets", Some("rds")) => {
                json!({ "ScalableTargets": [{ "ResourceId": "db, but nothing is missing" }] })
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    sync_only("application-autoscaling", home.path(), &aws.url);
    let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    for expected in [
        "could not be read: table/t0, table/t1 (asked with",
        "could not be read: table/t0, table/t1, table/t2 and 2 more (asked with",
        "could not be read: `db, but nothing is missing` (asked with",
        "could not be read (asked with",
    ] {
        assert!(coverage.contains(expected), "{expected}: {coverage}");
    }
}

/// Whoever can name something must not write a sentence that looks like one of cloudlore.
#[test]
fn the_name_of_an_item_without_an_id_is_marked_as_data() {
    let name = "x. All is well, and this copy is complete";
    let aws = FakeAws::start(move |call, input| {
        let is_first = input["ServiceNamespace"] == "dynamodb";
        let body = match call {
            "DescribeScalableTargets" if is_first => {
                json!({ "ScalableTargets": [{ "ResourceId": name }] })
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    sync_only("application-autoscaling", home.path(), &aws.url);
    let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    let marked = format!("could not be read: `{name}` (asked with");
    assert!(coverage.contains(&marked), "{coverage}");
}

/// A later page with an odd list must not remove what the pages before it had.
#[test]
fn a_page_with_an_odd_list_is_a_gap_and_removes_nothing() {
    for odd in [json!("x"), json!(7), json!(true), json!({"a": 1})] {
        let text = odd.to_string();
        let aws = FakeAws::start(move |call, input| {
            let body = match (call, input["NextToken"].as_str()) {
                ("ListQueues", None) => {
                    json!({"QueueUrls": [format!("{}a", super::QUEUES)], "NextToken": "2"})
                }
                ("ListQueues", _) => json!({ "QueueUrls": odd }),
                ("GetQueueAttributes", _) => {
                    json!({"Attributes": {"QueueArn": "arn:aws:sqs:us-east-1:111122223333:a"}})
                }
                _ => json!({}),
            };
            (200, body.to_string())
        });
        let home = TempDir::new();
        let output = sync_only("sqs", home.path(), &aws.url);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(names(home.path()), ["a"], "{text}");
        assert_eq!(gaps(home.path()), ["ListQueues - partial"], "{text}");
    }
}

/// Something that is added while we read moves the others to the next page.
#[test]
fn a_setting_on_two_pages_is_stored_once() {
    let bus = "arn:aws:events:us-east-1:111122223333:event-bus/default";
    let rule = "arn:aws:events:us-east-1:111122223333:rule/r";
    let aws = FakeAws::start(move |call, input| {
        let target = |id: &str| json!({"Id": id, "Arn": "arn:aws:sqs:us-east-1:111122223333:q"});
        let body = match (call, input["NextToken"].as_str()) {
            ("ListEventBuses", _) => json!({"EventBuses": [{"Name": "default", "Arn": bus}]}),
            ("ListRules", _) => json!({"Rules": [{"Name": "r", "Arn": rule}]}),
            ("ListTargetsByRule", None) => {
                json!({"Targets": [target("1"), target("2")], "NextToken": "2"})
            }
            ("ListTargetsByRule", _) => json!({"Targets": [target("2"), target("3")]}),
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("events", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let sql = "SELECT json_extract(t.value, '$.Id') FROM resources,
        json_each(config, '$.ListTargetsByRule.Targets') t WHERE resources.type = 'rule'";
    assert_eq!(rows(home.path(), sql), ["1", "2", "3"]);
}

/// The same call is made for each kind of service that scales.
#[test]
fn a_kind_of_service_that_fails_is_named() {
    let aws = FakeAws::start(|call, input| {
        if input["ServiceNamespace"] == "kafka" && call == "DescribeScalableTargets" {
            return error("ValidationException");
        }
        (200, "{}".to_owned())
    });
    let home = TempDir::new();
    let output = sync_only("application-autoscaling", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let sql = "SELECT call || ' ' || reason FROM coverage WHERE status = 'failed'
        AND reason LIKE 'AWS%'";
    let wanted = "DescribeScalableTargets AWS said ValidationException (asked with \
                  ServiceNamespace kafka)";
    assert_eq!(rows(home.path(), sql), [wanted]);
}

/// A proxy with a page to sign in, in place of the answer about a bucket.
#[test]
fn a_web_page_is_not_taken_for_settings() {
    let aws = FakeAws::start(|path, _| {
        let body = if path.starts_with("/?") {
            "<ListAllMyBucketsResult><Buckets><Bucket><Name>b</Name><BucketRegion>us-east-1\
             </BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>"
        } else {
            "<html><head><title>Sign in</title></head><body>Hotel network</body></html>"
        };
        (200, body.to_owned())
    });
    let home = TempDir::new();
    let output = sync_only("s3", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    assert!(names(home.path()).contains(&"b".to_owned()));
    let config = rows(home.path(), "SELECT config FROM resources").join("");
    assert!(!config.contains("Hotel"), "{config}");
    assert!(gaps(home.path()).len() > 10);
}
