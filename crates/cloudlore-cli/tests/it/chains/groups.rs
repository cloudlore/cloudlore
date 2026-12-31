//! Calls that describe several resources at once.

use std::sync::{Arc, Mutex};

use super::{GAPS, balancers, column, ecs, refuse};
use crate::common::{
    FakeAws, TempDir, cloudlore, contains, everything, sync_only, sync_verbose, undisturbed,
};
use serde_json::{Value, json};

/// AWS refuses a whole group if one of its resources is gone.
#[test]
fn a_refused_group_is_asked_one_by_one() {
    let lb = |n: usize| {
        format!("arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/lb{n}/1")
    };
    let aws = FakeAws::start(move |call, input| {
        let result = match call {
            "DescribeLoadBalancers" => {
                let one = |n| {
                    let arn = lb(n);
                    format!(
                        "<member><LoadBalancerName>lb{n}</LoadBalancerName>\
                         <LoadBalancerArn>{arn}</LoadBalancerArn></member>"
                    )
                };
                let all: String = (0..3).map(one).collect();
                format!("<LoadBalancers>{all}</LoadBalancers>")
            }
            "DescribeTags" => {
                let arns: Vec<&str> = (1..=20)
                    .filter_map(|n| input[format!("ResourceArns.member.{n}")].as_str())
                    .collect();
                if arns.contains(&lb(1).as_str()) {
                    let error = "<Error><Code>LoadBalancerNotFound</Code></Error>";
                    return (400, format!("<ErrorResponse>{error}</ErrorResponse>"));
                }
                let one = |arn: &&str| {
                    format!(
                        "<member><ResourceArn>{arn}</ResourceArn><Tags><member><Key>a</Key>\
                         <Value>b</Value></member></Tags></member>"
                    )
                };
                let all: String = arns.iter().map(one).collect();
                format!("<TagDescriptions>{all}</TagDescriptions>")
            }
            _ => String::new(),
        };
        (
            200,
            format!("<{call}Response><{call}Result>{result}</{call}Result></{call}Response>"),
        )
    });
    let home = TempDir::new();
    let output = sync_only("elbv2", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    assert_eq!(
        column(&out, GAPS),
        [
            "DescribeTags partial arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/lb1/1"
        ]
    );
    let tags = "SELECT name || ' ' || tags FROM resources ORDER BY 1";
    assert_eq!(
        column(&out, tags),
        [r#"lb0 {"a":"b"}"#, "lb1 {}", r#"lb2 {"a":"b"}"#]
    );
}

/// Cluster `a` has 12 services and `b` has one. AWS does not describe the service `a/s3`.
#[test]
fn services_of_every_cluster_are_described_in_groups() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let aws = FakeAws::start(move |call, input| {
        let body = match call {
            "ListClusters" => json!({"clusterArns": [ecs("cluster", "a"), ecs("cluster", "b")]}),
            "DescribeClusters" => {
                let all = input["clusters"].as_array().unwrap().iter();
                let all: Vec<Value> = all.map(|arn| json!({ "clusterArn": arn })).collect();
                json!({ "clusters": all })
            }
            "ListServices" => {
                let cluster = input["cluster"]
                    .as_str()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap();
                let count = if cluster == "a" { 12 } else { 1 };
                let name = |n| ecs("service", &format!("{cluster}/s{n}"));
                json!({"serviceArns": (0..count).map(name).collect::<Vec<_>>()})
            }
            "DescribeServices" => {
                let services = input["services"].as_array().unwrap();
                let cluster = input["cluster"].as_str().unwrap();
                log.lock()
                    .unwrap()
                    .push((cluster.to_owned(), services.len()));
                let services: Vec<Value> = services
                    .iter()
                    .filter(|arn| **arn != ecs("service", "a/s3"))
                    .map(|arn| {
                        json!({
                            "serviceArn": arn, "clusterArn": cluster,
                            "taskDefinition": ecs("task-definition", "web:1"),
                            "tags": [{"key": "db-password", "value": "CANARY-tag"}],
                        })
                    })
                    .collect();
                json!({ "services": services })
            }
            "ListTaskDefinitionFamilies" => json!({"families": ["web"]}),
            "DescribeTaskDefinition" => {
                // The newest one, unless an older one is asked for.
                let revision = if input["taskDefinition"] == "web" {
                    2
                } else {
                    1
                };
                json!({"taskDefinition": {
                    "taskDefinitionArn": ecs("task-definition", &format!("web:{revision}")),
                    "containerDefinitions": [{"environment": [{"name": "A", "value": "CANARY"}]}],
                }})
            }
            _ => panic!("{call}"),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("ecs", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");

    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    let (a, b) = (ecs("cluster", "a"), ecs("cluster", "b"));
    assert_eq!(asked, [(a.clone(), 2), (a, 10), (b, 1)]);
    assert_eq!(
        column(&out, GAPS),
        ["DescribeServices partial arn:aws:ecs:us-east-1:111122223333:service/a/s3"]
    );
    let count = "SELECT type || ' ' || count(*) FROM resources GROUP BY type ORDER BY 1";
    assert_eq!(
        column(&out, count),
        ["cluster 2", "service 13", "task-definition 2"]
    );
    let runs = "SELECT DISTINCT r.arn FROM links JOIN resources r ON r.id = to_id
        WHERE kind = 'runs'";
    assert_eq!(column(&out, runs), [ecs("task-definition", "web:1")]);
    assert!(!contains(&everything(&out), "CANARY"));
}

/// Services from before 2021 keep an ARN without the cluster until somebody migrates them. So two
/// clusters can each have one with the same ARN.
#[test]
fn services_with_the_same_short_arn_are_both_read() {
    let aws = FakeAws::start(|call, input| {
        let short = ecs("service", "web");
        let body = match call {
            "ListClusters" => {
                json!({"clusterArns": [ecs("cluster", "prod"), ecs("cluster", "staging")]})
            }
            "DescribeClusters" => {
                let all = input["clusters"].as_array().unwrap().iter();
                let all: Vec<Value> = all.map(|arn| json!({ "clusterArn": arn })).collect();
                json!({ "clusters": all })
            }
            // The second one is from later, and only one cluster has it.
            "ListServices" => {
                let cluster = input["cluster"].as_str().unwrap();
                let mut all = vec![short];
                if cluster.ends_with("prod") {
                    all.push(ecs("service", "prod/new"));
                }
                json!({ "serviceArns": all })
            }
            "DescribeServices" => {
                let cluster = input["cluster"].as_str().unwrap();
                let name = cluster.rsplit('/').next().unwrap();
                let services = input["services"].as_array().unwrap().iter();
                let services: Vec<Value> = services
                    .map(|arn| {
                        json!({
                            "serviceArn": arn, "clusterArn": cluster,
                            "taskDefinition": ecs("task-definition", &format!("{name}-web:1")),
                        })
                    })
                    .collect();
                json!({ "services": services })
            }
            "ListTaskDefinitionFamilies" => json!({"families": ["prod-web", "staging-web"]}),
            "DescribeTaskDefinition" => {
                let name = input["taskDefinition"].as_str().unwrap();
                json!({"taskDefinition": {
                    "taskDefinitionArn": ecs("task-definition", &format!("{name}:1")),
                }})
            }
            _ => panic!("{call}"),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("ecs", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    assert!(column(&out, GAPS).is_empty(), "{:?}", column(&out, GAPS));
    let services = "SELECT s.id || ' ' || s.arn || ' ' || c.name || ' ' || t.name FROM resources s
        JOIN links i ON i.from_id = s.id JOIN resources c ON c.id = i.to_id AND c.type = 'cluster'
        JOIN links r ON r.from_id = s.id AND r.kind = 'runs' JOIN resources t ON t.id = r.to_id
        WHERE s.type = 'service' ORDER BY 1";
    let (short, new) = (ecs("service", "web"), ecs("service", "prod/new"));
    assert_eq!(
        column(&out, services),
        [
            format!("{new} {new} prod prod-web"),
            format!("{} {short} prod prod-web", ecs("service", "prod/web")),
            format!(
                "{} {short} staging staging-web",
                ecs("service", "staging/web")
            ),
        ]
    );
    let ask = |args: &[&str]| {
        let mut command = cloudlore(home.path(), &aws.url);
        let output = command.args(args).args(["--from", "out"]).output().unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    // Asked by the ARN that AWS shows, the answer is about both.
    let both = ask(&["show", &short]);
    assert!(
        both.contains("prod/web") && both.contains("staging/web"),
        "{both}"
    );
    let staging = ask(&["used-by", "cluster/staging"]);
    assert!(staging.contains("ecs/service/web"), "{staging}");
    assert!(
        !ask(&["unused", "task-definition"]).contains("staging-web ("),
        "{staging}"
    );
    // The next sync finds the same services.
    assert!(sync_only("ecs", home.path(), &aws.url).status.success());
    assert!(ask(&["diff"]).contains("no changes"), "{}", ask(&["diff"]));
}

/// Two syncs of the same account must not differ in the order of their gaps.
#[test]
fn gaps_keep_their_order() {
    let aws = FakeAws::start(|call, _| {
        let all = |kind, prefix| -> Vec<String> {
            let name = |n| ecs(kind, &format!("{prefix}{n:02}"));
            (0..20).map(name).collect()
        };
        let body = match call {
            "ListClusters" => json!({"clusterArns": all("cluster", "c")}),
            "ListServices" => json!({"serviceArns": all("service", "c00/s")}),
            // Neither of these describes anything.
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    assert!(sync_only("ecs", home.path(), &aws.url).status.success());
    for call in ["DescribeClusters", "DescribeServices"] {
        let sql = format!(
            "SELECT parent FROM coverage WHERE call = '{call}' AND parent IS NOT NULL ORDER BY rowid"
        );
        let names = column(&home.path().join("out"), &sql);
        assert_eq!(names.len(), 20, "{names:?}");
        assert!(names.is_sorted(), "{names:?}");
    }
}

#[test]
fn children_are_not_ok_when_the_list_of_parents_failed() {
    let aws = FakeAws::start(|call, _| match call {
        "ListClusters" => (400, json!({"__type": "AccessDeniedException"}).to_string()),
        "ListTaskDefinitionFamilies" => (200, json!({"families": []}).to_string()),
        _ => panic!("{call}"),
    });
    let home = TempDir::new();
    assert!(sync_only("ecs", home.path(), &aws.url).status.success());
    let gaps = column(&home.path().join("out"), GAPS);
    for call in [
        "ListClusters",
        "DescribeClusters",
        "ListServices",
        "DescribeServices",
    ] {
        assert!(gaps.contains(&format!("{call} denied 0")), "{gaps:?}");
    }
}

/// More requests are the wrong answer to "too many requests". Neither do they help if the call
/// is not allowed.
#[test]
fn a_group_is_only_split_when_its_content_is_the_problem() {
    for (code, tries) in [("Throttling", 8), ("AccessDenied", 1)] {
        let run = || {
            let (home, aws) = (
                TempDir::new(),
                balancers(&["a", "b", "c"], move |_| refuse(code)),
            );
            let (output, sent) = sync_verbose("elbv2", home.path(), &aws.url);
            let sent = sent
                .into_iter()
                .filter(|line| line.contains("DescribeTags"));
            (output, sent.collect::<Vec<_>>(), aws.calls())
        };
        // A lost connection counts as one of five tries, not of eight.
        let said = format!("AWS said {code}");
        let (output, sent, calls) = undisturbed(run, |(_, sent, _)| {
            sent.iter().any(|line| !line.contains(&said))
        });
        assert!(output.status.success(), "{output:?}");
        let asked = calls.iter().filter(|call| *call == "DescribeTags").count();
        assert_eq!((asked, sent.len()), (tries, tries), "{code}: {sent:#?}");
    }
}
