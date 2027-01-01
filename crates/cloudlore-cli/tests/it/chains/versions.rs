//! Which versions of a resource are read.

use super::{column, ecs};
use crate::common::{FakeAws, TempDir, sync_only};
use serde_json::json;

#[test]
fn an_older_version_that_still_runs_is_found() {
    let aws = FakeAws::start(|call, input| {
        let body = match call {
            "ListClusters" => json!({"clusterArns": [ecs("cluster", "a")]}),
            "DescribeClusters" => json!({"clusters": [{"clusterArn": ecs("cluster", "a")}]}),
            "ListServices" => json!({"serviceArns": [ecs("service", "a/web")]}),
            "DescribeServices" => json!({"services": [{
                "serviceArn": ecs("service", "a/web"),
                "taskDefinition": ecs("task-definition", "web:2"),
                "deployments": [
                    {"taskDefinition": ecs("task-definition", "web:2")},
                    {"taskDefinition": ecs("task-definition", "web:1")},
                ],
            }]}),
            "ListTaskDefinitionFamilies" => json!({"families": ["web"]}),
            _ => {
                let asked = input["taskDefinition"].as_str().unwrap();
                let newest = ecs("task-definition", "web:2");
                let arn = if asked == "web" { &newest } else { asked };
                json!({"taskDefinition": {"taskDefinitionArn": arn}})
            }
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("ecs", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let runs = "SELECT to_id FROM links WHERE kind = 'runs' ORDER BY 1";
    let versions = ["web:1", "web:2"].map(|name| ecs("task-definition", name));
    assert_eq!(column(&home.path().join("out"), runs), versions);
}

/// A rule can name a task definition without a version, which means the newest one.
#[test]
fn a_rule_without_a_version_does_not_add_the_newest_one_twice() {
    let aws = FakeAws::start(|call, input| {
        let bus = "arn:aws:events:us-east-1:111122223333:event-bus/default";
        let rule = "arn:aws:events:us-east-1:111122223333:rule/daily";
        let body = match call {
            "ListEventBuses" => json!({"EventBuses": [{"Name": "default", "Arn": bus}]}),
            "ListRules" => json!({"Rules": [{"Name": "daily", "Arn": rule}]}),
            "ListTargetsByRule" => json!({"Targets": [{"Id": "1", "Arn": ecs("cluster", "a"),
                "EcsParameters": {"TaskDefinitionArn": ecs("task-definition", "web")}}]}),
            "ListTaskDefinitionFamilies" => json!({"families": ["web"]}),
            "DescribeTaskDefinition" => {
                assert!(input["taskDefinition"].is_string());
                json!({"taskDefinition": {"taskDefinitionArn": ecs("task-definition", "web:2")}})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let home = TempDir::new();
    let output = sync_only("ecs,events", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    let sql = "SELECT id FROM resources WHERE type = 'task-definition'";
    assert_eq!(column(&out, sql), [ecs("task-definition", "web:2")]);
    let sql = "SELECT reason FROM coverage WHERE reason LIKE '%same ARN%'";
    assert!(column(&out, sql).is_empty());
}

/// Only the newest and the default version of a launch template are read, and a group can use
/// another one. Then nobody knows which security groups its servers get.
#[test]
fn a_group_with_an_unread_version_of_its_launch_template_is_a_gap() {
    let aws = FakeAws::start(|call, _| {
        let spec = |version: &str| {
            format!(
                "<LaunchTemplateId>lt-1</LaunchTemplateId><LaunchTemplateName>web</LaunchTemplateName>\
                 <Version>{version}</Version>"
            )
        };
        let group = |name: &str, inside: String| {
            format!(
                "<member><AutoScalingGroupName>{name}</AutoScalingGroupName><AutoScalingGroupARN>\
                 arn:aws:autoscaling:us-east-1:111122223333:autoScalingGroup:1:autoScalingGroupName/{name}\
                 </AutoScalingGroupARN>{inside}</member>"
            )
        };
        let one = |version: &str| format!("<LaunchTemplate>{}</LaunchTemplate>", spec(version));
        let mixed = format!(
            "<MixedInstancesPolicy><LaunchTemplate><LaunchTemplateSpecification>{}\
             </LaunchTemplateSpecification><Overrides><member><LaunchTemplateSpecification>{}\
             </LaunchTemplateSpecification></member></Overrides></LaunchTemplate></MixedInstancesPolicy>",
            spec("4"),
            spec("$Default")
        );
        let inside = match call {
            "DescribeAutoScalingGroups" => {
                let all = [
                    group("old", one("3")),
                    group("newest", one("$Latest")),
                    group("same", one("5")),
                    group("mixed", mixed),
                    group("other", one("3").replace("lt-1", "lt-gone")),
                ];
                format!("<AutoScalingGroups>{}</AutoScalingGroups>", all.concat())
            }
            "DescribeLaunchTemplates" => "<launchTemplates><item><launchTemplateId>lt-1\
                </launchTemplateId><launchTemplateName>web(fine)</launchTemplateName></item></launchTemplates>"
                .to_owned(),
            "DescribeLaunchTemplateVersions" => {
                let version = |n| {
                    format!(
                        "<item><launchTemplateId>lt-1</launchTemplateId>\
                         <versionNumber>{n}</versionNumber></item>"
                    )
                };
                format!(
                    "<launchTemplateVersionSet>{}{}</launchTemplateVersionSet>",
                    version(5),
                    version(1)
                )
            }
            _ => String::new(),
        };
        let body = if call.contains("AutoScaling") {
            format!("<{call}Response><{call}Result>{inside}</{call}Result></{call}Response>")
        } else {
            format!("<{call}Response>{inside}</{call}Response>")
        };
        (200, body)
    });
    let home = TempDir::new();
    let output = sync_only("autoscaling,ec2", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let sql = "SELECT service || ' ' || call || ' ' || status || ' ' || replace(parent, rtrim(parent, \
        replace(parent, '/', '')), '') || ': ' || reason FROM coverage WHERE status = 'partial'";
    let row = |group, version| {
        format!(
            "ec2 DescribeLaunchTemplateVersions partial {group}: this uses version {version} of the \
             launch-template `web(fine)`, which was not read, so what that version uses is not known"
        )
    };
    let out = home.path().join("out");
    assert_eq!(column(&out, sql), [row("old", 3), row("mixed", 4)]);
    // Without EC2, nothing says which versions there are.
    let home = TempDir::new();
    assert!(
        sync_only("autoscaling", home.path(), &aws.url)
            .status
            .success()
    );
    assert!(column(&home.path().join("out"), sql).is_empty());
}
