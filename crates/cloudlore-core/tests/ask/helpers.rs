//! What the tests of several topics use to write copies and to ask them.

use cloudlore_core::{Copy as Answers, RawResource};
use serde_json::json;

use crate::common::{Copy, link, resource, with};

pub(super) fn open(copy: &Copy) -> Answers {
    Answers::open(&copy.out()).unwrap()
}

pub(super) fn used_by(copy: &Copy, name: &str) -> String {
    open(copy).used_by(&[name.to_owned()]).unwrap()
}

pub(super) fn show(copy: &Copy, name: &str) -> String {
    open(copy).show(&[name.to_owned()]).unwrap()
}

pub(super) fn sql(copy: &Copy, query: &str) -> Result<String, String> {
    open(copy)
        .sql(Some(query))
        .map_err(|error| error.to_string())
}

pub(super) fn grant(from: &mut RawResource, kind: &str, to: &str, detail: &str) {
    link(from, kind, to);
    from.links.last_mut().unwrap().detail = detail.into();
}

/// The lines between a title and the next one.
pub(super) fn section(text: &str, title: &str) -> Vec<String> {
    let mut lines = text.lines().skip_while(|line| *line != title);
    assert!(lines.next().is_some(), "no {title} in\n{text}");
    lines
        .take_while(|line| line.starts_with("- "))
        .map(str::to_owned)
        .collect()
}

pub(super) const QUEUE: &str = "arn:aws:sqs:::queue/jobs";

pub(super) const ALL_BUT: &str = "grants_access_to_all_except";

/// A service with two roles, one with a shared policy, and roles with wildcards and denies.
pub(super) fn policies() -> Vec<RawResource> {
    let mut service = resource("ecs", "service", "web");
    link(&mut service, "runs", "arn:aws:ecs:::task-definition/web");
    let mut task = resource("ecs", "task-definition", "web");
    grant(
        &mut task,
        "assumes_role",
        "arn:aws:iam:::role/app",
        "for the containers",
    );
    grant(
        &mut task,
        "assumes_role",
        "arn:aws:iam:::role/start",
        "for ECS",
    );
    let mut app = resource("iam", "role", "app");
    link(&mut app, "has_policy", "arn:aws:iam:::policy/send");
    let mut send = resource("iam", "policy", "send");
    grant(&mut send, "grants_access_to", QUEUE, "sqs:SendMessage");
    let mut start = resource("iam", "role", "start");
    grant(&mut start, "grants_access_to", "*", "ecr:GetImage");
    grant(
        &mut start,
        "grants_access_to",
        "arn:aws:sqs:::queue/${aws:PrincipalTag/x}",
        "sqs:Read",
    );
    let mut sweep = resource("iam", "role", "sweep");
    let all_but_jobs = "sqs:Purge NotResource: arn:aws:sqs:::queue/jobs";
    grant(&mut sweep, ALL_BUT, QUEUE, all_but_jobs);
    grant(
        &mut sweep,
        "denies_access_to",
        "arn:aws:sqs:::queue/*",
        "sqs:SendMessage, s3:Put",
    );
    let mut strict = resource("iam", "role", "strict");
    let nothing_but_logs = "* NotResource: arn:aws:sqs:::queue/logs";
    grant(
        &mut strict,
        "denies_access_to_all_except",
        "arn:aws:sqs:::queue/logs",
        nothing_but_logs,
    );
    let mut group = resource("iam", "group", "admins");
    grant(&mut group, "grants_access_to", "*", "*");
    let mut ann = resource("iam", "user", "ann");
    link(&mut ann, "member_of", "arn:aws:iam:::group/admins");
    let boundary =
        json!({"PermissionsBoundary": {"PermissionsBoundaryArn": "arn:aws:iam:::policy/limit"}});
    let ann = with(ann, boundary, &[]);
    let mut own = resource("iam", "role", "AWSServiceRoleForX");
    own.arn = Some("arn:aws:iam:::role/aws-service-role/x/AWSServiceRoleForX".into());
    grant(&mut own, "grants_access_to", "*", "sqs:List*");
    let mut free = resource("iam", "policy", "free");
    grant(&mut free, "grants_access_to", QUEUE, "sqs:DeleteQueue");
    let statement = json!([{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage"}]);
    let jobs = with(
        resource("sqs", "queue", "jobs"),
        json!({"Policy": {"Statement": statement}, "Other": {"Statement": [{"Effect": "Allow"}]}}),
        &[],
    );
    let logs = resource("sqs", "queue", "logs");
    vec![
        service, task, app, send, start, sweep, strict, group, ann, own, free, jobs, logs,
    ]
}

pub(super) fn protected(service: &str, kind: &str, name: &str, groups: &[&str]) -> RawResource {
    let mut all = resource(service, kind, name);
    for group in groups {
        link(
            &mut all,
            "protected_by",
            &format!("arn:aws:ec2:::security-group/{group}"),
        );
    }
    all
}

pub(super) fn interface(name: &str, group: &str, description: &str) -> RawResource {
    let mut all = protected("ec2", "network-interface", name, &[group]);
    let answer = json!({ "description": description });
    all.config
        .insert("DescribeNetworkInterfaces".into(), answer);
    all
}

pub(super) fn allow(name: &str, to: &str, actions: &str) -> RawResource {
    let mut role = resource("iam", "role", name);
    grant(&mut role, "grants_access_to", to, actions);
    role
}

pub(super) const WILD: &str = "Allowed by policies with a wildcard or an exception:";

pub(super) const GONE: &str = "Attached to or used by only things that are not in this copy. AWS may have \
     deleted those, or cloudlore did not collect them:";

pub(super) const MAYBE: &str = "Only policies with a wildcard or an exception cover these, so they may be in use. \
     `cloudlore used-by NAME` shows the policies:";

/// A security group with a rule for port 5432 from `from`.
pub(super) fn group_from(id: &str, name: &str, from: &[&str]) -> RawResource {
    let mut group = resource("ec2", "security-group", name);
    group.arn = Some(format!("arn:aws:ec2:r:1:security-group/{id}"));
    let from: Vec<_> = from
        .iter()
        .map(|id| json!({"groupId": id, "userId": "1"}))
        .collect();
    let rule = json!({"ipProtocol": "tcp", "fromPort": "5432", "toPort": "5432", "groups": from});
    let answer = json!({"groupId": id, "ownerId": "1", "ipPermissions": [rule]});
    group.config.insert("DescribeSecurityGroups".into(), answer);
    group
}

pub(super) const FUNCTION_VERSIONS: &str = "Published versions of a function are not read. They can have a \
     role of their own.";

/// The form of the contract between a sync and the answers.
pub(super) fn hides_use() -> String {
    json!([
        { "types": ["iam/role", "ec2/security-group"], "reason": FUNCTION_VERSIONS },
        { "types": ["kms/key"], "reason": "Snapshots are not read." },
    ])
    .to_string()
}

pub(super) const PATH: &str = "ssm:GetParametersByPath";

pub(super) fn parameter(name: &str) -> RawResource {
    let mut one = resource("ssm", "parameter", &format!("/{name}"));
    one.arn = Some(format!("arn:aws:ssm:r:1:parameter/{name}"));
    one
}
