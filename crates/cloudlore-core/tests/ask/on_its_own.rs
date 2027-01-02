//! What runs or is needed although no link leads to it.

use cloudlore_core::{RawResource, Status};
use serde_json::{Value, json};

use crate::common::{Copy, link, resource};
use crate::helpers::{open, section, show, sql, used_by};

const NONE: &str = "Nothing in this copy uses these:";
const EVENTS: &str = "Events or a schedule start these, so do not call them unused:";
const RUNNING: &str = "These are running, or scaling can start them, so do not call them unused:";
const ADDRESS: &str = "Nothing here says who uses these, but programs connect to them by address, so do not \
     call them unused:";
const QUEUE: &str = "arn:aws:sqs:::queue/jobs";

fn with_config(mut resource: RawResource, config: &Value) -> RawResource {
    resource.config = config.as_object().unwrap().clone();
    resource
}

/// A function with these event source mappings, each with its source and its state.
fn function(name: &str, mappings: &[(&str, &str)]) -> RawResource {
    let list: Vec<Value> = mappings
        .iter()
        .map(|(from, state)| json!({"EventSourceArn": from, "State": state}))
        .collect();
    let config = json!({"ListFunctions": {"FunctionName": name}, "ListEventSourceMappings": list});
    let mut one = with_config(resource("lambda", "function", name), &config);
    for (from, _) in mappings {
        link(&mut one, "reads_from", from);
    }
    one
}

/// Every answer, and the page of it.
fn answers(copy: &Copy, kind: &str, name: &str) -> [String; 3] {
    let id = format!("{kind}/{name}");
    let page = format!("aws/000000000000/us-east-1/{id}/summary.md");
    [used_by(copy, &id), show(copy, &id), copy.read(&page)]
}

fn view(copy: &Copy, name: &str) -> String {
    let query = format!("SELECT maybe_used_by FROM unused WHERE name = '{name}'");
    let text = sql(copy, &query).unwrap();
    text.lines().nth(1).unwrap().to_owned()
}

/// Lambda fetches the messages itself, so no link leads to the function.
#[test]
fn a_function_that_reads_from_a_queue_is_not_called_unused() {
    let gone = "arn:aws:kinesis:::stream/gone";
    let table = "arn:aws:dynamodb:::table/orders";
    let called = function("called", &[(QUEUE, "Enabled")]);
    let mut rule = resource("events", "rule", "nightly");
    link(&mut rule, "invokes", "arn:aws:lambda:::function/called");
    let mut own_kafka = function("kafka", &[]);
    own_kafka.config["ListEventSourceMappings"] = json!([{"State": "Enabled",
        "SelfManagedEventSource": {"Endpoints": {"KAFKA_BOOTSTRAP_SERVERS": ["k1.example.com:9092"]}}}]);
    let all = vec![
        resource("sqs", "queue", "jobs"),
        function("worker", &[(QUEUE, "Enabled")]),
        // Nobody knows its state.
        function("new", &[(QUEUE, "Creating"), (gone, "Updating")]),
        // The mapping names the stream inside the table.
        {
            let mut copies = function("copies", &[(&format!("{table}/stream/2027"), "Enabled")]);
            copies.links[0].to_ref = table.to_owned();
            copies
        },
        resource("dynamodb", "table", "orders"),
        function("half", &[(gone, "Disabled"), (QUEUE, "Enabled")]),
        function("off", &[(QUEUE, "Disabled"), (gone, "Disabled")]),
        function("idle", &[]),
        own_kafka,
        called,
        rule,
    ];
    let copy = Copy::write("alone-functions", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(
        section(&text, EVENTS),
        [
            "- lambda/function: copies (from dynamodb/table/orders), half (from sqs/queue/jobs), kafka (from Kafka at k1.example.com:9092), \
             new (from sqs/queue/jobs and arn:aws:kinesis:::stream/gone), worker (from sqs/queue/jobs)"
        ],
        "{text}"
    );
    let none = section(&text, NONE);
    assert!(
        none.contains(&"- lambda/function: idle, off".to_owned()),
        "{text}"
    );
    for name in ["worker", "half"] {
        for text in answers(&copy, "lambda/function", name) {
            let doubt = "othing found, but what arrives in ";
            let (_, source) = text.split_once(doubt).unwrap_or_else(|| panic!("{text}"));
            let source = source.lines().next().unwrap();
            assert!(
                source.contains("queue/jobs") && source.contains(" starts it"),
                "{text}"
            );
        }
        assert_eq!(view(&copy, name), "`what arrives in sqs/queue/jobs`");
    }
    for name in ["off", "idle"] {
        for text in answers(&copy, "lambda/function", name) {
            assert!(!text.contains("what arrives"), "{text}");
        }
        assert_eq!(view(&copy, name), "null");
    }
    // Something else calls it too. That does not hide the queue.
    let text = used_by(&copy, "called");
    assert_eq!(
        section(&text, "Used by:"),
        ["- invokes: events/rule/nightly"]
    );
    let line = "\nBesides, what arrives in sqs/queue/jobs starts it.\n";
    assert!(text.contains(line), "{text}");
    assert!(show(&copy, "function/called").contains(line));
}

#[test]
fn a_function_with_an_address_of_its_own_is_not_called_unused() {
    let url = json!({"FunctionUrlConfigs": [{"FunctionUrl": "https://x.lambda-url.r.on.aws/"}]});
    let mut site = function("site", &[]);
    site.config
        .insert("ListFunctionUrlConfigs".into(), url.clone());
    let mut both = function("both", &[(QUEUE, "Enabled")]);
    both.config.insert("ListFunctionUrlConfigs".into(), url);
    let mut without = function("without", &[]);
    let empty = json!({"FunctionUrlConfigs": []});
    without
        .config
        .insert("ListFunctionUrlConfigs".into(), empty);
    let copy = Copy::write("alone-url", vec![site, both, without], Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(section(&text, ADDRESS), ["- lambda/function: site"]);
    assert_eq!(section(&text, NONE), ["- lambda/function: without"]);
    for text in answers(&copy, "lambda/function", "site") {
        assert!(
            text.contains("othing found, but programs may know its address"),
            "{text}"
        );
    }
    assert_eq!(view(&copy, "site"), "`programs that know its address`");
    let text = used_by(&copy, "both");
    assert!(
        text.contains(QUEUE) && text.contains("programs may know its address"),
        "{text}"
    );
}

/// EC2 writes numbers as text, and ECS does not.
#[test]
fn what_runs_is_not_called_unused() {
    let service = |name: &str, count: i64| {
        let config = json!({"DescribeServices": {"desiredCount": count}});
        with_config(resource("ecs", "service", name), &config)
    };
    let cluster = |name: &str, key: &str| {
        with_config(
            resource("ecs", "cluster", name),
            &json!({"DescribeClusters": {key: 2}}),
        )
    };
    let group = |name: &str, wanted: &str, more: Value| {
        let mut config =
            json!({"DescribeAutoScalingGroups": {"DesiredCapacity": wanted, "MaxSize": "3"}});
        config
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        with_config(resource("autoscaling", "group", name), &config)
    };
    let server = |name: &str, state: &str| {
        let config = json!({"DescribeInstances": {"instanceState": {"name": state}}});
        with_config(resource("ec2", "instance", name), &config)
    };
    let mut target = resource(
        "application-autoscaling",
        "scalable-target",
        "service/sleeps",
    );
    link(&mut target, "scales", "arn:aws:ecs:::service/sleeps");
    let all = vec![
        service("web", 3),
        service("stopped", 0),
        service("sleeps", 0),
        target,
        cluster("batch", "runningTasksCount"),
        cluster("starting", "pendingTasksCount"),
        cluster("servers", "registeredContainerInstancesCount"),
        cluster("empty", "statistics"),
        group("fleet", "2", json!({})),
        group(
            "night",
            "0",
            json!({"DescribeScheduledActions": [{"MaxSize": "1"}]}),
        ),
        group(
            "old",
            "0",
            json!({"DescribePolicies": [], "DescribeScheduledActions": []}),
        ),
        server("i-1", "running"),
        server("i-2", "stopped"),
    ];
    let copy = Copy::write("alone-running", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(
        section(&text, RUNNING),
        [
            "- autoscaling/group: fleet, night",
            "- ec2/instance: i-1",
            "- ecs/cluster: batch, servers, starting",
            "- ecs/service: sleeps, web",
        ],
        "{text}"
    );
    assert_eq!(
        section(&text, NONE),
        [
            "- autoscaling/group: old",
            "- ec2/instance: i-2",
            "- ecs/cluster: empty",
            "- ecs/service: stopped",
        ]
    );
    for text in answers(&copy, "ecs/service", "web") {
        assert!(text.contains(" it is running"), "{text}");
    }
    for text in answers(&copy, "autoscaling/group", "night") {
        assert!(
            text.contains("othing found, but scaling can start it"),
            "{text}"
        );
    }
    for text in answers(&copy, "ecs/service", "sleeps") {
        assert!(text.contains("scaling can start it"), "{text}");
    }
    for text in answers(&copy, "ecs/service", "stopped") {
        assert!(
            !text.contains("it is running") && !text.contains("scaling can"),
            "{text}"
        );
    }
    assert_eq!(view(&copy, "web"), "`unknown, because it is running`");
    assert_eq!(
        view(&copy, "sleeps"),
        "`unknown, because scaling can start it`"
    );
}

/// Nobody can keep the cluster without them, or use them without the cluster.
#[test]
fn parts_of_a_cluster_are_not_listed_on_their_own() {
    let mut all = vec![resource("eks", "cluster", "prod")];
    for (kind, how) in [
        ("node-group", "member_of"),
        ("fargate-profile", "member_of"),
        ("addon", "runs_on"),
        ("pod-identity", "runs_on"),
    ] {
        let mut part = resource("eks", kind, &format!("a-{kind}"));
        link(&mut part, how, "arn:aws:eks:::cluster/prod");
        all.push(part);
    }
    let copy = Copy::write("alone-eks", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert!(!text.contains("a-"), "{text}");
    assert!(text.contains("- eks/cluster: prod\n"), "{text}");
    assert!(
        sql(&copy, "SELECT name FROM unused")
            .unwrap()
            .contains("\nprod\n1 row")
    );
    for text in answers(&copy, "eks/node-group", "a-node-group") {
        assert!(text.contains(" it is a part of its cluster"), "{text}");
    }
}

#[test]
fn a_stack_is_not_called_unused() {
    let mut root = resource("cloudformation", "stack", "root");
    link(
        &mut root,
        "contains",
        "arn:aws:cloudformation:::stack/inner",
    );
    let all = vec![root, resource("cloudformation", "stack", "inner")];
    let copy = Copy::write("alone-stack", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert!(!text.contains(NONE), "{text}");
    let title = "Nothing uses a stack, but deleting one also deletes what it made, so do not call these \
         unused:";
    assert_eq!(
        section(&text, title),
        ["- cloudformation/stack: inner, root"]
    );
    let doubt = "deleting it also deletes what it made";
    for text in answers(&copy, "cloudformation/stack", "root") {
        assert!(
            text.contains(&format!("othing found, but {doubt}")),
            "{text}"
        );
    }
    assert_eq!(view(&copy, "inner"), format!("`unknown, because {doubt}`"));
}

/// AWS makes this one in every region, and nobody can delete it.
#[test]
fn the_default_event_bus_is_not_listed() {
    let bus = |name| resource("events", "event-bus", name);
    let copy = Copy::write("alone-bus", vec![bus("default"), bus("old")], Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(section(&text, NONE), ["- events/event-bus: old"]);
}

/// Whoever reads only this answer has to know it too.
#[test]
fn every_answer_says_that_use_from_outside_is_not_known() {
    let outside = "Use from outside this copy is not known";
    let mut reader = resource("lambda", "function", "reader");
    link(&mut reader, "reads_from", "arn:aws:sqs:::queue/read");
    let all = vec![
        reader,
        resource("sqs", "queue", "read"),
        resource("sqs", "queue", "free"),
        // Nobody asks whether someone uses a listener rule.
        resource("elbv2", "listener-rule", "r"),
    ];
    let copy = Copy::write("alone-outside", all, Status::Ok);
    assert!(open(&copy).unused(None).unwrap().contains(outside));
    for (name, is_said) in [
        ("queue/free", true),
        ("queue/read", false),
        ("rule/r", false),
    ] {
        assert_eq!(used_by(&copy, name).contains(outside), is_said, "{name}");
        assert_eq!(show(&copy, name).contains(outside), is_said, "{name}");
    }
    let view = |query| sql(&copy, query).unwrap().contains(outside);
    assert!(view("SELECT name FROM unused"));
    assert!(view("SELECT id FROM not_used"));
    assert!(!view("SELECT name FROM resources"));
}

/// A server that somebody deleted leaves both behind, and each names the other.
#[test]
fn a_role_and_its_instance_profile_do_not_hide_each_other() {
    // AWS answers with the role and its trust policy in each profile, and the other way round.
    let trust = json!({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "ec2.amazonaws.com"}}]});
    let in_profile = json!({"Roles": {"AssumeRolePolicyDocument": trust}});
    let of_role = json!({"GetAccountAuthorizationDetails": {
        "AssumeRolePolicyDocument": trust, "InstanceProfileList": in_profile}});
    let of_profile = json!({"ListInstanceProfiles": in_profile});
    let pair = |name: &str| {
        let mut role = with_config(resource("iam", "role", name), &of_role);
        link(
            &mut role,
            "mentions",
            &format!("arn:aws:iam:::instance-profile/{name}"),
        );
        let mut profile = with_config(resource("iam", "instance-profile", name), &of_profile);
        link(
            &mut profile,
            "assumes_role",
            &format!("arn:aws:iam:::role/{name}"),
        );
        [role, profile]
    };
    let mut server = resource("ec2", "instance", "web");
    link(
        &mut server,
        "assumes_role",
        "arn:aws:iam:::instance-profile/used",
    );
    // A trust policy can name what may take on the role.
    let mut caller = resource("lambda", "function", "f");
    link(&mut caller, "assumes_role", "arn:aws:iam:::role/for-f");
    let mut for_f = resource("iam", "role", "for-f");
    link(&mut for_f, "mentions", "arn:aws:lambda:::function/f");
    let mut all = vec![server, caller, for_f];
    all.extend(pair("old"));
    all.extend(pair("used"));
    let copy = Copy::write("alone-profile", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(
        section(&text, NONE),
        [
            "- ec2/instance: web",
            "- iam/instance-profile: old",
            "- iam/role: old (no use recorded)",
            "- lambda/function: f",
        ]
    );
    for name in ["role/old", "instance-profile/old"] {
        assert!(
            used_by(&copy, name).contains("None of these is a use."),
            "{name}"
        );
    }
    // The trust policy is about the role, and stands there once.
    let trusted = |name| used_by(&copy, name).matches("also give access").count();
    assert_eq!(trusted("role/old"), 1);
    assert_eq!(trusted("instance-profile/old"), 0);
    for name in ["role/used", "instance-profile/used"] {
        let text = used_by(&copy, name);
        assert!(!text.contains("None of these is a use."), "{text}");
        assert!(text.contains("ec2/instance/web"), "{text}");
    }
}
