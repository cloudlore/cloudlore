//! Who may connect to something, as its security groups and addresses say.

use cloudlore_core::{RawResource, Status};
use serde_json::json;

use crate::common::{Copy, link, resource};
use crate::helpers::{group_from, interface, protected, section, show, used_by};

const MAY_CONNECT: &str = "Its security groups let these connect (only who may, not who does):";

/// The ID of a group is its name here. EC2 writes numbers as text, and an empty list as "".
fn group(name: &str, rules: &serde_json::Value) -> RawResource {
    let mut group = resource("ec2", "security-group", name);
    let answer = json!({ "groupId": name, "ownerId": "1", "ipPermissions": rules });
    group.config.insert("DescribeSecurityGroups".into(), answer);
    group
}

fn rule(
    protocol: &str,
    ports: Option<(&str, &str)>,
    from: &serde_json::Value,
) -> serde_json::Value {
    let mut rule = json!({ "ipProtocol": protocol, "groups": "", "ipRanges": "", "ipv6Ranges": "",
        "prefixListIds": "" });
    if let Some((first, last)) = ports {
        rule["fromPort"] = json!(first);
        rule["toPort"] = json!(last);
    }
    for (key, value) in from.as_object().unwrap() {
        rule[key] = value.clone();
    }
    rule
}

#[test]
fn used_by_says_who_may_connect() {
    let from = |id: &str| json!({ "groupId": id, "userId": "1" });
    let sql = Some(("5432", "5432"));
    let groups = json!({ "groups": [from("app"), from("ends"), from("db"), from("empty"),
        { "groupId": "sg-far", "userId": "2" }, from("sg-gone")] });
    let open_to_all = json!({
        "ipRanges": [{ "cidrIp": "0.0.0.0/0" }, { "cidrIp": "10.0.0.0/16", "description": "x" }],
        "ipv6Ranges": [{ "cidrIpv6": "::/0" }],
        "prefixListIds": [{ "prefixListId": "pl-1" }],
    });
    let mut on_server = interface("eni-server", "app", "");
    link(
        &mut on_server,
        "attached_to",
        "arn:aws:ec2:::instance/server",
    );
    let copy = Copy::write(
        "ask-connect",
        vec![
            protected("rds", "db-instance", "orders", &["db", "db2", "sg-unknown"]),
            group("db", &json!([rule("tcp", sql, &groups)])),
            group(
                "db2",
                &json!([
                    rule("-1", None, &json!({ "groups": [from("app")] })),
                    rule("udp", Some(("1", "20")), &open_to_all),
                    rule(
                        "icmp",
                        Some(("-1", "-1")),
                        &json!({ "ipRanges": { "cidrIp": "10.0.0.0/8" } })
                    ),
                ]),
            ),
            group("app", &json!("")),
            group("ends", &json!("")),
            group("empty", &json!("")),
            protected("ecs", "service", "web", &["app"]),
            protected("lambda", "function", "f", &["app"]),
            resource("ec2", "instance", "server"),
            on_server,
            interface("eni-1", "app", "ELB something"),
            interface("eni-2", "ends", "VPC Endpoint Interface vpce-1"),
            interface("eni-3", "db", "RDSNetworkInterface"),
        ],
        Status::Ok,
    );
    let text = used_by(&copy, "db-instance/orders");
    let app = "ec2/instance/server, ecs/service/web, lambda/function/f, 1 network interface \
        that may belong to one of these";
    assert_eq!(
        section(&text, MAY_CONNECT),
        [
            "- UNKNOWN, because the group is not in this copy: \
             arn:aws:ec2:::security-group/sg-unknown"
                .into(),
            format!("- tcp 5432 from ec2/security-group/app: {app}"),
            "- tcp 5432 from ec2/security-group/ends: ec2/network-interface/eni-2 \
             (`VPC Endpoint Interface vpce-1`)"
                .into(),
            "- tcp 5432 from ec2/security-group/db: itself, ec2/network-interface/eni-3 \
             (RDSNetworkInterface)"
                .into(),
            "- tcp 5432 from ec2/security-group/empty: nothing in this copy has this group".into(),
            "- tcp 5432 from security group sg-far of account 2: not in this copy".into(),
            "- tcp 5432 from security group sg-gone: not in this copy".into(),
            format!("- all protocols and ports from ec2/security-group/app: {app}"),
            "- udp 1-20 from addresses: any IPv4 address (0.0.0.0/0), 10.0.0.0/16, any IPv6 \
             address (::/0)"
                .into(),
            "- udp 1-20 from prefix list pl-1: addresses not read".into(),
            "- icmp from addresses: 10.0.0.0/8".into(),
        ],
        "{text}"
    );
    assert!(
        text.contains("Not considered: routes, network ACLs, "),
        "{text}"
    );
    let hint = "Used by: nothing links to it, but others may connect over the network";
    assert!(text.contains(&format!("{hint}, see below\n")), "{text}");
    let text = show(&copy, "db-instance/orders");
    assert!(text.contains(&format!("{hint}, ask `used-by`\n")), "{text}");
    // Nothing can connect to a function, whatever its group says.
    assert!(!used_by(&copy, "function/f").contains("security groups let"));
}

#[test]
fn groups_that_let_nobody_in_or_were_not_read_say_so() {
    let own = json!([rule(
        "tcp",
        Some(("0", "65535")),
        &json!({ "groups": { "groupId": "own" } })
    )]);
    let odd = json!([
        "x",
        rule(
            "50",
            None,
            &json!({ "ipRanges": [{ "cidrIp": "a\nb" }, 5] })
        ),
        rule("tcp", None, &json!({ "groups": [{}] })),
    ]);
    let server = protected("ec2", "instance", "server", &["closed"]);
    let mut second = interface("eni-9", "wide", "");
    link(&mut second, "attached_to", "arn:aws:ec2:::instance/server");
    let everyone = json!({ "ipRanges": [{ "cidrIp": "0.0.0.0/0" }] });
    let copy = Copy::write(
        "ask-closed",
        vec![
            protected("rds", "db-instance", "closed", &["closed"]),
            protected("rds", "db-instance", "alone", &["own"]),
            protected("rds", "db-instance", "odd", &["odd"]),
            protected("rds", "db-instance", "unread", &["unread"]),
            group("closed", &json!("")),
            group("own", &own),
            group("odd", &odd),
            group("wide", &json!([rule("tcp", Some(("22", "22")), &everyone)])),
            resource("ec2", "security-group", "unread"),
            resource("rds", "db-instance", "none"),
            server,
            second,
        ],
        Status::Ok,
    );
    let nobody = "Its security groups let nobody connect.\n";
    assert!(used_by(&copy, "db-instance/closed").contains(nobody));
    assert!(used_by(&copy, "db-instance/none").contains("network is UNKNOWN"));
    let text = used_by(&copy, "db-instance/alone");
    let itself = "- tcp, all ports from ec2/security-group/own: itself";
    assert_eq!(section(&text, MAY_CONNECT), [itself]);
    assert!(text.contains("Used by: nothing found\n"), "{text}");
    let text = used_by(&copy, "db-instance/unread");
    assert_eq!(
        section(&text, MAY_CONNECT),
        ["- UNKNOWN, because the rules of the group were not read: ec2/security-group/unread"]
    );
    assert!(text.contains("Used by: nothing links to it, but others may connect"));
    // What it does not understand is shown as it is.
    let found = section(&used_by(&copy, "db-instance/odd"), MAY_CONNECT);
    assert_eq!(
        found,
        [
            "- UNKNOWN, a rule that cloudlore does not understand: `\"x\"`",
            "- protocol 50 from addresses: `a b`, 5",
            "- tcp, ports not known from security group `{}`: not in this copy",
        ]
    );
    // A server can have more than one network interface.
    let text = used_by(&copy, "instance/server");
    let anyone = "- tcp 22 from addresses: any IPv4 address (0.0.0.0/0)";
    assert_eq!(section(&text, MAY_CONNECT), [anyone], "{text}");
}

/// The addresses behind a prefix list are not read, so nobody can say that nothing connects.
#[test]
fn a_prefix_list_can_be_anyone() {
    let list = json!({ "prefixListIds": [{ "prefixListId": "pl-1" }] });
    let copy = Copy::write(
        "ask-prefix-list",
        vec![
            protected("rds", "db-instance", "db", &["g"]),
            group("g", &json!([rule("tcp", Some(("0", "1023")), &list)])),
        ],
        Status::Ok,
    );
    let text = used_by(&copy, "db-instance/db");
    assert_eq!(
        section(&text, MAY_CONNECT),
        ["- tcp 0-1023 from prefix list pl-1: addresses not read"]
    );
    assert!(
        text.contains("nothing links to it, but others may connect"),
        "{text}"
    );
}

#[test]
fn a_group_that_is_not_in_the_copy_can_be_anyone() {
    let far = json!({ "groups": [{ "groupId": "sg-far", "userId": "2" }] });
    let copy = Copy::write(
        "ask-far-group",
        vec![
            protected("rds", "db-instance", "db", &["g"]),
            group("g", &json!([rule("tcp", Some(("5432", "5432")), &far)])),
        ],
        Status::Ok,
    );
    let text = used_by(&copy, "db-instance/db");
    assert!(
        text.contains("nothing links to it, but others may connect"),
        "{text}"
    );
}

#[test]
fn what_normally_has_groups_says_when_there_are_none() {
    let kinds = [
        ("ec2", "instance"),
        ("ec2", "network-interface"),
        ("ecs", "service"),
        ("efs", "mount-target"),
        ("eks", "cluster"),
        ("elasticache", "cluster"),
        ("elasticache", "replication-group"),
        ("elasticache", "serverless-cache"),
        ("rds", "db-instance"),
    ];
    let all = kinds.map(|(service, kind)| resource(service, kind, "x"));
    let mut all = Vec::from(all);
    all.push(resource("sqs", "queue", "x"));
    let copy = Copy::write("ask-no-groups", all, Status::Ok);
    let unknown = "network is UNKNOWN, because this copy has no security groups";
    for (service, kind) in kinds {
        let text = used_by(&copy, &format!("{service}/{kind}/x"));
        assert!(text.contains(unknown), "{service}/{kind}: {text}");
    }
    assert!(!used_by(&copy, "queue/x").contains(unknown));
}

fn in_group(service: &str, kind: &str, name: &str, id: &str, group: &str) -> RawResource {
    let mut one = resource(service, kind, name);
    one.arn = Some(format!("arn:aws:{service}:r:1:{kind}/{id}"));
    let group = format!("arn:aws:ec2:r:1:security-group/{group}");
    link(&mut one, "protected_by", &group);
    one
}

#[test]
fn resources_with_the_same_name_are_all_shown() {
    let all = vec![
        in_group("rds", "db-instance", "main", "main", "sg-db"),
        group_from("sg-db", "db", &["sg-1", "sg-2"]),
        group_from("sg-1", "default", &[]),
        group_from("sg-2", "default", &[]),
        in_group("ec2", "instance", "web", "i-1", "sg-1"),
        in_group("ec2", "instance", "web", "i-2", "sg-1"),
    ];
    let copy = Copy::write("ask-same-names", all, Status::Ok);
    let text = used_by(&copy, "main");
    let both = "ec2/instance/web (i-1), ec2/instance/web (i-2)\n";
    let first = format!("from ec2/security-group/default (sg-1): {both}");
    assert!(text.contains(&first), "{text}");
    let second = "from ec2/security-group/default (sg-2): nothing in this copy has this group\n";
    assert!(text.contains(second), "{text}");
    let text = used_by(&copy, "sg-1");
    assert!(text.contains(&format!("- protected_by: {both}")), "{text}");
    // The label is also a question.
    let text = used_by(&copy, "ec2/instance/web (i-2)");
    assert!(text.starts_with("## ec2/instance/web (i-2)\n"), "{text}");
    assert!(!text.contains("(i-1)"), "{text}");
}

#[test]
fn nothing_connects_to_a_template() {
    let all = vec![
        in_group("rds", "db-instance", "main", "main", "sg-db"),
        group_from("sg-db", "db", &["sg-1"]),
        group_from("sg-1", "app", &["sg-db"]),
        in_group("ec2", "launch-template", "start", "lt-1", "sg-1"),
        in_group("events", "rule", "nightly", "nightly", "sg-1"),
        in_group("eks", "node-group", "nodes", "nodes", "sg-1"),
    ];
    let copy = Copy::write("ask-templates", all, Status::Ok);
    for name in ["launch-template/start", "rule/nightly"] {
        let text = used_by(&copy, name);
        assert!(text.contains("Used by: nothing found\n"), "{text}");
        assert!(!text.contains("connect"), "{text}");
    }
    let text = used_by(&copy, "main");
    assert!(
        text.contains("what ec2/launch-template/start starts"),
        "{text}"
    );
    let text = used_by(&copy, "node-group/nodes");
    assert!(text.contains("network is UNKNOWN"), "{text}");
}

#[test]
fn a_cache_shows_who_may_connect_to_its_nodes() {
    let mut node = in_group("elasticache", "cluster", "c-1", "c-1", "sg-db");
    link(
        &mut node,
        "member_of",
        "arn:aws:elasticache:::replication-group/c",
    );
    let all = vec![
        node,
        resource("elasticache", "replication-group", "c"),
        group_from("sg-db", "db", &["sg-9"]),
    ];
    let copy = Copy::write("ask-cache", all, Status::Ok);
    let text = used_by(&copy, "replication-group/c");
    assert!(
        text.contains("- tcp 5432 from security group sg-9"),
        "{text}"
    );
}

#[test]
fn a_public_cluster_is_not_called_closed() {
    let cluster = |name: &str, access: serde_json::Value| {
        let mut one = in_group("eks", "cluster", name, name, "sg-1");
        let answer = json!({"cluster": {"resourcesVpcConfig": access}});
        one.config.insert("DescribeCluster".into(), answer);
        one
    };
    let open_to = json!({"endpointPublicAccess": true, "publicAccessCidrs": ["0.0.0.0/0"]});
    let all = vec![
        cluster("public", open_to),
        cluster("private", json!({"endpointPublicAccess": false})),
        cluster("unread", json!({})),
        group("sg-1", &json!("")),
    ];
    let copy = Copy::write("ask-public-cluster", all, Status::Ok);
    let text = used_by(&copy, "cluster/public");
    assert!(
        text.contains("public address, which its security groups do not limit"),
        "{text}"
    );
    assert!(text.contains("0.0.0.0/0"), "{text}");
    assert!(!text.contains("Used by: nothing found"), "{text}");
    let text = used_by(&copy, "cluster/private");
    assert!(!text.contains("public address, which"), "{text}");
    let text = used_by(&copy, "cluster/unread");
    assert!(text.contains("public address is UNKNOWN"), "{text}");
}

#[test]
fn no_security_groups_is_not_silence() {
    let all = vec![
        resource("elbv2", "load-balancer", "net"),
        resource("rds", "db-instance", "main"),
        resource("sqs", "queue", "q"),
    ];
    let copy = Copy::write("ask-no-groups-2", all, Status::Ok);
    let text = used_by(&copy, "load-balancer/net");
    assert!(
        text.contains("no security groups, so none limit who may connect"),
        "{text}"
    );
    assert!(!text.contains("Used by: nothing found"), "{text}");
    let text = used_by(&copy, "db-instance/main");
    assert!(text.contains("network is UNKNOWN"), "{text}");
    assert!(used_by(&copy, "queue/q").contains("Used by: nothing found"));
}
