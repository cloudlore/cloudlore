//! What is part of something is not a use of it.

use cloudlore_core::{RawResource, Status};

use crate::common::{Copy, link, resource};
use crate::helpers::{GONE, open, section, sql, used_by};

#[test]
fn what_something_is_attached_to_needs_it() {
    let mut disk = resource("ec2", "volume", "disk");
    link(&mut disk, "attached_to", "arn:aws:ec2:::instance/server");
    link(&mut disk, "encrypted_by", "arn:aws:kms:::key/k");
    let mut other = resource("ec2", "volume", "other");
    link(&mut other, "attached_to", "arn:aws:ec2:::instance/server");
    let mut certificate = resource("acm", "certificate", "www");
    link(
        &mut certificate,
        "used_by",
        "arn:aws:elasticloadbalancing:::x",
    );
    let all = vec![
        disk,
        other,
        certificate,
        resource("ec2", "instance", "server"),
        resource("kms", "key", "k"),
    ];
    let copy = Copy::write("ask-attached", all, Status::Ok);
    let text = used_by(&copy, "disk");
    assert_eq!(
        section(&text, "Used by:"),
        ["- attached_to: ec2/instance/server"]
    );
    // The other disk of the same server does not need this one.
    assert!(!text.contains("volume/other"), "{text}");
    let text = used_by(&copy, "key/k");
    let through = section(&text, "Used by, through those:");
    assert_eq!(
        through,
        ["- ec2/volume/disk attached_to: ec2/instance/server"]
    );
    let text = used_by(&copy, "www");
    let outside = "- used_by: arn:aws:elasticloadbalancing:::x (not in this copy)";
    assert_eq!(section(&text, "Used by:"), [outside]);
    // cloudlore may only not collect it, so nobody may say that this is no use.
    assert!(!text.contains("None of these"), "{text}");
    let text = open(&copy).unused(Some("certificate")).unwrap();
    assert!(
        text.starts_with(&format!(
            "{GONE}\n- acm/certificate/www: arn:aws:elasticloadbalancing:::x\n"
        )),
        "{text}"
    );
    let text = open(&copy).unused(Some("volume")).unwrap();
    assert!(
        text.starts_with(
            "Nothing. Each is used by or attached to something, or is not there to be used"
        ),
        "{text}"
    );
}

#[test]
fn the_own_nodes_of_a_database_are_not_a_use() {
    let mut node = resource("elasticache", "cluster", "c-1");
    link(
        &mut node,
        "member_of",
        "arn:aws:elasticache:::replication-group/c",
    );
    let all = vec![node, resource("elasticache", "replication-group", "c")];
    let copy = Copy::write("ask-own-nodes", all, Status::Ok);
    let text = open(&copy).unused(Some("replication-group")).unwrap();
    assert!(
        text.contains("programs connect to them by address"),
        "{text}"
    );
    assert!(!text.contains("Nothing. Each"), "{text}");
}

fn to(from: RawResource, kind: &str, to: &str) -> RawResource {
    let mut from = from;
    link(&mut from, kind, to);
    from
}

/// An idle network with all that belongs to it, and two networks that something runs in.
fn networks() -> Vec<RawResource> {
    let vpc = "arn:aws:ec2:::vpc/idle";
    let busy = "arn:aws:ec2:::vpc/busy";
    let data = "arn:aws:ec2:::vpc/data";
    let empty = "arn:aws:ec2:::subnet/empty";
    let main = |vpc: &str, name: &str| to(resource("ec2", "route-table", name), "attached_to", vpc);
    let mut group_a = to(resource("ec2", "security-group", "a"), "in_network", vpc);
    link(
        &mut group_a,
        "allows_from",
        "arn:aws:ec2:::security-group/b",
    );
    vec![
        resource("ec2", "vpc", "idle"),
        main(vpc, "main-idle"),
        to(resource("ec2", "network-acl", "acl"), "in_network", vpc),
        to(
            resource("ec2", "internet-gateway", "igw"),
            "attached_to",
            vpc,
        ),
        group_a,
        to(resource("ec2", "security-group", "b"), "in_network", vpc),
        to(resource("ec2", "subnet", "empty"), "in_network", vpc),
        to(resource("ec2", "network-acl", "acl2"), "attached_to", empty),
        to(resource("ec2", "route-table", "rt"), "attached_to", empty),
        // A server in a subnet uses the network too, though only the subnet has the link.
        resource("ec2", "vpc", "busy"),
        main(busy, "main-busy"),
        to(resource("ec2", "subnet", "full"), "in_network", busy),
        to(
            resource("ec2", "instance", "web"),
            "in_network",
            "arn:aws:ec2:::subnet/full",
        ),
        // A database names a group of subnets.
        resource("ec2", "vpc", "data"),
        to(resource("ec2", "subnet", "data"), "in_network", data),
        to(
            resource("rds", "subnet-group", "g"),
            "in_network",
            "arn:aws:ec2:::subnet/data",
        ),
        to(
            resource("rds", "db-instance", "db"),
            "in_network",
            "arn:aws:rds:::subnet-group/g",
        ),
    ]
}

/// Things that only their own parts are linked to, and a gateway that traffic goes through.
fn wholes_with_parts() -> Vec<RawResource> {
    let gate = |name: &str| format!("arn:aws:ec2:::nat-gateway/{name}");
    vec![
        resource("elbv2", "load-balancer", "idle"),
        to(
            resource("elbv2", "listener", "l"),
            "attached_to",
            "arn:aws:elbv2:::load-balancer/idle",
        ),
        resource("apigateway", "rest-api", "idle"),
        to(
            resource("apigateway", "stage", "prod"),
            "member_of",
            "arn:aws:apigateway:::rest-api/idle",
        ),
        resource("eks", "cluster", "idle"),
        to(
            resource("eks", "addon", "dns"),
            "runs_on",
            "arn:aws:eks:::cluster/idle",
        ),
        // Two ways out that cost money by the hour. Traffic only goes through one.
        resource("ec2", "nat-gateway", "waste"),
        to(
            resource("ec2", "address", "ip-1"),
            "attached_to",
            gate("waste").as_str(),
        ),
        to(
            resource("ec2", "network-interface", "eni-1"),
            "attached_to",
            gate("waste").as_str(),
        ),
        resource("ec2", "nat-gateway", "way"),
        to(
            resource("ec2", "address", "ip-2"),
            "attached_to",
            gate("way").as_str(),
        ),
        to(
            resource("ec2", "route-table", "private"),
            "routes_to",
            gate("way").as_str(),
        ),
        resource("ec2", "vpc-endpoint", "door"),
        to(
            resource("ec2", "network-interface", "eni-2"),
            "attached_to",
            "arn:aws:ec2:::vpc-endpoint/door",
        ),
    ]
}

#[test]
fn own_parts_are_not_a_use() {
    let mut all = networks();
    all.extend(wholes_with_parts());
    let copy = Copy::write("ask-own-parts", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    let free = section(&text, "Nothing in this copy uses these:");
    for line in [
        "- ec2/nat-gateway: waste",
        "- ec2/subnet: empty",
        "- ec2/vpc: idle",
    ] {
        assert!(free.contains(&line.to_owned()), "{line}: {text}");
    }
    for line in [
        "- ec2/vpc-endpoint: door",
        "- elbv2/load-balancer: idle",
        "- apigateway/rest-api: idle",
        "- apigateway/stage: prod",
        "- eks/cluster: idle",
    ] {
        assert!(!free.contains(&line.to_owned()), "{line}: {text}");
        assert!(text.contains(&format!("{line}\n")), "{line}: {text}");
    }
    let view = "SELECT group_concat(name) FROM (SELECT name FROM unused
        WHERE type IN ('vpc', 'subnet') ORDER BY name)";
    assert!(sql(&copy, view).unwrap().contains("\n`empty,idle`\n"));
    let text = used_by(&copy, "load-balancer/idle");
    assert!(
        text.contains("- attached_to (its own part): elbv2/listener/l\n"),
        "{text}"
    );
}

/// A mount target says where a file system can be reached, and not that anybody does.
#[test]
fn a_file_system_is_used_through_its_parts() {
    let files = |name: &str| resource("efs", "file-system", name);
    let to_files = |name: &str| format!("arn:aws:efs:::file-system/{name}");
    let mut all = vec![files("free"), files("mounted")];
    for name in ["free", "mounted"] {
        let mut target = resource("efs", "mount-target", &format!("target-{name}"));
        link(&mut target, "attached_to", &to_files(name));
        link(
            &mut target,
            "protected_by",
            "arn:aws:ec2:::security-group/nfs",
        );
        let mut card = resource("ec2", "network-interface", &format!("card-{name}"));
        let to = format!("arn:aws:efs:::mount-target/target-{name}");
        link(&mut card, "attached_to", &to);
        let mut folder = resource("efs", "access-point", &format!("folder-{name}"));
        link(&mut folder, "member_of", &to_files(name));
        all.extend([target, card, folder]);
    }
    let mut task = resource("ecs", "task-definition", "web");
    link(
        &mut task,
        "mounts",
        "arn:aws:efs:::access-point/folder-mounted",
    );
    all.extend([task, resource("ec2", "security-group", "nfs")]);
    let copy = Copy::write("ask-files", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    // A server can mount one by its address, and cloudlore does not see that.
    let by_address = "Nothing here says who uses these, but programs connect to them by address, so do not \
         call them unused:";
    assert_eq!(
        section(&text, by_address),
        ["- efs/access-point: folder-free", "- efs/file-system: free"]
    );
    for other in ["target-", "card-", "nfs", "file-system: mounted"] {
        assert!(!text.contains(other), "{other}: {text}");
    }
    let text = used_by(&copy, "file-system/mounted");
    assert!(text.contains("ecs/task-definition/web"), "{text}");
    assert!(text.contains("(its own part)"), "{text}");
}

#[test]
fn a_user_pool_is_not_used_by_its_own_apps() {
    let mut client = resource("cognito-idp", "user-pool-client", "app");
    let mut google = resource("cognito-idp", "identity-provider", "Google");
    for part in [&mut client, &mut google] {
        link(part, "member_of", "arn:aws:cognito-idp:::user-pool/people");
    }
    let mut pool = resource("cognito-idp", "user-pool", "people");
    link(&mut pool, "filtered_by", "arn:aws:wafv2:::web-acl/front");
    let all = vec![
        client,
        google,
        pool,
        resource("wafv2", "web-acl", "front"),
        resource("wafv2", "web-acl", "old"),
    ];
    let copy = Copy::write("ask-pool", all, Status::Ok);
    let view = sql(
        &copy,
        "SELECT type, name, maybe_used_by FROM unused ORDER BY 1, 2",
    )
    .unwrap();
    let rows = "\nuser-pool | people | `programs that know its address`\n\
        user-pool-client | app | `programs that know its address`\nweb-acl | old | null\n";
    assert!(view.contains(rows), "{view}");
}
