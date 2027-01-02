//! Who has access to something, and what a role may do.

use cloudlore_core::Status;
use serde_json::json;

use crate::common::{Copy, link, resource, with};
use crate::helpers::{QUEUE, WILD, allow, grant, open, policies, section, show, sql, used_by};

#[test]
fn used_by_works_out_who_a_policy_is_about() {
    let copy = Copy::write("ask-policies", policies(), Status::Ok);
    let text = used_by(&copy, "queue/jobs");
    assert_eq!(
        section(&text, "Allowed by policies that name or match it:"),
        [
            "- sqs:DeleteQueue (policy in iam/policy/free): nobody has this policy",
            "- sqs:SendMessage (policy in iam/policy/send): iam/role/app, \
             ecs/task-definition/web (`for the containers`), ecs/service/web (`for the containers`)",
        ]
    );
    assert_eq!(
        section(
            &text,
            "Allowed by policies with a wildcard or an exception:"
        ),
        [
            "- * on `*` (policy in iam/group/admins): iam/group/admins, iam/user/ann",
            "- sqs:Read on `arn:aws:sqs:::queue/${aws:PrincipalTag/x}` (policy in \
             iam/role/start): iam/role/start, ecs/task-definition/web (`for ECS`), \
             ecs/service/web (`for ECS`)",
        ]
    );
    assert_eq!(
        section(&text, "Denied by policies, which wins:"),
        [
            "- `* NotResource: arn:aws:sqs:::queue/logs` (policy in iam/role/strict): iam/role/strict",
            "- sqs:SendMessage, s3:Put on `arn:aws:sqs:::queue/*` (policy in iam/role/sweep): iam/role/sweep",
        ]
    );
    assert!(text.contains("Left out: roles that AWS made"), "{text}");
    assert!(
        text.contains("iam/user/ann by arn:aws:iam:::policy/limit"),
        "{text}"
    );
    // Only the policy that says who may use it.
    assert_eq!(
        text.matches("Settings that also give access").count(),
        1,
        "{text}"
    );
    assert!(
        text.contains("Settings that also give access, Get.Policy: "),
        "{text}"
    );

    let text = used_by(&copy, "queue/logs");
    let wild = section(
        &text,
        "Allowed by policies with a wildcard or an exception:",
    );
    assert!(
        wild.iter()
            .any(|line| line.contains("sqs:Purge NotResource")),
        "{text}"
    );
    let denied = section(&text, "Denied by policies, which wins:");
    assert_eq!(denied.len(), 1, "{text}");
    assert!(
        !text.contains("Allowed by policies that name or match it"),
        "{text}"
    );
}

#[test]
fn show_follows_roles_to_what_they_allow() {
    let copy = Copy::write("ask-show", policies(), Status::Ok);
    let text = show(&copy, "service/web");
    assert_eq!(
        section(&text, "Uses, through those:"),
        [
            "- ecs/task-definition/web assumes_role (`for ECS`): iam/role/start",
            "- ecs/task-definition/web assumes_role (`for the containers`): iam/role/app",
            "- iam/role/app has_policy: iam/policy/send",
        ]
    );
    assert_eq!(
        section(&text, "Its policies allow:"),
        [
            "- ecr:GetImage (policy in iam/role/start, `for ECS`): `*`",
            "- sqs:Read (policy in iam/role/start, `for ECS`): \
             `arn:aws:sqs:::queue/${aws:PrincipalTag/x}`",
            "- sqs:SendMessage (policy in iam/policy/send, `for the containers`): sqs/queue/jobs",
        ]
    );
    let text = show(&copy, "sweep");
    assert_eq!(
        section(&text, "Its policies allow:"),
        [
            "- `sqs:Purge NotResource: arn:aws:sqs:::queue/jobs` (policy in iam/role/sweep): \
             everything except NotResource"
        ]
    );
    assert_eq!(section(&text, "Its policies deny, which wins:").len(), 1);
}

#[test]
fn used_by_goes_on_through_what_it_finds() {
    let mut a = resource("sqs", "queue", "a");
    link(&mut a, "encrypted_by", "arn:aws:kms:::key/k");
    let mut b = resource("lambda", "function", "b");
    link(&mut b, "reads_from", "arn:aws:sqs:::queue/a");
    // A circle must not go on forever.
    link(&mut a, "invokes", "arn:aws:lambda:::function/b");
    let copy = Copy::write(
        "ask-chain",
        vec![a, b, resource("kms", "key", "k")],
        Status::Ok,
    );
    let text = used_by(&copy, "key/k");
    assert_eq!(section(&text, "Used by:"), ["- encrypted_by: sqs/queue/a"]);
    let more = section(&text, "Used by, through those:");
    assert_eq!(more, ["- reads_from sqs/queue/a: lambda/function/b"]);
    assert!(text.contains("Not followed: whose policies"), "{text}");
}

#[test]
fn a_wildcard_that_denies_is_not_a_use() {
    let mut role = resource("iam", "role", "r");
    for (kind, name) in [("grants_access_to", "a"), ("denies_access_to", "b")] {
        link(&mut role, kind, &format!("arn:aws:sqs:::queue/{name}"));
        role.links.last_mut().unwrap().by_wildcard = true;
    }
    let queues = ["a", "b"].map(|name| resource("sqs", "queue", name));
    let mut all = Vec::from(queues);
    all.push(role);
    let copy = Copy::write("ask-wild-deny", all, Status::Ok);
    let text = open(&copy).unused(Some("queue")).unwrap();
    assert!(text.contains("uses these:\n- sqs/queue: b\n"), "{text}");
    assert!(
        text.contains("shows the policies:\n- sqs/queue: a\n"),
        "{text}"
    );
}

/// A certificate for `*.example.com` is one thing, though its name looks like a pattern.
#[test]
fn a_link_to_a_name_with_a_star_is_a_use() {
    let mut site = resource("cloudfront", "distribution", "site");
    link(&mut site, "attached_to", "arn:aws:acm:::certificate/*.x");
    let all = vec![site, resource("acm", "certificate", "*.x")];
    let copy = Copy::write("ask-star", all, Status::Ok);
    let found = sql(&copy, "SELECT is_pattern, to_id = to_ref FROM links").unwrap();
    assert!(found.contains("\n0 | 1\n"), "{found}");
}

/// Some actions do not start with the service in the ARN.
#[test]
fn actions_with_another_prefix_count_or_are_mentioned() {
    let mut victim = resource("iam", "role", "victim");
    victim.arn = Some("arn:aws:iam::1:role/victim".into());
    let mut db = resource("rds", "db-instance", "db");
    db.arn = Some("arn:aws:rds:r:1:db:db".into());
    let mut odd = resource("kms", "key", "odd");
    odd.arn = Some("arn:aws:kms:r:1:key/odd".into());
    // Its ARN has the name of the other service for scaling.
    let mut scaling = resource("application-autoscaling", "scaling-policy", "busy");
    scaling.arn = Some("arn:aws:autoscaling:r:1:scalingPolicy:1:resource/x:policyName/busy".into());
    let all = vec![
        victim,
        db,
        odd,
        scaling,
        resource("ec2", "instance", "server"),
        allow("a", "*", "sts:AssumeRole"),
        allow("b", "*", "ssm:StartSession"),
        allow("c", "*", "rds-db:connect"),
        // The ARN names the service, so any action counts.
        allow("d", "arn:aws:kms:*:*:key/*", "strange:Use"),
        allow("e", "*", "application-autoscaling:*"),
    ];
    let copy = Copy::write("ask-prefix", all, Status::Ok);
    for (name, expected) in [
        (
            "role/victim",
            "- sts:AssumeRole on `*` (policy in iam/role/a): iam/role/a",
        ),
        (
            "instance/server",
            "- ssm:StartSession on `*` (policy in iam/role/b): iam/role/b",
        ),
        (
            "db-instance/db",
            "- rds-db:connect on `*` (policy in iam/role/c): iam/role/c",
        ),
        (
            "scaling-policy/busy",
            "- application-autoscaling:* on `*` (policy in iam/role/e): iam/role/e",
        ),
        (
            "key/odd",
            "- strange:Use on `arn:aws:kms:*:*:key/*` (policy in iam/role/d): iam/role/d",
        ),
    ] {
        let text = used_by(&copy, name);
        assert_eq!(section(&text, WILD), [expected], "{text}");
        let left = if name == "key/odd" { 4 } else { 3 };
        assert!(
            text.contains(&format!("Left out: {left} policies or roles")),
            "{text}"
        );
    }
}

#[test]
fn one_policy_that_is_left_out_is_not_several() {
    let all = vec![
        resource("sqs", "queue", "jobs"),
        allow("a", "*", "s3:GetObject"),
    ];
    let text = used_by(&Copy::write("ask-one-left", all, Status::Ok), "jobs");
    let line = "Left out: 1 policy or role that may use * but only with actions of other services.";
    assert!(text.contains(line), "{text}");
}

/// With many matches, the wildcard stays one link, also if it is about parts.
#[test]
fn wildcards_for_parts_cover_the_whole() {
    let mut group = resource("logs", "log-group", "app");
    group.arn = Some("arn:aws:logs:r:1:log-group:app".into());
    let mut table = resource("dynamodb", "table", "t");
    table.arn = Some("arn:aws:dynamodb:r:1:table/t".into());
    let all = vec![
        group,
        table,
        allow(
            "a",
            "arn:aws:logs:*:*:log-group:*:log-stream:*",
            "logs:PutLogEvents",
        ),
        allow(
            "a2",
            "arn:aws:logs:*:*:log-group:*:*:*",
            "logs:PutLogEvents",
        ),
        allow(
            "b",
            "arn:aws:dynamodb:*:*:table/*/index/*",
            "dynamodb:Query",
        ),
        allow(
            "c",
            "arn:aws:logs:*:*:log-group:other:log-stream:*",
            "logs:PutLogEvents",
        ),
    ];
    let copy = Copy::write("ask-parts", all, Status::Ok);
    let ends = |name, who: &[&str]| {
        let found = section(&used_by(&copy, name), WILD);
        let fits = found.iter().zip(who).all(|(line, who)| line.ends_with(who));
        assert!(found.len() == who.len() && fits, "{found:?}");
    };
    ends("log-group/app", &[": iam/role/a", ": iam/role/a2"]);
    ends("table/t", &[": iam/role/b"]);
    let unused = open(&copy).unused(None).unwrap();
    assert!(
        unused.contains("shows the policies:\n- dynamodb/table: t\n- logs/log-group: app\n"),
        "{unused}"
    );
    let view =
        "SELECT maybe_used_by FROM unused WHERE type IN ('table', 'log-group') ORDER BY type";
    let view = sql(&copy, view).unwrap();
    assert!(view.contains("\n`role a,role a2`\n`role b`\n"), "{view}");
}

#[test]
fn show_names_what_is_missing_further_on_and_stays_out_of_networks() {
    let mut function = resource("lambda", "function", "f");
    link(&mut function, "assumes_role", "arn:aws:iam:::role/r");
    link(&mut function, "in_network", "arn:aws:ec2:::subnet/s");
    let mut role = resource("iam", "role", "r");
    link(&mut role, "has_policy", "arn:aws:iam::aws:policy/Gone");
    link(&mut role, "mentions", "arn:aws:iam:::user/nobody");
    let mut subnet = resource("ec2", "subnet", "s");
    link(&mut subnet, "in_network", "arn:aws:ec2:::vpc/v");
    let vpc = resource("ec2", "vpc", "v");
    let copy = Copy::write("ask-missing", vec![function, role, subnet, vpc], Status::Ok);
    let text = show(&copy, "function/f");
    let gone = "- iam/role/r has_policy: arn:aws:iam::aws:policy/Gone (not in this copy)";
    let nobody = "- iam/role/r mentions: arn:aws:iam:::user/nobody (not in this copy)";
    assert_eq!(section(&text, "Uses, through those:"), [gone, nobody]);
    // The network of the subnet would lead to everything.
    assert!(!text.contains("vpc"), "{text}");
    assert!(
        text.contains("Whose policies allow access to it: ask `used-by`."),
        "{text}"
    );
}

#[test]
fn everything_that_gives_access_from_the_resource_itself_is_shown() {
    let bucket = |name, list| {
        let acl = json!({"AccessControlList": list, "Owner": {"ID": "me"}});
        with(resource("s3", "bucket", name), acl, &[])
    };
    let mine = json!({"Grantee": {"ID": "me"}, "Permission": "FULL_CONTROL"});
    let all = json!({"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}});
    let one = json!({"Policy": {"Statement": {"Effect": "Allow", "Principal": "*"}}});
    let all_but = json!({"Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": "someone"}}]});
    // Nobody can tell which entry is the owner's.
    let no_owner = json!({"AccessControlList": [all]});
    let grants = json!({"Grants": [{"GranteePrincipal": "someone"}]});
    let long: Vec<_> = (0..200)
        .map(|n| json!({"Principal": "*", "Action": "sqs:SendMessage", "Sid": n}))
        .collect();
    let copy = Copy::write(
        "ask-own",
        vec![
            bucket("private", json!([mine])),
            bucket("open", json!([mine, all])),
            bucket("only-open", json!([all])),
            bucket("someone", json!([{"Grantee": {"ID": "other-account"}}])),
            with(resource("sqs", "queue", "one"), one, &[]),
            with(resource("sqs", "queue", "all-but"), all_but, &[]),
            with(resource("s3", "bucket", "no-owner"), no_owner, &[]),
            with(resource("kms", "key", "k"), grants, &[]),
            with(
                resource("sqs", "queue", "long"),
                json!({"Statement": long}),
                &[],
            ),
            resource("iam", "role", "r"),
        ],
        Status::Ok,
    );
    let own = "Settings that also give access, Get";
    assert!(!used_by(&copy, "private").contains(own));
    for (name, expected) in [
        ("open", "[{\"Grantee\":{\"URI\":"),
        ("only-open", "AllUsers"),
        ("someone", "other-account"),
        ("one", "\"Principal\":\"*\""),
        ("all-but", "\"NotPrincipal\":"),
        ("no-owner", "AllUsers"),
        ("k", "\"GranteePrincipal\":\"someone\""),
        ("long", "CUT HERE, the rest is in "),
    ] {
        let text = used_by(&copy, name);
        assert!(text.contains(own) && text.contains(expected), "{text}");
    }
    assert!(show(&copy, "long").contains("CUT HERE, the rest is in "));
}

#[test]
fn a_long_statement_keeps_its_condition() {
    let actions: Vec<String> = (0..60).map(|n| format!("sqs:Action{n:03}")).collect();
    let detail = format!(
        "{} Condition: {{\"x\":\"y\"}} only on /x",
        actions.join(", ")
    );
    let all = vec![allow("r", QUEUE, &detail), resource("sqs", "queue", "jobs")];
    let copy = Copy::write("ask-long", all, Status::Ok);
    for text in [used_by(&copy, "jobs"), show(&copy, "role/r")] {
        assert!(
            text.contains(" AND 14 MORE ACTIONS Condition: {\"x\":\"y\"} only on /x"),
            "{text}"
        );
        assert!(text.contains("sqs:Action000, sqs:Action001"), "{text}");
        assert!(!text.contains("sqs:Action059"), "{text}");
    }
}

#[test]
fn a_boundary_and_a_cluster_are_handled_like_in_aws() {
    let boundary =
        json!({"PermissionsBoundary": {"PermissionsBoundaryArn": "arn:aws:iam:::policy/limit"}});
    let role = with(allow("r", QUEUE, "sqs:*"), boundary, &[]);
    let mut cluster = resource("eks", "cluster", "main");
    link(&mut cluster, "assumes_role", "arn:aws:iam:::role/r");
    let mut servers = resource("eks", "node-group", "servers");
    link(&mut servers, "member_of", "arn:aws:eks:::cluster/main");
    // AWS made this one, but its policy names the queue.
    let mut own = allow("AWSServiceRoleForQ", QUEUE, "sqs:Get");
    own.arn = Some("arn:aws:iam:::role/aws-service-role/q/AWSServiceRoleForQ".into());
    // Only the name looks like one of AWS.
    let fake = allow("AWSServiceRoleForge", "*", "sqs:*");
    let all = vec![
        role,
        cluster,
        servers,
        own,
        fake,
        resource("sqs", "queue", "jobs"),
    ];
    let copy = Copy::write("ask-boundary", all, Status::Ok);
    let text = used_by(&copy, "queue/jobs");
    for expected in [
        "iam/role/r by arn:aws:iam:::policy/limit",
        "eks/cluster/main",
        "- sqs:Get (policy in iam/role/AWSServiceRoleForQ)",
        "- sqs:* on `*` (policy in iam/role/AWSServiceRoleForge)",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("node-group"), "{text}");
}

/// AWS refused the calls about users and roles, or some of them.
#[test]
fn without_iam_nobody_can_be_ruled_out() {
    let copy = Copy::write(
        "ask-iam-gap",
        vec![resource("sqs", "queue", "a")],
        Status::Ok,
    );
    let row = "INSERT INTO coverage VALUES ('iam', 'global', 'Get', NULL, 'denied', '', 0)";
    copy.db().execute(row, []).unwrap();
    assert!(used_by(&copy, "a").contains("Who has access is UNKNOWN"));
    for (status, is_gap) in [
        ("denied", true),
        ("failed", true),
        ("partial", true),
        ("blocked", true),
        ("not_set", false),
    ] {
        let all = vec![resource("sqs", "queue", "a"), resource("iam", "role", "r")];
        let copy = Copy::write(&format!("ask-iam-{status}"), all, Status::Ok);
        assert!(!used_by(&copy, "a").contains("INCOMPLETE"));
        copy.db()
            .execute(&row.replace("denied", status), [])
            .unwrap();
        let text = used_by(&copy, "a");
        let found = text.contains("INCOMPLETE: some calls to IAM failed");
        assert_eq!(found, is_gap, "{status}: {text}");
    }
}

#[test]
fn a_policy_for_all_log_groups_is_shown() {
    let statement = json!({"Statement": [{"Principal": "*", "Action": "logs:PutLogEvents"}]});
    let all = vec![
        with(resource("logs", "resource-policy", "open"), statement, &[]),
        resource("logs", "log-group", "app"),
        resource("sqs", "queue", "a"),
        resource("iam", "role", "r"),
    ];
    let copy = Copy::write("ask-log-policy", all, Status::Ok);
    let expected = "Settings that also give access, logs/resource-policy/open.Get: [";
    assert!(used_by(&copy, "log-group/app").contains(expected));
    assert!(!used_by(&copy, "queue/a").contains("resource-policy"));
}

#[test]
fn without_an_arn_nobody_knows_who_has_access() {
    let mut rule = resource("ecr", "pull-through-cache-rule", "hub");
    rule.arn = None;
    let copy = Copy::write(
        "ask-no-arn",
        vec![rule, allow("admin", "*", "*")],
        Status::Ok,
    );
    let text = used_by(&copy, "hub");
    assert!(
        text.contains("Who has access is UNKNOWN, because AWS gives no ARN for it"),
        "{text}"
    );
    assert!(!text.contains("No policy of a role"), "{text}");
}

#[test]
fn others_may_take_on_the_roles_in_the_list() {
    let mut hopper = resource("iam", "role", "hopper");
    grant(
        &mut hopper,
        "grants_access_to",
        "arn:aws:iam:::role/reader",
        "sts:AssumeRole",
    );
    let all = vec![
        hopper,
        allow("reader", QUEUE, "sqs:ReceiveMessage"),
        resource("sqs", "queue", "jobs"),
        resource("sqs", "queue", "free"),
    ];
    let copy = Copy::write("ask-hopper", all, Status::Ok);
    let line = "Not followed: who else can take on these roles. Ask `used-by` for a role.\n";
    assert!(used_by(&copy, "jobs").contains(line));
    assert!(!used_by(&copy, "free").contains(line));
}

/// Access inside a cluster is in the plan of EKS, as what can use the cluster unseen.
#[test]
fn a_cluster_says_what_else_gives_access_to_it() {
    let reason = "A cluster can also give access in its config map.";
    let meta = json!([{ "types": ["iam/role", "eks/cluster"], "reason": reason }]).to_string();
    let all = vec![resource("eks", "cluster", "c"), allow("r", "x", "eks:List")];
    let copy = Copy::write_with("ask-inside", all, Status::Ok, &[("use_not_read", &meta)]);
    for text in [show(&copy, "cluster/c"), used_by(&copy, "cluster/c")] {
        assert!(text.contains(&format!("\nNot read: {reason}\n")), "{text}");
    }
}

/// Without its role, a function looks like one that may do nothing.
#[test]
fn what_a_missing_role_allows_is_unknown() {
    let function = |name: &str, role: &str| {
        let mut one = resource("lambda", "function", name);
        link(
            &mut one,
            "assumes_role",
            &format!("arn:aws:iam:::role/{role}"),
        );
        one
    };
    let mut member = allow("ann", "arn:aws:sqs:::queue/jobs", "sqs:SendMessage");
    member.kind = "user".into();
    link(&mut member, "member_of", "arn:aws:iam:::group/gone");
    // An image from elsewhere has no rights. A task definition has a role.
    let mut task = resource("ecs", "task-definition", "web");
    link(&mut task, "runs", "public.ecr.aws/nginx/nginx:1.25");
    link(&mut task, "assumes_role", "arn:aws:iam:::role/empty");
    let mut service = resource("ecs", "service", "old");
    link(&mut service, "runs", "arn:aws:ecs:::task-definition/gone:1");
    let all = vec![
        function("lost", "gone"),
        function("bare", "empty"),
        resource("iam", "role", "empty"),
        member,
        task,
        service,
    ];
    let copy = Copy::write("ask-no-role", all, Status::Ok);
    let text = show(&copy, "function/lost");
    let line = "What its policies allow is UNKNOWN, because this copy does not have \
        arn:aws:iam:::role/gone.\n";
    assert!(text.contains(line), "{text}");
    let text = show(&copy, "ann");
    let line = "What else its policies allow is UNKNOWN, because this copy does not have \
        arn:aws:iam:::group/gone.\n";
    assert!(text.contains(line), "{text}");
    let text = show(&copy, "function/bare");
    assert!(!text.contains("UNKNOWN"), "{text}");
    let text = show(&copy, "task-definition/web");
    assert!(!text.contains("UNKNOWN"), "{text}");
    let text = show(&copy, "service/old");
    assert!(
        text.contains("copy does not have arn:aws:ecs:::task-definition/gone:1.\n"),
        "{text}"
    );
    // A call to IAM failed, so a policy of the role can be missing too.
    let row = "INSERT INTO coverage VALUES
        ('iam', 'global', 'GetAccountAuthorizationDetails', NULL, 'partial', 'x', 1)";
    copy.db().execute(row, []).unwrap();
    let text = show(&copy, "function/bare");
    assert!(
        text.contains(
            "INCOMPLETE: some calls to IAM failed, so some of its policies may be missing here.\n"
        ),
        "{text}"
    );
}

/// A policy for everyone has no effect while the account or the bucket blocks public access.
#[test]
fn the_block_on_public_access_is_next_to_the_policy() {
    let policy = json!({"Policy": {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}});
    let bucket = |name: &str, block: serde_json::Value| {
        let mut one = resource("s3", "bucket", name);
        one.region = "global".into();
        one.config.insert("GetBucketPolicy".into(), policy.clone());
        one.config.insert("GetPublicAccessBlock".into(), block);
        one
    };
    let on = json!({"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true,
        "RestrictPublicBuckets": true});
    let off = json!({"BlockPublicAcls": false, "IgnorePublicAcls": false,
        "BlockPublicPolicy": false, "RestrictPublicBuckets": false});
    let account = |block: serde_json::Value| {
        let mut one = resource("s3control", "public-access-block", "account");
        one.region = "global".into();
        one.config.insert("GetPublicAccessBlock".into(), block);
        one
    };
    let works =
        "Block Public Access: of the account not set, of the bucket all off. So it does not \
        stop a public policy or access list.
";
    for (test, blocks, of_account, expected) in [
        (
            "both",
            json!(null),
            Some(on.clone()),
            "Block Public Access: of the account all on, of the \
            bucket not set. So a public policy only works inside this account and for AWS services, \
            and public access lists do not work.\n",
        ),
        (
            "own",
            on,
            Some(json!(null)),
            "Block Public Access: of the account not set, of the \
            bucket all on. So a public policy only works",
        ),
        ("none", off, Some(json!(null)), works),
        (
            "unread",
            json!(null),
            None,
            "Block Public Access: of the account not read, of the bucket \
            not set. So a public policy or access list may not work.\n",
        ),
    ] {
        let mut all = vec![bucket("site", blocks), resource("s3", "bucket", "plain")];
        all.extend(of_account.map(account));
        let copy = Copy::write(&format!("ask-block-{test}"), all, Status::Ok);
        let text = used_by(&copy, "bucket/site");
        assert!(text.contains(expected), "{test}: {text}");
        // Without such a policy it says nothing.
        let text = used_by(&copy, "bucket/plain");
        assert!(!text.contains("Block Public Access"), "{test}: {text}");
    }
}

/// AWS records it, also for whoever takes on the role from outside this copy.
#[test]
fn answers_about_a_role_say_when_it_was_last_used() {
    let role = |name: &str, details: serde_json::Value| {
        let mut one = resource("iam", "role", name);
        one.config
            .insert("GetAccountAuthorizationDetails".into(), details);
        one
    };
    let used = json!({ "RoleLastUsed": { "LastUsedDate": "2026-12-28T10:00:00Z" } });
    let all = vec![
        role("busy", used),
        role("idle", json!({ "CreateDate": "2026-01-01T00:00:00Z" })),
        resource("iam", "role", "unread"),
    ];
    let copy = Copy::write("ask-last-used", all, Status::Ok);
    for (name, line) in [
        (
            "role/busy",
            "\nAWS says that this role was last used on 2026-12-28.\n",
        ),
        ("role/idle", "\nAWS has no use of this role recorded.\n"),
        (
            "role/unread",
            "\nWhen this role was last used is not known.\n",
        ),
    ] {
        for text in [used_by(&copy, name), show(&copy, name)] {
            assert!(text.contains(line), "{text}");
        }
    }
}
