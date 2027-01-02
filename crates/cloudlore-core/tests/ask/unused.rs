//! What nothing in the copy uses, and what only looks like that.

use cloudlore_core::{RawResource, Status};
use serde_json::json;

use crate::common::{Copy, link, resource, with};
use crate::helpers::{
    ALL_BUT, GONE, MAYBE, allow, grant, interface, open, section, show, sql, used_by,
};

#[test]
fn unused_keeps_apart_what_a_wildcard_covers() {
    let mut role = resource("iam", "role", "app");
    grant(
        &mut role,
        "grants_access_to",
        "arn:aws:sqs:::queue/app-*",
        "sqs:Send",
    );
    let queues = ["app-1", "old"].map(|name| resource("sqs", "queue", name));
    let mut all = vec![role];
    all.extend(queues);
    let copy = Copy::write("ask-unused", all, Status::Ok);
    let text = open(&copy).unused(Some("Queues")).unwrap();
    assert!(text.contains("uses these:\n- sqs/queue: old\n"), "{text}");
    assert!(
        text.contains("shows the policies:\n- sqs/queue: app-1\n"),
        "{text}"
    );
    let text = open(&copy).unused(Some("volume")).unwrap();
    assert!(text.contains("no resources of type volume"), "{text}");
    assert!(
        open(&copy)
            .unused(None)
            .unwrap()
            .contains("- iam/role: app\n")
    );
}

/// Queues, keys, a bucket, an endpoint and roles whose own settings let in someone else, or only the
/// account `ours`.
fn shared_by_their_settings(ours: &str) -> Vec<RawResource> {
    let policy =
        |statement: serde_json::Value| json!({"Get": {"Policy": {"Statement": statement}}});
    let allow = |who: serde_json::Value| json!([{"Effect": "Allow", "Principal": who}]);
    let queue = |name: &str, config| with(resource("sqs", "queue", name), config, &[]);
    let root = |account: &str| format!("arn:aws:iam::{account}:root");
    let only = |key: &str, account: &str| {
        json!([{"Effect": "Allow", "Principal": {"AWS": "*"},
            "Condition": {"StringEquals": {key: account}}}])
    };
    let role = |name: &str, who| with(resource("iam", "role", name), policy(allow(who)), &[]);
    vec![
        queue(
            "a-partner",
            policy(allow(json!({"AWS": [root(ours), root("111122223333")]}))),
        ),
        queue(
            "b-role",
            policy(allow(json!({"AWS": "arn:aws:iam::000000000000:role/r"}))),
        ),
        queue("c-everyone", policy(allow(json!("*")))),
        queue(
            "d-service",
            policy(allow(json!({"Service": "budgets.amazonaws.com"}))),
        ),
        // One statement without a list, as AWS accepts it
        queue(
            "e-one",
            policy(json!({"Effect": "Allow", "NotPrincipal": {"AWS": root("1")}})),
        ),
        queue("f-own", policy(allow(json!({"AWS": root(ours)})))),
        queue("g-own", policy(allow(json!({"AWS": ours})))),
        queue("h-own", policy(only("AWS:SourceOwner", ours))),
        queue("i-other", policy(only("aws:SourceAccount", "111122223333"))),
        queue(
            "i-open",
            policy(json!([{"Effect": "Allow", "Principal": "*", "Condition": {}}])),
        ),
        // Everyone in the account may use it, and needs no other policy.
        queue("i-own-key", policy(only("kms:CallerAccount", ours))),
        queue("i-own-user", policy(only("aws:PrincipalAccount", ours))),
        queue(
            "j-deny",
            policy(json!([{"Effect": "Deny", "Principal": "*"}])),
        ),
        with(
            resource("kms", "key", "granted"),
            json!({"ListGrants": {"Grants": [{"GranteePrincipal": "arn:aws:iam::1:role/r"}]}}),
            &[],
        ),
        with(
            resource("s3", "bucket", "listed"),
            json!({"Acl": {"Owner": {"ID": "me"}, "AccessControlList": [
                {"Grantee": {"ID": "me"}}, {"Grantee": {"URI": "http://x/LogDelivery"}}]}}),
            &[],
        ),
        with(
            resource("kms", "key", "own-grant"),
            json!({"ListGrants": {"Grants": [{"GranteePrincipal": root(ours)}]}}),
            &[],
        ),
        with(
            resource("ec2", "vpc-endpoint", "door"),
            policy(allow(json!("*"))),
            &[],
        ),
        role("k-service", json!({"Service": "ec2.amazonaws.com"})),
        role("l-partner", json!({"AWS": root("111122223333")})),
        role(
            "m-github",
            json!({"Federated": "arn:aws:iam::0:oidc-provider/github"}),
        ),
    ]
}

/// Someone named them there, so to call them unused would be wrong.
#[test]
fn what_its_own_settings_share_is_not_called_unused() {
    let ours = "000000000000";
    let all = shared_by_their_settings(ours);
    let copy = Copy::write_with("ask-shared", all, Status::Ok, &[("account", ours)]);
    let text = open(&copy).unused(None).unwrap();
    let title = "Their own policy, grants or access list let others use these, so they may be in use. \
        `cloudlore used-by NAME` shows whom:";
    assert_eq!(
        section(&text, title),
        [
            "- iam/role: l-partner, m-github",
            "- kms/key: granted",
            "- s3/bucket: listed",
            "- sqs/queue: a-partner, b-role, c-everyone, d-service, e-one, i-open, i-other, i-own-key, \
             i-own-user",
        ]
    );
    assert_eq!(
        section(&text, "Nothing in this copy uses these:"),
        [
            "- iam/role: k-service",
            "- kms/key: own-grant",
            "- sqs/queue: f-own, g-own, h-own, j-deny"
        ]
    );
    let view = "SELECT name, maybe_used_by FROM unused WHERE type = 'queue' ORDER BY name";
    let view = sql(&copy, view).unwrap();
    assert!(
        view.contains("i-open | `anyone by its own settings`"),
        "{view}"
    );
    assert!(
        view.contains("i-other | `anyone (with a condition) by its own settings`"),
        "{view}"
    );
    assert!(
        view.contains("`arn:aws:iam::111122223333:root by its own settings`"),
        "{view}"
    );
    assert!(
        view.contains("c-everyone | `anyone by its own settings`"),
        "{view}"
    );
    assert!(
        view.contains("i-own-user | `anyone in this account by its own settings`"),
        "{view}"
    );
    assert!(view.contains("\nf-own | null"), "{view}");
}

/// cloudlore does not read when someone last logged in.
#[test]
fn users_are_not_called_unused() {
    let mut ann = resource("iam", "user", "ann");
    grant(&mut ann, "grants_access_to", "*", "sqs:Send");
    let all = vec![ann, resource("iam", "group", "old")];
    let copy = Copy::write("ask-users", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    let title = "People or programs may log in as these users, and this copy does not say when they \
        last did, so do not call them unused:";
    assert_eq!(section(&text, title), ["- iam/user: ann"]);
    let none = "Nothing in this copy uses these:";
    assert_eq!(section(&text, none), ["- iam/group: old"]);
    let only = open(&copy).unused(Some("user")).unwrap();
    assert!(only.starts_with(title), "{only}");
    let view = sql(
        &copy,
        "SELECT name, maybe_used_by FROM unused ORDER BY name",
    )
    .unwrap();
    let rows = "\nann | `whoever logs in as this user`\nold | null\n";
    assert!(view.contains(rows), "{view}");
}

#[test]
fn unused_leaves_out_what_is_not_there_to_be_used() {
    let all = vec![
        resource("elbv2", "listener-rule", "rule"),
        resource("apigateway", "account", "account"),
        resource("s3control", "public-access-block", "account"),
        resource("logs", "resource-policy", "policy"),
        resource("kms", "key", "aws/lambda"),
        resource("kms", "key", "mine"),
        resource("rds", "db-instance", "main"),
        resource("elasticache", "serverless-cache", "fast"),
        resource("rds", "subnet-group", "old"),
    ];
    let copy = Copy::write("ask-not-used", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert!(
        text.starts_with(
            "Nothing in this copy uses these:\n- kms/key: mine\n- rds/subnet-group: old\nNothing \
             here says who uses these, but programs connect to them by address, so do not call them \
             unused:\n- elasticache/serverless-cache: fast\n- rds/db-instance: main\nUse from outside"
        ),
        "{text}"
    );
    let view = sql(
        &copy,
        "SELECT name, maybe_used_by FROM unused ORDER BY name",
    )
    .unwrap();
    assert!(
        view.contains(
            "\nfast | `programs that know its address`\nmain | `programs that know its address`\n\
             mine | null\nold | null\n4 rows"
        ),
        "{view}"
    );
}

#[test]
fn unused_says_when_roles_were_last_used() {
    let role = |name: &str, made: i64, used: Option<i64>| {
        let day = |ago: i64| {
            let db = rusqlite::Connection::open_in_memory().unwrap();
            let sql = "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1 || ' days')";
            db.query_row(sql, [-ago], |row| row.get::<_, String>(0))
                .unwrap()
        };
        let mut role = resource("iam", "role", name);
        let last = used.map_or(json!(""), |ago| json!({ "LastUsedDate": day(ago) }));
        let answer = json!({ "CreateDate": day(made), "RoleLastUsed": last });
        role.config
            .insert("GetAccountAuthorizationDetails".into(), answer);
        (role, used.map(|ago| day(ago)[..10].to_owned()))
    };
    let (free, _) = role("free", 500, None);
    let (old, old_day) = role("old", 500, Some(100));
    let (never, _) = role("never", 500, None);
    let (new, _) = role("new", 10, None);
    let (busy, _) = role("busy", 500, Some(80));
    let (mut sso, _) = role("sso", 500, None);
    sso.arn = Some("arn:aws:iam:::role/aws-reserved/sso.amazonaws.com/sso".into());
    let mut app = resource("sqs", "queue", "app");
    for to in [&old, &never, &new, &busy, &sso] {
        link(&mut app, "assumes_role", to.arn.as_deref().unwrap());
    }
    let all = vec![free, old, never, new, busy, sso, app];
    let copy = Copy::write("ask-roles", all, Status::Ok);
    let expected = format!(
        "Nothing in this copy uses these:\n- iam/role: free (no use recorded)\nRoles that \
         something here names, but that nobody used in the 90 days before this copy:\n\
         - iam/role/never: no use recorded\n- iam/role/old: last used {}\nUse from outside",
        old_day.unwrap()
    );
    let text = open(&copy).unused(Some("role")).unwrap();
    assert!(text.starts_with(&expected), "{text}");
    assert!(!open(&copy).unused(Some("queue")).unwrap().contains("Roles"));
}

#[test]
fn unused_shows_what_a_deleted_resource_left_behind() {
    let all = vec![
        resource("lambda", "function", "f"),
        resource("sqs", "queue", "q"),
    ];
    let copy = Copy::write("ask-left", all, Status::Ok);
    let row = "INSERT INTO coverage VALUES
        ('lambda', 'r', 'ListTriggers', 'gone', 'left_behind', 'the function does not exist', 0)";
    copy.db().execute(row, []).unwrap();
    let line = "Left behind by something that no longer exists:\n\
        - lambda:ListTriggers for gone: ";
    for kind in [None, Some("function"), Some("lambda")] {
        let text = open(&copy).unused(kind).unwrap();
        assert!(text.contains(line), "{text}");
        assert!(!text.contains("INCOMPLETE"), "{text}");
    }
    let text = open(&copy).unused(Some("queue")).unwrap();
    assert!(!text.contains("Left behind"), "{text}");
}

/// Like `resource`, but its name is only a tag.
fn tagged(service: &str, kind: &str, name: &str, id: &str) -> RawResource {
    let mut tagged = resource(service, kind, name);
    tagged.arn = Some(format!("arn:aws:{service}:us-east-1:1:{kind}/{id}"));
    tagged
}

#[test]
fn unused_tells_resources_with_the_same_name_apart() {
    let mut attached = tagged("ec2", "internet-gateway", "main", "igw-1");
    link(&mut attached, "attached_to", "arn:aws:ec2:::vpc/v");
    let queue = |region: &str| {
        let mut queue = resource("sqs", "queue", "jobs");
        queue.arn = Some(format!("arn:aws:sqs:{region}:1:jobs"));
        queue
    };
    let role = |id: &str| {
        let mut role = tagged("iam", "role", "app", id);
        let made = json!({ "CreateDate": "2020-01-01T00:00:00Z", "RoleLastUsed": "" });
        role.config
            .insert("GetAccountAuthorizationDetails".into(), made);
        role
    };
    let mut names_role = resource("ecs", "service", "web");
    link(
        &mut names_role,
        "assumes_role",
        "arn:aws:iam:us-east-1:1:role/x/app-2",
    );
    let mut zone = tagged("route53", "hosted-zone", "in.", "Z1");
    link(&mut zone, "attached_to", "vpc-gone");
    let all = vec![
        attached,
        tagged("ec2", "internet-gateway", "main", "igw-2"),
        // The same name, but not the same type.
        resource("ec2", "vpc", "v"),
        resource("ec2", "volume", "main"),
        tagged("ec2", "volume", "", "vol-1"),
        // The end of the ARN is the same too.
        queue("eu-west-1"),
        queue("us-east-1"),
        role("x/app-1"),
        role("x/app-2"),
        names_role,
        tagged("rds", "db-instance", "db", "db-1"),
        tagged("rds", "db-instance", "db", "db-2"),
        zone,
        tagged("route53", "hosted-zone", "in.", "Z2"),
        tagged("ssm", "parameter", "p", "p-1"),
        tagged("ssm", "parameter", "p", "p-2"),
        allow("wide", "arn:aws:ssm:*:*:parameter/*", "ssm:GetParameter"),
    ];
    let copy = Copy::write("ask-same", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(
        section(&text, "Nothing in this copy uses these:"),
        [
            "- ec2/internet-gateway: main (igw-2)",
            "- ec2/volume: arn:aws:ec2:us-east-1:1:volume/vol-1, main",
            "- ec2/vpc: v",
            "- ecs/service: web",
            "- iam/role: app (app-1) (no use recorded), wide",
            "- sqs/queue: jobs (arn:aws:sqs:eu-west-1:1:jobs), jobs (arn:aws:sqs:us-east-1:1:jobs)",
        ]
    );
    assert_eq!(section(&text, MAYBE), ["- ssm/parameter: p (p-1), p (p-2)"]);
    assert_eq!(
        section(&text, GONE),
        ["- route53/hosted-zone/in. (Z1): vpc-gone"]
    );
    assert!(
        text.contains(
            "\n- rds/db-instance: db (db-1), db (db-2)\n- route53/hosted-zone: in. (Z2)\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("\n- iam/role/app (app-2): no use recorded\n"),
        "{text}"
    );
    let view = "SELECT id FROM unused WHERE type = 'internet-gateway'";
    let view = sql(&copy, view).unwrap();
    assert!(
        view.starts_with("id\narn:aws:ec2:us-east-1:1:internet-gateway/igw-2\n1 row"),
        "{view}"
    );
}

#[test]
fn unused_shows_what_is_attached_only_to_missing_things() {
    let attached = |name: &str, to: &[&str]| {
        let mut zone = resource("route53", "hosted-zone", name);
        for to in to {
            link(&mut zone, "attached_to", to);
        }
        zone
    };
    let here = "arn:aws:ec2:::vpc/here";
    let mut used = attached("used", &["vpc-gone"]);
    used.arn = Some("arn:aws:route53:::hosted-zone/used".into());
    let mut user = resource("ecs", "service", "web");
    link(&mut user, "mentions", "arn:aws:route53:::hosted-zone/used");
    let all = vec![
        attached("both", &["vpc-gone", here]),
        attached("gone", &["vpc-gone", "vpc-old", "vpc x\ny"]),
        // A wildcard does not say that nothing fits.
        attached("wild", &["arn:aws:ec2:::vpc/*"]),
        used,
        user,
        resource("ec2", "vpc", "here"),
        resource("ec2", "vpc", "other"),
        allow(
            "a",
            "arn:aws:route53:::hosted-zone/g*",
            "route53:GetHostedZone",
        ),
    ];
    let copy = Copy::write("ask-gone", all, Status::Ok);
    let view = "SELECT name, maybe_used_by FROM unused WHERE service = 'route53'";
    let new = sql(&copy, view).unwrap();
    assert!(
        new.starts_with(
            "name | maybe_used_by\ngone | `vpc x y (not in this copy),vpc-gone (not in this \
             copy),vpc-old (not in this copy),role a`\n1 row"
        ),
        "{new}"
    );
    // A copy that an earlier version made has another view. The answer does not depend on it.
    copy.db()
        .execute_batch(
            "DROP VIEW unused; CREATE VIEW unused AS
             SELECT service, type, name, path FROM resources WHERE false;",
        )
        .unwrap();
    let text = open(&copy).unused(Some("hosted-zone")).unwrap();
    let line = "- route53/hosted-zone/gone (policies with a wildcard or an exception cover it too): `vpc x y`, \
         vpc-gone, vpc-old";
    assert!(
        text.starts_with(&format!("{GONE}\n{line}\nUse from outside")),
        "{text}"
    );
}

/// Run by `scripts/check-speed.sh`. The limits are far above the usual time, for slow machines.
#[test]
#[ignore = "measures speed"]
fn unused_in_a_large_account() {
    let mut all: Vec<RawResource> = (0..20_000)
        .map(|n| tagged("sqs", "queue", &format!("q{}", n / 2), &format!("id-{n}")))
        .collect();
    for queue in all.iter_mut().step_by(3) {
        link(queue, "attached_to", "vpc-gone");
    }
    all.extend((0..100).map(|n| {
        let to = format!("arn:aws:sqs:*:*:queue/id-{n}*");
        allow(&format!("r{n}"), &to, "sqs:SendMessage")
    }));
    all.extend((0..50).map(|n| {
        let mut role = resource("iam", "role", &format!("b{n}"));
        let detail = format!(
            "sqs:Send, sqs:Get NotResource: arn:aws:sqs:::queue/id-{n}, arn:aws:sqs:::queue/id-1*"
        );
        grant(&mut role, ALL_BUT, "x", &detail);
        role
    }));
    let copy = Copy::write("ask-large", all, Status::Ok);
    let start = std::time::Instant::now();
    open(&copy).unused(None).unwrap();
    let command = start.elapsed();
    println!("`unused` with 20,000 resources: {command:?}");
    let start = std::time::Instant::now();
    sql(&copy, "SELECT count(maybe_used_by) FROM unused").unwrap();
    let view = start.elapsed();
    println!("`sql` on the view `unused`, same copy: {view:?}");
    assert!(command.as_secs() < 5 && view.as_secs() < 5);
    // Groups that name each other in their rules, in one network.
    let group = |n: u32| format!("arn:aws:ec2:::security-group/g{}", n % 3_000);
    let mut all: Vec<RawResource> = (0..3_000)
        .map(|n| {
            let mut one = resource("ec2", "security-group", &format!("g{n}"));
            link(&mut one, "in_network", "arn:aws:ec2:::vpc/main");
            for other in 1..4 {
                link(&mut one, "allows_from", &group(n + other));
            }
            one
        })
        .collect();
    all.push(resource("ec2", "vpc", "main"));
    let copy = Copy::write("ask-large-network", all, Status::Ok);
    let start = std::time::Instant::now();
    let text = used_by(&copy, "vpc/main");
    let network = start.elapsed();
    println!("`used-by` of a network with 3,000 security groups: {network:?}");
    assert!(text.contains("None of these is a use."), "{text}");
    assert!(network.as_secs() < 5);
}

/// A policy for all policies says nothing about whether someone uses it.
#[test]
fn a_policy_is_no_use_of_itself() {
    let mut wide = resource("iam", "policy", "wide");
    let detail = "iam:Get NotResource: arn:aws:iam:::role/x";
    grant(&mut wide, ALL_BUT, "arn:aws:iam:::role/x", detail);
    let mut star = resource("iam", "policy", "star");
    grant(
        &mut star,
        "grants_access_to",
        "arn:aws:iam:::policy/st*",
        "iam:Get",
    );
    let other = resource("iam", "policy", "q[1]");
    let copy = Copy::write("ask-itself", vec![star, other], Status::Ok);
    let none = "Nothing in this copy uses these:";
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(section(&text, none), ["- iam/policy: `q[1]`, star"]);
    let view = "SELECT group_concat(name || ' ' || coalesce(maybe_used_by, '-'), ',') FROM unused";
    assert!(sql(&copy, view).unwrap().contains("star -"));
    let copy = Copy::write("ask-itself-but", vec![wide], Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(section(&text, none), ["- iam/policy: wide"]);
    assert!(sql(&copy, view).unwrap().contains("wide -"));
}

/// A bracket has a meaning in SQLite's patterns, and none in those of AWS.
#[test]
fn a_bracket_in_an_exception_is_only_a_bracket() {
    let mut role = resource("iam", "role", "app");
    let detail = "sqs:Send NotResource: arn:aws:sqs:::queue/q[1]*";
    grant(&mut role, ALL_BUT, "x", detail);
    let queues = ["q1", "q[1]"].map(|name| resource("sqs", "queue", name));
    let mut all = vec![role];
    all.extend(queues);
    let copy = Copy::write("ask-bracket", all, Status::Ok);
    let view = "SELECT name FROM unused WHERE type = 'queue' AND maybe_used_by IS NULL";
    let text = sql(&copy, view).unwrap();
    assert!(
        text.contains("q[1]") && text.contains("\n1 row\n"),
        "{text}"
    );
    let text = open(&copy).unused(Some("queue")).unwrap();
    assert_eq!(section(&text, MAYBE), ["- sqs/queue: q1"]);
}

#[test]
fn what_is_left_behind_shows_without_any_resource_of_that_service() {
    let copy = Copy::write(
        "ask-left-alone",
        vec![resource("sqs", "queue", "q")],
        Status::Ok,
    );
    let row = "INSERT INTO coverage VALUES
        ('lambda', 'r', 'ListTriggers', 'gone', 'left_behind', 'the function does not exist', 0)";
    copy.db().execute(row, []).unwrap();
    for kind in [None, Some("lambda"), Some("function")] {
        let text = open(&copy).unused(kind).unwrap();
        assert!(text.contains("- lambda:ListTriggers for gone: "), "{text}");
    }
}

#[test]
fn unused_leaves_out_what_aws_says_is_in_use() {
    let mut busy = interface("eni-busy", "sg-1", "ELB app/web/1");
    busy.config["DescribeNetworkInterfaces"]["status"] = json!("in-use");
    let mut free = interface("eni-free", "sg-1", "");
    free.config["DescribeNetworkInterfaces"]["status"] = json!("available");
    let unknown = resource("ec2", "network-interface", "eni-unknown");
    let mut made_by_aws = resource("iam", "role", "AWSServiceRoleForSupport");
    made_by_aws.arn = Some("arn:aws:iam::1:role/aws-service-role/support/AWSServiceRole".into());
    let all = vec![busy, free, unknown, made_by_aws];
    let copy = Copy::write("ask-in-use", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert!(!text.contains("eni-busy"), "{text}");
    assert!(!text.contains("AWSServiceRole"), "{text}");
    assert!(text.contains("eni-free"), "{text}");
    assert!(text.contains("eni-unknown"), "{text}");
}

#[test]
fn unused_names_types_that_are_not_read_next_to_those_that_are() {
    let copy = Copy::write(
        "ask-unused-unread",
        vec![resource("apigatewayv2", "domain-name", "a")],
        Status::Ok,
    );
    let types = r#"INSERT INTO meta VALUES ('not_read', '{"apigateway/private-domain-name": 1}')"#;
    copy.db().execute(types, []).unwrap();
    let text = open(&copy).unused(Some("domain-name")).unwrap();
    assert!(
        text.contains("This account has 1 of apigateway/private-domain-name"),
        "{text}"
    );
}

#[test]
fn what_people_reach_by_an_address_is_not_called_unused() {
    let all = vec![
        resource("apigateway", "rest-api", "api"),
        resource("cloudfront", "distribution", "site"),
        resource("apigatewayv2", "domain-name", "api.other.com"),
        resource("route53", "hosted-zone", "shop.com."),
        resource("iam", "user", "ann"),
    ];
    let copy = Copy::write("ask-address", all, Status::Ok);
    for name in [
        "rest-api/api",
        "distribution/site",
        "domain-name/api.other.com",
        "hosted-zone/shop.com.",
    ] {
        let text = used_by(&copy, name);
        let line = "Used by: nothing found, but programs may know its address\n";
        assert!(text.contains(line), "{text}");
    }
    let line = "Used by: nothing found, but someone may log in as this user\n";
    assert!(used_by(&copy, "ann").contains(line));
}

/// AWS services give themselves a grant on a key, which names what they encrypt with it.
#[test]
fn a_key_that_names_what_it_encrypts_is_no_use_of_it() {
    let mut key = resource("kms", "key", "main");
    let mut cluster = resource("eks", "cluster", "tools");
    let mut repository = resource("ecr", "repository", "old");
    let role = resource("iam", "role", "app");
    // The policy of a key also names who may use it. That does say something about the role.
    for named in [&cluster, &repository, &role] {
        link(&mut key, "mentions", named.arn.as_deref().unwrap());
    }
    for encrypted in [&mut cluster, &mut repository] {
        link(encrypted, "encrypted_by", key.arn.as_deref().unwrap());
    }
    let copy = Copy::write(
        "ask-key-names",
        vec![key, cluster, repository, role],
        Status::Ok,
    );
    let text = open(&copy).unused(None).unwrap();
    let none = "Nothing in this copy uses these:";
    assert_eq!(section(&text, none), ["- ecr/repository: old"], "{text}");
    assert!(text.contains("- eks/cluster: tools"), "{text}");
    assert!(!text.contains("iam/role"), "{text}");
    assert!(!text.contains("kms/key"), "{text}");
}

/// No link leads to a rule, but its schedule or an event starts it.
#[test]
fn rules_that_are_on_are_not_called_unused() {
    let rule = |name: &str, answer: serde_json::Value| {
        let mut rule = resource("events", "rule", name);
        rule.config.insert("ListRules".into(), answer);
        rule
    };
    let pattern = json!({"source": ["shop"]});
    let all = vec![
        rule("paid", json!({"State": "ENABLED", "EventPattern": pattern})),
        rule(
            "nightly",
            json!({"State": "ENABLED", "ScheduleExpression": "rate(1 day)"}),
        ),
        rule("off", json!({"State": "DISABLED", "EventPattern": pattern})),
    ];
    let copy = Copy::write("ask-rules-on", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    let title = "Events or a schedule start these, so do not call them unused:";
    assert_eq!(section(&text, title), ["- events/rule: nightly, paid"]);
    let none = "Nothing in this copy uses these:";
    assert_eq!(section(&text, none), ["- events/rule: off"]);
    // The other answers say the same.
    for name in ["nightly", "paid", "off"] {
        let is_on = name != "off";
        let doubt = ", but events or its schedule start it";
        let summary = format!("aws/000000000000/us-east-1/events/rule/{name}/summary.md");
        for text in [
            used_by(&copy, &format!("rule/{name}")),
            show(&copy, &format!("rule/{name}")),
            copy.read(&summary),
        ] {
            assert_eq!(text.contains(doubt), is_on, "{text}");
        }
    }
    let view = sql(
        &copy,
        "SELECT name, maybe_used_by FROM unused ORDER BY name",
    )
    .unwrap();
    let rows =
        "\nnightly | `events or its schedule`\noff | null\npaid | `events or its schedule`\n";
    assert!(view.contains(rows), "{view}");
}

fn with_config(mut resource: RawResource, config: &serde_json::Value) -> RawResource {
    resource.config = config.as_object().unwrap().clone();
    resource
}

/// A schedule that is on starts by itself, and so does a Firehose stream that fetches its data.
#[test]
fn what_starts_by_itself_is_not_called_unused() {
    let schedule = |name: &str, state: &str| {
        let answer = json!({"ListSchedules": {"State": state}});
        with_config(resource("scheduler", "schedule", name), &answer)
    };
    let stream = |name: &str, from: &str| {
        let answer = json!({"DeliveryStreamDescription": {"DeliveryStreamType": from}});
        let stream = resource("firehose", "delivery-stream", name);
        with_config(stream, &json!({"DescribeDeliveryStream": answer}))
    };
    let all = vec![
        schedule("nightly", "ENABLED"),
        schedule("paused", "DISABLED"),
        stream("from-kinesis", "KinesisStreamAsSource"),
        stream("from-programs", "DirectPut"),
        // The call that says it did not work.
        resource("firehose", "delivery-stream", "unknown"),
        resource("scheduler", "schedule-group", "default"),
        resource("scheduler", "schedule-group", "empty"),
    ];
    let copy = Copy::write("ask-self-started", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    let title = "Events or a schedule start these, so do not call them unused:";
    assert_eq!(
        section(&text, title),
        [
            "- firehose/delivery-stream: from-kinesis",
            "- scheduler/schedule: nightly"
        ]
    );
    assert_eq!(
        section(&text, "Nothing in this copy uses these:"),
        [
            "- firehose/delivery-stream: from-programs, unknown",
            "- scheduler/schedule: paused",
            "- scheduler/schedule-group: empty"
        ]
    );
    for (name, is_on) in [("nightly", true), ("paused", false), ("from-kinesis", true)] {
        let doubt = ", but events or its schedule start it";
        assert_eq!(used_by(&copy, name).contains(doubt), is_on, "{name}");
    }
}

/// An alarm about a queue says nothing about whether anybody uses the queue. The same is true for what
/// scales a table.
#[test]
fn alarms_and_scaling_are_no_use() {
    let about = |mut from: RawResource, kind: &str, to: &str| {
        link(&mut from, kind, to);
        from
    };
    let alarm = |name: &str| resource("cloudwatch", "alarm", name);
    let scaling = |kind: &str, name: &str| resource("application-autoscaling", kind, name);
    let table = "arn:aws:dynamodb:::table/orders";
    let mut slow = about(alarm("slow"), "watches", "arn:aws:sqs:::queue/jobs");
    link(&mut slow, "invokes", "arn:aws:sns:::topic/on-call");
    let all = vec![
        slow,
        about(alarm("old"), "watches", "gone-queue"),
        // It watches something that cloudlore has no rule for.
        alarm("own-metric"),
        about(
            resource("cloudwatch", "composite-alarm", "all"),
            "watches",
            "arn:aws:cloudwatch:::alarm/slow",
        ),
        resource("cloudwatch", "metric-stream", "metrics"),
        about(scaling("scalable-target", "table/orders"), "scales", table),
        about(scaling("scalable-target", "table/gone"), "scales", "gone"),
        about(scaling("scaling-policy", "busy"), "scales", table),
        scaling("scaling-policy", "of-something-else"),
        scaling("scheduled-action", "at-night"),
        resource("sqs", "queue", "jobs"),
        resource("sns", "topic", "on-call"),
        resource("dynamodb", "table", "orders"),
        about(alarm("cpu"), "watches", "arn:aws:rds:::db-cluster/main"),
        resource("rds", "db-cluster", "main"),
        about(alarm("cpu-2"), "watches", "arn:aws:rds:::db-cluster/in-use"),
        about(
            resource("lambda", "function", "app"),
            "mentions",
            "arn:aws:rds:::db-cluster/in-use",
        ),
        resource("rds", "db-cluster", "in-use"),
    ];
    let copy = Copy::write("ask-alarms", all, Status::Ok);
    let text = open(&copy).unused(None).unwrap();
    assert_eq!(
        section(&text, "Nothing in this copy uses these:"),
        [
            "- dynamodb/table: orders",
            "- lambda/function: app",
            "- sqs/queue: jobs"
        ]
    );
    assert_eq!(
        section(&text, GONE),
        [
            "- application-autoscaling/scalable-target/table/gone: gone",
            "- cloudwatch/alarm/old: gone-queue"
        ]
    );
    assert!(!text.contains("own-metric"), "{text}");
    // They are still shown, because they make no sense without it.
    let text = used_by(&copy, "dynamodb/table/orders");
    assert_eq!(
        section(&text, "Used by:"),
        [
            "- scales: application-autoscaling/scalable-target/table/orders, \
          application-autoscaling/scaling-policy/busy"
        ]
    );
    // So they do not take away the doubt.
    for (name, doubt) in [
        ("dynamodb/table/orders", "nothing found"),
        (
            "rds/db-cluster/main",
            "nothing found, but programs may know its address",
        ),
    ] {
        let line = format!("None of these is a use. Other than that: {doubt}\n");
        let text = used_by(&copy, name);
        assert!(text.contains(&line), "{text}");
        assert!(show(&copy, name).contains(&line), "{name}");
    }
    assert!(!used_by(&copy, "topic/on-call").contains("None of these"));
    assert!(!used_by(&copy, "rds/db-cluster/in-use").contains("None of these"));
    let text = used_by(&copy, "alarm/slow");
    let all = "- watches: cloudwatch/composite-alarm/all, sqs/queue/jobs";
    assert_eq!(section(&text, "Used by:"), [all]);
    // A composite alarm needs it, and nobody asks whether an alarm or a policy is used.
    for name in ["alarm/slow", "scaling-policy/busy"] {
        assert!(!used_by(&copy, name).contains("None of these"), "{name}");
    }
}

/// `used-by` and `unused` have to say the same.
#[test]
fn own_nodes_and_parts_are_no_use_for_used_by_either() {
    let about = |mut from: RawResource, kind: &str, to: &str| {
        link(&mut from, kind, to);
        from
    };
    let vpc = "arn:aws:ec2:::vpc/main";
    let mut routes = about(resource("ec2", "route-table", "public"), "in_network", vpc);
    link(
        &mut routes,
        "routes_to",
        "arn:aws:ec2:::internet-gateway/out",
    );
    let all = vec![
        resource("rds", "db-cluster", "orders"),
        about(
            resource("rds", "db-instance", "orders-1"),
            "member_of",
            "arn:aws:rds:::db-cluster/orders",
        ),
        resource("ec2", "vpc", "main"),
        routes,
        about(
            resource("ec2", "internet-gateway", "out"),
            "attached_to",
            vpc,
        ),
    ];
    let copy = Copy::write("ask-own-nodes", all, Status::Ok);
    let unused = open(&copy).unused(None).unwrap();
    for (name, shown) in [("db-cluster/orders", "orders"), ("vpc/main", "main")] {
        assert!(unused.contains(shown), "{unused}");
        let text = used_by(&copy, name);
        assert!(text.contains("None of these is a use."), "{text}");
    }
    let text = used_by(&copy, "db-cluster/orders");
    assert!(text.contains("programs may know its address"), "{text}");
}

/// Two APIs can have one name. Neither is gone.
#[test]
fn a_shared_name_is_not_shown_as_gone() {
    let mut alarm = resource("cloudwatch", "alarm", "errors");
    link(&mut alarm, "watches", "shop-api");
    alarm.links.last_mut().unwrap().by_wildcard = true;
    let mut old = resource("cloudwatch", "alarm", "old");
    link(&mut old, "watches", "gone-api");
    let copy = Copy::write("ask-shared-name", vec![alarm, old], Status::Ok);
    let text = show(&copy, "alarm/errors");
    assert!(text.contains("- watches: shop-api\n"), "{text}");
    let text = show(&copy, "alarm/old");
    assert!(
        text.contains("- watches: gone-api (not in this copy)\n"),
        "{text}"
    );
    let text = copy.read("COVERAGE.md");
    let (gone, open) = text
        .split("## Links to things that were not collected")
        .nth(1)
        .unwrap()
        .split_once("## Links with a wildcard")
        .unwrap();
    assert!(
        gone.contains("gone-api") && !gone.contains("shop-api"),
        "{text}"
    );
    assert!(open.contains("shop-api"), "{text}");
}
