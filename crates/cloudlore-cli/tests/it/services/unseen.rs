//! What the answers say about uses that no call returns.

use super::{query, xml};
use crate::common::FakeAws;
use serde_json::{Value, json};

/// Neither the published versions of a function nor its image are read, so `unused` has to say so
/// about a role and a repository.
#[test]
fn unused_says_what_can_use_something_unseen() {
    let home = crate::common::TempDir::new();
    let aws = FakeAws::start(|call, _| match call {
        "ListInstanceProfiles" => xml(call, ""),
        "GetAccountAuthorizationDetails" => xml(
            call,
            "<RoleDetailList><member><RoleName>app</RoleName>\
             <Arn>arn:aws:iam::111122223333:role/app</Arn></member></RoleDetailList>",
        ),
        "DescribeRepositories" => {
            let arn = "arn:aws:ecr:us-east-1:111122223333:repository/shop";
            let shop = json!({"repositoryName": "shop", "repositoryArn": arn});
            (200, json!({"repositories": [shop]}).to_string())
        }
        "/2015-03-31/functions" => (
            200,
            json!({"Functions": [{"FunctionName": "f",
                "FunctionArn": "arn:aws:lambda:us-east-1:111122223333:function:f"}]})
            .to_string(),
        ),
        _ => (200, "{}".to_owned()),
    });
    let done = crate::common::sync_only("lambda,iam,ecr", home.path(), &aws.url);
    assert!(done.status.success(), "{done:?}");
    let output = crate::common::cloudlore(home.path(), &aws.url)
        .args(["sql", "SELECT reason FROM use_not_read", "--from", "out"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Published versions of a function"), "{text}");
    assert!(text.contains("image that a function runs"), "{text}");
}

/// What belongs to a cluster can only be left out if there is one.
#[test]
fn a_reason_about_parts_needs_something_that_has_them() {
    for has_cluster in [false, true] {
        let home = crate::common::TempDir::new();
        let arn = "arn:aws:ecs:us-east-1:111122223333:cluster/shop";
        let aws = FakeAws::start(move |call, _| match call {
            "ListClusters" if has_cluster => (200, json!({"clusterArns": [arn]}).to_string()),
            "DescribeClusters" => {
                let shop = json!({"clusterArn": arn, "clusterName": "shop"});
                (200, json!({"clusters": [shop]}).to_string())
            }
            _ => (200, "{}".to_owned()),
        });
        let done = crate::common::sync_only("ecs,eks,dynamodb", home.path(), &aws.url);
        assert!(done.status.success(), "{done:?}");
        let output = crate::common::cloudlore(home.path(), &aws.url)
            .args(["sql", "SELECT DISTINCT reason FROM use_not_read"])
            .args(["--from", "out"])
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        for of_a_cluster in [
            "Daemons, which run",
            "Past versions of services",
            "Express services",
        ] {
            assert_eq!(
                text.contains(of_a_cluster),
                has_cluster,
                "{of_a_cluster}: {text}"
            );
        }
        for no_parent in [
            "Versions of a task definition",
            "Argo CD",
            "Auto scaling of tables",
        ] {
            assert!(!text.contains(no_parent), "{no_parent}: {text}");
        }
        // These can exist without a cluster.
        for alone in ["ECS gateways", "The task definitions of daemons"] {
            assert!(text.contains(alone), "{alone}: {text}");
        }
    }
}

/// With the reasons that cloudlore really has. The account has snapshots, and only they use the key.
#[test]
fn the_answer_about_a_key_names_the_snapshots_of_the_account() {
    let home = crate::common::TempDir::new();
    let at = |rest: &str| format!("arn:aws:{rest}").replace("::", ":us-east-1:111122223333:");
    let key = json!({"Keys": [{"KeyId": "k1", "KeyArn": at("kms::key/k1")}]});
    let aws = FakeAws::start(move |call, _| match call {
        "ListKeys" => (200, key.to_string()),
        "DescribeKey" => (
            200,
            json!({"KeyMetadata": {"KeyId": "k1", "KeyManager": "CUSTOMER"}}).to_string(),
        ),
        _ if call.starts_with("Describe") => xml(call, ""),
        _ => (200, "{}".to_owned()),
    });
    let one = |n: usize| json!({"ResourceARN": at(&format!("ec2::snapshot/snap-{n}")), "Tags": []});
    let all: Vec<Value> = (0..40).map(one).collect();
    aws.answer_tags(200, &json!({ "ResourceTagMappingList": all }));
    let done = crate::common::sync_only("kms,ec2", home.path(), &aws.url);
    assert!(done.status.success(), "{done:?}");
    for (command, name) in [("used-by", "key/k1"), ("unused", "key")] {
        let output = crate::common::cloudlore(home.path(), &aws.url)
            .args([command, name, "--from", "out"])
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let first = text.lines().find(|line| line.starts_with("Not read"));
        let expected = "Snapshots, and the KMS keys that encrypt them, are not shown.";
        assert!(first.is_some_and(|line| line.contains(expected)), "{text}");
    }
}

/// All plans together have more than fifty reasons for a role. Those about something that the account
/// has come first.
#[test]
fn a_copy_of_all_services_names_what_can_use_a_role_here() {
    let home = crate::common::TempDir::new();
    let aws = FakeAws::start(|call, _| match call.split('?').next().unwrap() {
        "ListRoles" => xml(
            call,
            "<Roles><member><Arn>arn:aws:iam::111122223333:role/worker</Arn></member></Roles>",
        ),
        "GetAccountAuthorizationDetails" => xml(
            call,
            "<RoleDetailList><member><RoleName>worker</RoleName>\
             <Arn>arn:aws:iam::111122223333:role/worker</Arn></member></RoleDetailList>",
        ),
        "/2015-03-31/functions" | "/2015-03-31/functions/" => {
            let arn = "arn:aws:lambda:us-east-1:111122223333:function:tools";
            let tools = json!({"FunctionName": "tools", "FunctionArn": arn});
            (200, json!({ "Functions": [tools] }).to_string())
        }
        "/clusters" => (200, json!({"clusters": ["c"]}).to_string()),
        "/clusters/c" => {
            let arn = "arn:aws:eks:us-east-1:111122223333:cluster/c";
            let cluster = json!({"name": "c", "arn": arn});
            (200, json!({ "cluster": cluster }).to_string())
        }
        _ => (400, "{}".to_owned()),
    });
    let done = crate::common::cloudlore(home.path(), &aws.url)
        .args(["sync", "--out", "out", "--test-allowlist"])
        .arg(crate::common::workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    let ask = |args: &[&str]| {
        let output = crate::common::cloudlore(home.path(), &aws.url)
            .args(args)
            .args(["--from", "out"])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    let all = ask(&["find"]);
    for here in ["- eks/cluster 1\n", "- lambda/function 1\n"] {
        assert!(all.contains(here), "{all} {done:?}");
    }
    for question in [
        ["used-by", "role/worker"],
        ["show", "role/worker"],
        ["unused", "role"],
    ] {
        let text = ask(&question);
        for reason in ["Published versions of a function", "config map aws-auth"] {
            assert_eq!(text.matches(reason).count(), 1, "{question:?}: {text}");
        }
        let more = text.lines().find(|line| line.starts_with("And ")).unwrap();
        let count = more.split(' ').nth(1).unwrap().parse::<usize>().unwrap();
        let shown = text.matches("Not read").count();
        let rows = ask(&["sql", more.split('"').nth(1).unwrap()]);
        // One more says that this copy is incomplete.
        let expected = format!("\n{} rows", count + shown + 1);
        assert!(rows.contains(&expected), "{expected}: {rows}");
    }
}

/// The config map inside an EKS cluster can give roles and users access, and no call returns it.
#[test]
fn the_config_map_of_a_cluster_can_name_roles_and_users() {
    for mode in ["CONFIG_MAP", "API_AND_CONFIG_MAP"] {
        let home = crate::common::TempDir::new();
        let aws = FakeAws::start(move |call, _| match call.split('?').next().unwrap() {
            "ListInstanceProfiles" => xml(call, ""),
            "ListRoles" => xml(
                call,
                "<Roles><member><Arn>arn:aws:iam::111122223333:role/admin</Arn></member></Roles>",
            ),
            "GetAccountAuthorizationDetails" => xml(
                call,
                "<RoleDetailList><member><RoleName>admin</RoleName>\
                 <Arn>arn:aws:iam::111122223333:role/admin</Arn></member></RoleDetailList>\
                 <UserDetailList><member><UserName>ann</UserName>\
                 <Arn>arn:aws:iam::111122223333:user/ann</Arn></member></UserDetailList>",
            ),
            "/clusters" => (200, json!({"clusters": ["c"]}).to_string()),
            "/clusters/c" => {
                let cluster = json!({"name": "c",
                    "arn": "arn:aws:eks:us-east-1:111122223333:cluster/c",
                    "accessConfig": {"authenticationMode": mode}});
                (200, json!({ "cluster": cluster }).to_string())
            }
            "/clusters/c/access-entries" if mode == "CONFIG_MAP" => {
                (400, json!({"code": "InvalidRequestException"}).to_string())
            }
            _ => (200, "{}".to_owned()),
        });
        let done = crate::common::sync_only("eks,iam", home.path(), &aws.url);
        assert!(done.status.success(), "{done:?}");
        for question in [
            ["used-by", "role/admin"],
            ["used-by", "user/ann"],
            ["used-by", "cluster/c"],
            ["show", "cluster/c"],
            ["unused", "role"],
        ] {
            let output = crate::common::cloudlore(home.path(), &aws.url)
                .args(question)
                .args(["--from", "out"])
                .output()
                .unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("config map"), "{mode} {question:?}: {text}");
        }
    }
}

/// Skipped calls count too, not only what a call leaves out. The same reason is there once.
#[test]
fn what_was_not_read_says_which_types_it_can_use() {
    let aws = FakeAws::start(|call, _| match call {
        "ListInstanceProfiles" | "GetAccountAuthorizationDetails" => xml(call, ""),
        _ => (200, "{}".to_owned()),
    });
    let rows = query(
        "lambda,sfn,sqs",
        &aws,
        "SELECT value FROM meta WHERE key = 'use_not_read'",
        |_| {},
    );
    let all: Vec<Value> = serde_json::from_str(&rows[0]).unwrap();
    let with = |text: &str| -> Vec<&Value> {
        let has = |one: &&Value| one["reason"].as_str().unwrap().contains(text);
        all.iter().filter(has).collect()
    };
    let versions = with("Published versions of a function");
    assert_eq!(versions.len(), 1, "{rows:?}");
    let kinds = versions[0]["types"].as_array().unwrap();
    assert!(kinds.contains(&json!("iam/role")), "{rows:?}");
    assert_eq!(
        with("The key that encrypts an activity")[0]["types"],
        json!(["kms/key"])
    );
    // In the order of the plans.
    let position = |text: &str| all.iter().position(|one| one == with(text)[0]);
    assert!(position("Published versions of a function") < position("encrypts an activity"));
    let none = query(
        "sqs",
        &aws,
        "SELECT value FROM meta WHERE key = 'use_not_read'",
        |_| {},
    );
    assert!(none.is_empty(), "{none:?}");
}

/// With few matches, a wildcard becomes a link to each. That is still no sign of use.
#[test]
fn a_wildcard_with_few_matches_is_not_a_use() {
    let account = "arn:aws:sqs:us-east-1:111122223333";
    let aws = FakeAws::start(move |call, input| {
        let queue = |name: &str| format!("https://sqs/1/{name}");
        let body = match call {
            "GetAccountAuthorizationDetails" => {
                let policy = json!({"Statement": [
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": format!("{account}:job*")},
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "arn:aws:sqs:*:*:named"},
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111122223333:role/ap*"},
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": format!("{account}:exac*"),
                     "Condition": {"ArnEquals": {"aws:SourceArn": format!("{account}:exact")}}},
                ]});
                return xml(
                    call,
                    &format!(
                        "<RoleDetailList><member><RoleName>app</RoleName>\
                     <Arn>arn:aws:iam::111122223333:role/app</Arn><RolePolicyList><member>\
                     <PolicyName>p</PolicyName><PolicyDocument>{}</PolicyDocument></member>\
                     </RolePolicyList></member></RoleDetailList>",
                        policy.to_string().replace('"', "&quot;")
                    ),
                );
            }
            "ListInstanceProfiles" => return xml(call, ""),
            "ListQueues" => {
                json!({"QueueUrls": [queue("jobs"), queue("named"), queue("free"), queue("exact")]})
            }
            "GetQueueAttributes" => {
                let name = input["QueueUrl"]
                    .as_str()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap();
                json!({"Attributes": {"QueueArn": format!("{account}:{name}")}})
            }
            _ => json!({}),
        };
        (200, body.to_string())
    });
    let sql = "SELECT name || ' ' || coalesce(maybe_used_by, '-') FROM unused \
        WHERE type IN ('queue', 'role') ORDER BY 1";
    let unused = query("iam,sqs", &aws, sql, |out| {
        let page = |name| {
            let file = format!("aws/111122223333/us-east-1/sqs/queue/{name}/summary.md");
            std::fs::read_to_string(out.join(file)).unwrap()
        };
        assert!(page("jobs").contains("(only by a wildcard)"));
        assert!(!page("named").contains("(only by a wildcard)"));
    });
    assert_eq!(unused, ["app -", "free -", "jobs role app"]);
    let sql = "SELECT t.name || ' ' || l.is_pattern FROM links l \
        JOIN resources t ON t.id = l.to_id WHERE l.kind = 'grants_access_to' ORDER BY 1";
    assert_eq!(
        query("iam,sqs", &aws, sql, |_| {}),
        ["app 1", "exact 1", "jobs 1", "named 0"]
    );
}
