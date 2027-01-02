//! Writes real snapshots and checks the pages in them.

// Clippy's test exception does not cover helper functions in integration tests.
#![allow(clippy::unwrap_used, reason = "a test may stop")]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use cloudlore_core::{RawResource, Status};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde_json::json;

use common::{Copy, link, resource, with};

/// `web` uses `web-sg`, which `db-sg` lets in. Nothing uses `old-sg` except itself.
fn small_account() -> Vec<RawResource> {
    let mut db = resource("rds", "db-instance", "orders-db");
    db.config.insert(
        "DescribeDBInstances".into(),
        json!({"Engine": "postgres", "PubliclyAccessible": "false"}),
    );
    db.summary = vec![
        "DescribeDBInstances.Engine".into(),
        "DescribeDBInstances.PubliclyAccessible".into(),
    ];
    link(
        &mut db,
        "protected_by",
        "arn:aws:ec2:::security-group/db-sg",
    );
    let mut web = with(
        resource("ec2", "instance", "web"),
        json!({"Type": "t3.micro", "Tags": {"team": "blue"}}),
        &["Get.Type"],
    );
    link(
        &mut web,
        "protected_by",
        "arn:aws:ec2:::security-group/web-sg",
    );
    link(&mut web, "grants_access_to", "arn:aws:s3:::*");
    link(&mut web, "mentions", "arn:aws:rds:::db-instance/orders-db");
    link(&mut web, "mentions", "arn:aws:s3:::gone");
    let mut db_sg = resource("ec2", "security-group", "db-sg");
    link(
        &mut db_sg,
        "allows_from",
        "arn:aws:ec2:::security-group/web-sg",
    );
    let mut old_sg = resource("ec2", "security-group", "old-sg");
    link(
        &mut old_sg,
        "allows_from",
        "arn:aws:ec2:::security-group/old-sg",
    );
    let used = resource("ec2", "security-group", "web-sg");
    vec![db, web, db_sg, old_sg, used]
}

/// Removes code spans, where Markdown has no meaning, and returns the rest.
fn without_code(line: &str) -> String {
    let parts: Vec<&str> = line.split('`').collect();
    assert!(parts.len() % 2 == 1, "open code span: {line}");
    parts.into_iter().step_by(2).collect()
}

/// Checks every line of a page, and that every link leads to something inside the copy.
fn check_page(out: &Path, page: &Path) -> usize {
    let root = out.canonicalize().unwrap();
    let mut links = 0;
    let text = fs::read_to_string(page).unwrap();
    // Only AGENTS.md has code blocks, and they hold nothing from AWS.
    let text: String = text.split("```").step_by(2).collect();
    for line in text.lines() {
        let line = without_code(line);
        assert!(!line.contains(['<', '>', '&']), "HTML: {line}");
        assert!(!line.contains("://") && !line.contains("www."), "{line}");
        for part in line.split("](").skip(1) {
            let target = part.split(')').next().unwrap();
            let target = page.parent().unwrap().join(target).canonicalize();
            assert!(target.unwrap().starts_with(&root), "{line}");
            links += 1;
        }
    }
    links
}

#[test]
fn hostile_text_cannot_leave_its_line_cell_or_folder() {
    let attacks = [
        "a](http://evil.example) [b",
        "[x]: http://evil.example",
        "https://evil.example",
        "<script>alert(1)</script>",
        "a\n# Heading\n| x | y |",
        "a | b \\| c",
        "```\n<b>\n```",
        "`<b>`",
        "``",
        "../../../../../../escape",
        "a\u{2028}# b\r- c",
        "",
    ];
    let mut all: Vec<RawResource> = Vec::new();
    for attack in attacks {
        let mut hostile = with(
            resource("ec2", "instance", attack),
            json!({"Value": attack, "List": [attack, attack], "Tags": {attack: attack}}),
            &["Get.Value", "Get.List"],
        );
        // Regions can come from an answer.
        hostile.region = "../../../../escape".into();
        for other in attacks {
            link(
                &mut hostile,
                "mentions",
                &format!("arn:aws:ec2:::instance/{other}"),
            );
        }
        link(&mut hostile, "runs", &format!("{attack} is not here"));
        all.push(hostile);
    }
    let copy = Copy::write("hostile", all, Status::Ok);
    assert_eq!(
        fs::read_dir(copy.out().parent().unwrap()).unwrap().count(),
        1
    );

    let service = fs::read_dir(copy.out().join("aws/000000000000"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("ec2"))
        .next()
        .unwrap();
    let index = service.join("index.md");
    assert_eq!(check_page(&copy.out(), &index), attacks.len());
    let text = fs::read_to_string(&index).unwrap();
    assert_eq!(text.lines().count(), 4 + attacks.len(), "{text}");
    for row in text.lines().skip(2) {
        // Six borders. Other pipes are escaped, and so are backslashes before them.
        let borders = row.replace("\\\\", "").replace("\\|", "");
        assert_eq!(borders.matches('|').count(), 6, "{row}");
    }

    let mut summaries = 0;
    for folder in fs::read_dir(service.join("instance")).unwrap() {
        let page = folder.unwrap().path().join("summary.md");
        // config.json, and up to 10 links of a kind in each direction.
        assert_eq!(check_page(&copy.out(), &page), 21);
        let text = fs::read_to_string(&page).unwrap();
        let headings = text.lines().filter(|line| line.starts_with('#')).count();
        assert_eq!(headings, 3, "{text}");
        for line in text.lines().filter(|line| !line.is_empty()) {
            assert!(line.starts_with("# ") || line.starts_with("## ") || line.starts_with("- "));
        }
        summaries += 1;
    }
    assert_eq!(summaries, attacks.len());
    // Links to COVERAGE.md and to the one index.
    assert_eq!(check_page(&copy.out(), &copy.out().join("AGENTS.md")), 2);
    assert!(copy.read("AGENTS.md").lines().count() <= 120);
    assert_eq!(check_page(&copy.out(), &copy.out().join("COVERAGE.md")), 0);
    let coverage = copy.read("COVERAGE.md");
    assert!(!coverage.contains("\n# Heading"));
}

#[test]
fn pages_show_settings_and_links() {
    let copy = Copy::write("small", small_account(), Status::Ok);
    let ec2 = "aws/000000000000/us-east-1/ec2";
    assert_eq!(
        copy.read(&format!("{ec2}/instance/web/summary.md")),
        "# web\n\n\
         - Type: ec2 instance in us-east-1\n\
         - ARN: arn:aws:ec2:::instance/web\n\
         - Settings: Type=t3.micro\n\
         - Tags: team=blue\n\
         - All settings: [config.json](config.json)\n\n\
         ## Uses (4)\n\n\
         - grants_access_to: `arn:aws:s3:::*` (covers many)\n\
         - mentions: db-instance [orders-db](../../../rds/db-instance/orders-db/)\n\
         - mentions: arn:aws:s3:::gone (not collected)\n\
         - protected_by: security-group [web-sg](../../security-group/web-sg/)\n\n\
         ## Used by (0)\n\n\
         Nothing found.\n"
    );
    let index = copy.read(&format!("{ec2}/index.md"));
    assert!(index.contains("| instance | [web](instance/web/) | Type=t3.micro | 4 | 0 |\n"));
    assert!(index.contains("| security-group | [web-sg](security-group/web-sg/) |  | 0 | 2 |\n"));
    for page in ["index.md", "instance/web/summary.md"] {
        check_page(&copy.out(), &copy.out().join(ec2).join(page));
    }
}

#[test]
fn long_lists_are_cut_and_the_query_gets_the_rest() {
    let mut all = vec![resource("ec2", "security-group", "it's")];
    for number in 0..25 {
        let mut user = resource("ec2", "instance", &format!("i{number}"));
        link(
            &mut user,
            "protected_by",
            "arn:aws:ec2:::security-group/it's",
        );
        // The same link from a second field counts once.
        link(
            &mut user,
            "protected_by",
            "arn:aws:ec2:::security-group/it's",
        );
        user.links[1].source_field = "Get.y".into();
        all.push(user);
    }
    let copy = Copy::write("long", all, Status::Ok);
    let index = copy.read("aws/000000000000/us-east-1/ec2/index.md");
    let row = index.lines().find(|row| row.contains("it's")).unwrap();
    assert!(row.ends_with("| 0 | 25 |"), "{row}");
    let folder = row.split("](").nth(1).unwrap().split(')').next().unwrap();
    let text = copy.read(&format!(
        "aws/000000000000/us-east-1/ec2/{folder}summary.md"
    ));
    assert_eq!(text.matches("- protected_by:").count(), 10);
    let line = text.lines().find(|line| line.contains("Left out")).unwrap();
    assert!(line.starts_with("- Left out: 15 protected_by."), "{line}");
    assert_eq!(rows(&copy.db(), line.split('`').nth(1).unwrap()).len(), 25);
}

/// Runs a query and returns each row as text.
fn rows(db: &Connection, query: &str) -> Vec<String> {
    let mut query = db.prepare(query).unwrap();
    let columns = query.column_count();
    query
        .query_map([], |row| {
            let cell = |i| {
                Ok(match row.get_ref(i)? {
                    ValueRef::Null => None,
                    ValueRef::Integer(number) => Some(number.to_string()),
                    other => Some(other.as_str()?.to_owned()),
                })
            };
            let cells: rusqlite::Result<Vec<Option<String>>> = (0..columns).map(cell).collect();
            Ok(cells?.into_iter().flatten().collect::<Vec<_>>().join(" "))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn every_example_query_works() {
    let copy = Copy::write("queries", small_account(), Status::Denied);
    let guide = copy.read("AGENTS.md");
    let block = guide.split("```sql\n-- ").nth(1).unwrap();
    let queries: BTreeMap<&str, &str> = block
        .split("```")
        .next()
        .unwrap()
        .split("\n-- ")
        .map(|query| query.split_once('\n').unwrap())
        .collect();
    let expected: [(&str, &str, &str, &[&str]); 9] = [
        ("Find a resource", "", "orders", &["orders-db"]),
        (
            "What uses it, and what it uses",
            "security-group",
            "db-sg",
            &["protected_by", "allows_from"],
        ),
        (
            "What uses it, directly or through something else",
            "security-group",
            "web-sg",
            &["db-sg", "orders-db", "web", "web-sg"],
        ),
        (
            "What its policies let it access",
            "instance",
            "web",
            &["arn:aws:s3:::*"],
        ),
        (
            "Whose policies let them access it, also with a wildcard. A `*` for other services is here too, and `cloudlore used-by` leaves it out",
            "security-group",
            "db-sg",
            &[],
        ),
        ("Who gets rights from a policy", "", "none", &[]),
        (
            "Not used by anything in this copy, and not attached to anything in it",
            "security-group",
            "",
            &["old-sg"],
        ),
        ("Read a setting", "", "", &["orders-db false"]),
        (
            "What could not be read. With the status `left_behind`, nothing is missing, but what it belongs to was deleted",
            "",
            "",
            &["ec2 us-east-1 List denied"],
        ),
    ];
    assert_eq!(queries.len(), expected.len());
    for (title, kind, name, wanted) in expected {
        let query = queries[title].replace("TYPE", kind).replace("NAME", name);
        let found = rows(&copy.db(), &query);
        assert_eq!(found.len(), wanted.len(), "{title}: {found:?}");
        for wanted in wanted {
            let hit =
                |row: &String| row.contains(wanted) || row.split(' ').any(|cell| cell == *wanted);
            assert!(found.iter().any(hit), "{title}: {found:?}");
        }
    }
}

/// A service runs a task definition, which has a role in a group of policies.
#[test]
fn access_follows_roles_groups_and_task_definitions() {
    let mut service = resource("ecs", "service", "web");
    link(&mut service, "runs", "arn:aws:ecs:::task-definition/web");
    link(&mut service, "mentions", "arn:aws:iam:::role/other");
    let mut task = resource("ecs", "task-definition", "web");
    link(&mut task, "assumes_role", "arn:aws:iam:::role/web");
    let mut role = resource("iam", "role", "web");
    link(&mut role, "has_policy", "arn:aws:iam:::policy/read");
    link(&mut role, "grants_access_to", "arn:aws:s3:::*");
    let mut other = resource("iam", "role", "other");
    link(&mut other, "grants_access_to", "arn:aws:s3:::secret");
    let mut policy = resource("iam", "policy", "read");
    link(&mut policy, "grants_access_to", "arn:aws:s3:::bucket/files");
    policy.links[0].detail = "s3:GetObject".into();
    let files = resource("s3", "bucket", "files");
    let all = vec![service, task, role, other, policy, files];
    let copy = Copy::write("access", all, Status::Ok);
    let sql = "SELECT actions, to_name, to_ref, policy_type FROM access
        WHERE from_type = 'service' ORDER BY to_ref";
    assert_eq!(
        rows(&copy.db(), sql),
        [
            " arn:aws:s3:::* role",
            "s3:GetObject files arn:aws:s3:::bucket/files policy",
        ]
    );
}

/// The one queue that a policy leaves out must not look like the only one it allows.
#[test]
fn access_by_exclusion_is_not_turned_around() {
    let mut role = resource("iam", "role", "r");
    let except = "sqs:* NotResource: arn:aws:sqs:::queue/jobs, arn:aws:sqs:::queue/more";
    for (kind, to, detail) in [
        (
            "grants_access_to_all_except",
            "arn:aws:sqs:::queue/jobs",
            except,
        ),
        (
            "grants_access_to_all_except",
            "arn:aws:sqs:::queue/more",
            except,
        ),
        (
            "grants_access_to",
            "arn:aws:s3:::bucket/${aws:username}",
            "s3:*",
        ),
    ] {
        link(&mut role, kind, to);
        role.links.last_mut().unwrap().detail = detail.into();
    }
    let queues = ["jobs", "logs"].map(|name| resource("sqs", "queue", name));
    let mut all = vec![role];
    all.extend(queues);
    let copy = Copy::write("except", all, Status::Ok);
    let coverage = copy.read("COVERAGE.md");
    let open = coverage
        .split("## Links with a wildcard or a variable")
        .nth(1);
    assert!(open.unwrap().contains("${aws:username}"), "{coverage}");
    let guide = copy.read("AGENTS.md");
    let query = guide
        .split("-- Whose policies let them access it, also with a wildcard. A `*` for other services is here too, and `cloudlore used-by` leaves it out\n")
        .nth(1);
    let query = query.unwrap().split("\n-- ").next().unwrap();
    for queue in ["jobs", "logs"] {
        let query = query.replace("TYPE", "queue").replace("NAME", queue);
        let mut found = rows(&copy.db(), &query);
        found.sort();
        // One row for both exceptions, and it says what they are.
        assert_eq!(found, [format!("role r {except} * except NotResource  r ")]);
    }
    // To be left out is not a use. To be covered by the rest may be one.
    let query =
        guide.split("-- Not used by anything in this copy, and not attached to anything in it\n");
    let query = query.last().unwrap().split("\n-- ").next().unwrap();
    let unused = rows(&copy.db(), &query.replace("TYPE", "queue"));
    assert_eq!(
        unused,
        [
            "jobs arn:aws:sqs:::queue/jobs",
            "logs arn:aws:sqs:::queue/logs role r"
        ]
    );
}

/// Servers in a cluster do not get the rights of the cluster, and users do get those of a group.
#[test]
fn only_users_have_the_rights_of_their_group() {
    let mut cluster = resource("eks", "cluster", "main");
    link(&mut cluster, "assumes_role", "arn:aws:iam:::role/main");
    let mut role = resource("iam", "role", "main");
    link(&mut role, "grants_access_to", "arn:aws:s3:::*");
    let mut servers = resource("eks", "node-group", "servers");
    link(&mut servers, "member_of", "arn:aws:eks:::cluster/main");
    let mut group = resource("iam", "group", "admins");
    link(&mut group, "grants_access_to", "arn:aws:s3:::*");
    let mut user = resource("iam", "user", "ann");
    link(&mut user, "member_of", "arn:aws:iam:::group/admins");
    let all = vec![cluster, role, servers, group, user];
    let copy = Copy::write("members", all, Status::Ok);
    let sql = "SELECT from_name FROM access ORDER BY from_name, from_type";
    assert_eq!(rows(&copy.db(), sql), ["admins", "ann", "main", "main"]);
}

#[test]
fn what_a_wildcard_allows_may_be_used() {
    let mut role = resource("iam", "role", "app");
    for (to, detail) in [
        ("arn:aws:sqs:::queue/app-*", "sqs:SendMessage"),
        ("*", "dynamodb:GetItem"),
        // These say nothing about use.
        ("*", "*"),
        ("*", "NotAction: iam:*"),
        // Written in another way, and for something inside.
        ("arn:aws:sqs:::queue/other*", "SQS:SendMessage"),
        ("arn:aws:s3:::fi*/*", "s3:GetObject"),
        // Only S3 has nothing but objects behind the first slash.
        (
            "arn:aws:secretsmanager:::secret:*/db",
            "secretsmanager:GetSecretValue",
        ),
        ("arn:aws:s3:::log*/2026/*", "s3:GetObject"),
    ] {
        link(&mut role, "grants_access_to", to);
        role.links.last_mut().unwrap().detail = detail.into();
    }
    // A stack made this queue, and that is not a use.
    let mut stack = resource("cloudformation", "stack", "main");
    link(&mut stack, "contains", "arn:aws:sqs:::queue/third");
    let mut secret = resource("secretsmanager", "secret", "mail");
    secret.arn = Some("arn:aws:secretsmanager:::secret:mail".into());
    let bucket = |name| {
        let mut bucket = resource("s3", "bucket", name);
        bucket.arn = Some(format!("arn:aws:s3:::{name}"));
        bucket
    };
    let mut certificate = resource("acm", "certificate", "www");
    link(&mut certificate, "used_by", "arn:aws:cloudfront:::x");
    let all = vec![
        role,
        certificate,
        resource("acm", "certificate", "old"),
        stack,
        resource("sqs", "queue", "app-jobs"),
        resource("sqs", "queue", "other"),
        resource("sqs", "queue", "third"),
        bucket("files"),
        bucket("logs"),
        bucket("rest"),
        secret,
    ];
    let copy = Copy::write("maybe", all, Status::Ok);
    let sql = "SELECT name, maybe_used_by FROM unused ORDER BY type, name";
    assert_eq!(
        rows(&copy.db(), sql),
        [
            "files role app",
            "logs role app",
            "rest",
            "old",
            "www arn:aws:cloudfront:::x (not in this copy)",
            "app-jobs role app",
            "other role app",
            "third",
            "app",
            "mail",
            "main unknown, because deleting it also deletes what it made"
        ]
    );
    let sql = "SELECT count(*) FROM access WHERE to_ref GLOB 'arn:*'";
    // One for each of the five.
    assert_eq!(rows(&copy.db(), sql), ["5"]);
}

#[test]
fn access_says_which_role_it_is_and_that_something_is_denied() {
    let mut task = resource("ecs", "task-definition", "web");
    for (role, note) in [("app", "for the containers"), ("start", "for ECS")] {
        link(
            &mut task,
            "assumes_role",
            &format!("arn:aws:iam:::role/{role}"),
        );
        task.links.last_mut().unwrap().detail = note.into();
    }
    let mut app = resource("iam", "role", "app");
    link(&mut app, "grants_access_to", "arn:aws:sqs:::queue/jobs");
    link(&mut app, "denies_access_to", "*");
    let mut start = resource("iam", "role", "start");
    link(&mut start, "grants_access_to", "arn:aws:sqs:::queue/jobs");
    let all = vec![task, app, start, resource("sqs", "queue", "jobs")];
    let copy = Copy::write("uses", all, Status::Ok);
    let sql = "SELECT from_name, role_use, to_name, policy_name, denied_by FROM access
        ORDER BY from_type, from_name, role_use";
    assert_eq!(
        rows(&copy.db(), sql),
        [
            "app  jobs app app",
            "start  jobs start ",
            "web for ECS jobs start ",
            "web for the containers jobs app app",
        ]
    );
}

#[test]
fn the_guide_states_age_gaps_and_columns() {
    let copy = Copy::write("guide", small_account(), Status::Denied);
    let guide = copy.read("AGENTS.md");
    assert!(guide.lines().count() <= 120, "{}", guide.lines().count());
    let synced = rows(&copy.db(), "SELECT value FROM meta WHERE key = 'synced_at'");
    assert!(guide.contains(&format!("Synced at: {} (UTC)", synced[0])));
    assert!(guide.contains("Complete: **no**"));
    assert!(guide.contains("(aws/000000000000/us-east-1/rds/index.md) | us-east-1 | 1 |"));
    assert!(guide.contains("No resources in this copy for: kms\n"));
    let unused = copy.read("aws/000000000000/us-east-1/ec2/security-group/db-sg/summary.md");
    assert!(unused.contains("There can be more, because this copy is incomplete.\n"));
    let unused = copy.read("aws/000000000000/us-east-1/ec2/instance/web/summary.md");
    assert!(unused.contains("this copy is incomplete"));

    for table in [
        "resources",
        "links",
        "connections",
        "access",
        "unused",
        "use_not_read",
        "policy_arns",
        "coverage",
        "meta",
    ] {
        let sql = format!("SELECT name FROM pragma_table_info('{table}')");
        let columns: Vec<String> = rows(&copy.db(), &sql)
            .iter()
            .map(|column| format!("`{column}`"))
            .collect();
        let line = format!("- `{table}`: {}", columns.join(", "));
        assert!(guide.contains(&line), "{line}");
    }

    let complete = Copy::write("complete", small_account(), Status::Ok);
    let guide = complete.read("AGENTS.md");
    assert!(guide.contains("- Regions read: us-east-1\n"), "{guide}");
    assert!(guide.contains("- Every planned call worked. Other regions"));
}

/// A summary is short, because there can be thousands. The reason is in the page of the service.
#[test]
fn pages_say_what_can_use_something_unseen() {
    let reason = "Published versions are not read. They can have a role of their own.";
    let unseen = serde_json::json!([{ "types": ["iam/role"], "reason": reason }]).to_string();
    let all = || {
        vec![
            resource("iam", "role", "app"),
            resource("iam", "user", "ann"),
            resource("sqs", "queue", "jobs"),
            resource("cloudfront", "distribution", "site"),
        ]
    };
    let meta = [("use_not_read", unseen.as_str())];
    let copy = Copy::write_with("pages-unseen", all(), Status::Ok, &meta);
    let summary = |copy: &Copy, path: &str| {
        let text = copy.read(&format!("aws/000000000000/us-east-1/{path}/summary.md"));
        text.split("## Used by (0)\n\n").nth(1).unwrap().to_owned()
    };
    for (path, expected) in [
        (
            "iam/role/app",
            "Nothing found, but not all use of this type is read, see [index.md](../../index.md).\n",
        ),
        (
            "iam/user/ann",
            "Nothing found, but someone may log in as this user.\n",
        ),
        ("sqs/queue/jobs", "Nothing found.\n"),
        (
            "cloudfront/distribution/site",
            "Nothing found, but programs may know its address.\n",
        ),
    ] {
        assert_eq!(summary(&copy, path), expected, "{path}");
    }
    let index = copy.read("aws/000000000000/us-east-1/iam/index.md");
    assert!(
        index.contains(&format!("\nNot read, for iam/role: {reason}\n")),
        "{index}"
    );
    let index = copy.read("aws/000000000000/us-east-1/sqs/index.md");
    assert!(!index.contains("Not read"), "{index}");
    let guide = copy.read("AGENTS.md");
    assert!(guide.contains("With a text in `not_read`"), "{guide}");
    let own = guide.find("`cloudlore sql ").unwrap();
    assert!(own < guide.find("`sqlite3 -readonly").unwrap(), "{guide}");

    let meta = [("services_not_read", r#"["ecs"]"#)];
    let copy = Copy::write_with("pages-only", all(), Status::Denied, &meta);
    assert_eq!(
        summary(&copy, "sqs/queue/jobs"),
        "Nothing found, but this copy is incomplete and some services were not read.\n"
    );
}

/// `iam:ListRoles` in the copy failed for example, and `ec2:List` in every test copy with a gap.
#[test]
fn a_summary_names_the_gaps_of_its_resource_first() {
    let types = [(
        "types_read",
        r#"{"ec2/instance": ["List"], "ec2/volume": []}"#,
    )];
    let all = vec![
        resource("ec2", "instance", "web"),
        resource("ec2", "volume", "disk"),
    ];
    let copy = Copy::write_with("pages-gaps", all, Status::Denied, &types);
    let text = copy.read("aws/000000000000/us-east-1/ec2/instance/web/summary.md");
    assert!(
        text.contains("# web\n\n- NOT READ for this resource, so unknown: List denied\n"),
        "{text}"
    );
    let text = copy.read("aws/000000000000/us-east-1/ec2/volume/disk/summary.md");
    assert!(!text.contains("NOT READ"), "{text}");
}

#[test]
fn coverage_names_what_the_copy_does_not_have() {
    let meta = [
        ("region", "eu-west-1"),
        (
            "not_read",
            r#"{"ec2/vpc-endpoint": 1, "x\n# y|z/a": 2, "bad": "text"}"#,
        ),
        (
            "not_found",
            r#"["arn:aws:sqs:eu-west-1:1:gone", 5, "a\n# b"]"#,
        ),
    ];
    let copy = Copy::write_with("not-read", small_account(), Status::Ok, &meta);
    let text = copy.read("COVERAGE.md");
    for expected in [
        "Every planned call worked.\n",
        "Only the services listed here were checked, in eu-west-1. Other",
        "that have or had tags",
        "\n| ec2/vpc-endpoint | 1 |\n| `x # y\\|z/a` | 2 |\n",
        "deleted recently, or cloudlore missed them",
        "\n- arn:aws:sqs:eu-west-1:1:gone\n- `a # b`\n",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    assert!(!text.contains("bad"), "{text}");
    assert!(!text.lines().any(|line| line.starts_with("# b")), "{text}");

    // An older copy has neither, and one of them can be broken.
    for (number, broken) in ["", "{", "[1]", "null", "7"].into_iter().enumerate() {
        let meta = [("not_read", broken), ("not_found", "{}")];
        let copy = Copy::write_with(&format!("broken-{number}"), Vec::new(), Status::Ok, &meta);
        let text = copy.read("COVERAGE.md");
        assert!(!text.contains("tags"), "{broken}: {text}");
        assert!(!text.contains("deleted recently"), "{broken}: {text}");
    }
}

#[test]
fn the_guide_explains_every_kind_in_the_link_rules() {
    let copy = Copy::write("kinds", Vec::new(), Status::Ok);
    let guide = copy.read("AGENTS.md");
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/links");
    let mut checked = 0;
    for file in fs::read_dir(rules).unwrap() {
        let text = fs::read_to_string(file.unwrap().path()).unwrap();
        let rules: toml::Table = text.parse().unwrap();
        for rule in rules
            .get("link")
            .and_then(|r| r.as_array())
            .into_iter()
            .flatten()
        {
            let kind = rule["kind"].as_str().unwrap();
            let has_kind = |line: &str| {
                let names = line
                    .strip_prefix("- ")
                    .and_then(|line| line.split_once(": "));
                names.is_some_and(|(names, _)| {
                    names.split(", ").any(|name| name == format!("`{kind}`"))
                })
            };
            assert!(guide.lines().any(has_kind), "{kind}");
            checked += 1;
        }
    }
    assert!(checked > 0);
}

/// Run by `scripts/check-speed.sh`. The limit is far above the usual time, for slow machines.
#[test]
#[ignore = "measures speed"]
fn large_account() {
    // Half of the links go to one resource, which is the worst case for the pages.
    let id = |n: usize| format!("arn:aws:ec2:::instance/i{n}");
    let resources = (0..5000)
        .map(|n| {
            let mut from = with(
                resource("ec2", "instance", &format!("i{n}")),
                json!({"Type": "t3.micro", "Tags": {"team": "blue"}}),
                &["Get.Type"],
            );
            for step in 0..5 {
                link(&mut from, "mentions", &id((n + step * 7 + 1) % 5000));
                link(
                    &mut from,
                    ["runs", "routes_to", "reads_from", "runs_on", "has_policy"][step],
                    &id(0),
                );
            }
            from
        })
        .collect();
    let start = Instant::now();
    let copy = Copy::write("large", resources, Status::Ok);
    let written = start.elapsed();
    println!("5,000 resources with 50,000 links hidden and written: {written:?}");
    assert!(written.as_secs() < 60);
    assert_eq!(
        rows(&copy.db(), "SELECT count(*) || '' FROM links"),
        ["50000"]
    );
}

/// Some policies name something that only leads to a resource, so 0 rows are no proof.
#[test]
fn the_query_for_access_says_what_it_misses() {
    let copy = Copy::write("pages-access", Vec::new(), Status::Ok);
    let guide = copy.read("AGENTS.md");
    let query = guide.split("-- Whose policies let them access it").nth(1);
    let query = query.unwrap().split("\n-- ").next().unwrap();
    assert!(
        query.contains(
            "/* Misses policies for an S3 access point, an RDS proxy or an ECS task without its \
             cluster. The command used-by has them. */"
        ),
        "{query}"
    );
}

/// One link looks like the whole answer.
#[test]
fn a_list_of_links_says_that_more_can_be_missing() {
    let all = || {
        let mut task = resource("lambda", "function", "f");
        link(&mut task, "assumes_role", "arn:aws:iam:::role/app");
        vec![resource("iam", "role", "app"), task]
    };
    let reason = "Published versions are not read.";
    let unseen = serde_json::json!([{ "types": ["iam/role"], "reason": reason }]).to_string();
    let page = "aws/000000000000/us-east-1/iam/role/app/summary.md";
    let used_by = |copy: &Copy| {
        let text = copy.read(page);
        text.split("## Used by (1)\n\n").nth(1).unwrap().to_owned()
    };
    let meta = [
        ("use_not_read", unseen.as_str()),
        ("services_not_read", r#"["ecs"]"#),
    ];
    let copy = Copy::write_with("pages-more", all(), Status::Denied, &meta);
    let text = used_by(&copy);
    assert!(text.starts_with("- assumes_role: function ["), "{text}");
    assert!(
        text.ends_with(
            "\nThere can be more, because this copy is incomplete and some services were not read \
             and not all use of this type is read, see [index.md](../../index.md).\n"
        ),
        "{text}"
    );
    let index = copy.read("aws/000000000000/us-east-1/iam/index.md");
    let line = "\n`--only` left out these services: ecs. What they use is not counted here.\n\n";
    assert!(index.contains(line), "{index}");

    let copy = Copy::write("pages-no-more", all(), Status::Ok);
    assert!(!used_by(&copy).contains("There can be more"));
    let index = copy.read("aws/000000000000/us-east-1/iam/index.md");
    assert!(!index.contains("--only"), "{index}");
}

/// As in `used-by`. Each network has a route table of its own, whether or not anything runs there.
#[test]
fn own_parts_do_not_count_as_a_use_on_the_page() {
    let vpc = "arn:aws:ec2:::vpc/net";
    let page = |name: &str, other: Option<&str>| {
        let mut all = vec![resource("ec2", "vpc", "net")];
        let mut table = resource("ec2", "route-table", "main");
        link(&mut table, "in_network", vpc);
        all.push(table);
        if let Some(other) = other {
            let mut server = resource("ec2", "instance", other);
            link(&mut server, "in_network", vpc);
            all.push(server);
        }
        let copy = Copy::write(name, all, Status::Ok);
        copy.read("aws/000000000000/us-east-1/ec2/vpc/net/summary.md")
    };
    let alone = page("pages-own-part", None);
    assert!(
        alone.contains("\n## Used by (0)\n\nNothing found"),
        "{alone}"
    );
    assert!(
        alone.contains("None of these is a use.\n\n- in_network: route-table [main]"),
        "{alone}"
    );
    let used = page("pages-own-part-used", Some("web"));
    assert!(
        used.contains("\n## Used by (1)\n\n- in_network: instance [web]"),
        "{used}"
    );
}

/// Application Auto Scaling makes alarms by itself, so a table that nothing uses can have several.
#[test]
fn an_alarm_or_a_stack_does_not_count_as_a_use() {
    let table = "arn:aws:dynamodb:::table/visits";
    let about = |service: &str, kind: &str, name: &str, how: &str| {
        let mut one = resource(service, kind, name);
        link(&mut one, how, table);
        one
    };
    let all = |more: Vec<RawResource>| {
        let mut all = vec![
            resource("dynamodb", "table", "visits"),
            about("cloudwatch", "alarm", "high", "watches"),
            about("application-autoscaling", "scalable-target", "t", "scales"),
            about("cloudformation", "stack", "app", "contains"),
        ];
        all.extend(more);
        all
    };
    let users = |copy: &Copy| {
        let guide = copy.read("AGENTS.md");
        let title = "-- What uses it, directly or through something else\n";
        let (_, query) = guide.split_once(title).unwrap();
        let (query, _) = query.split_once("\n-- ").unwrap();
        let query = query.replace("TYPE", "table").replace("NAME", "visits");
        let query = query.replace("r.type, r.name", "r.type || '/' || r.name AS one");
        let mut users = rows(&copy.db(), &query);
        users.retain(|user| user != "table/visits");
        users
    };
    let folder = "aws/000000000000/us-east-1/dynamodb";
    let copy = Copy::write("pages-no-use", all(Vec::new()), Status::Ok);
    let unused = rows(&copy.db(), "SELECT name FROM unused WHERE type = 'table'");
    assert_eq!(unused, ["visits"]);
    assert_eq!(users(&copy), [""; 0]);
    let page = copy.read(&format!("{folder}/table/visits/summary.md"));
    let text = "\n## Used by (0)\n\nNothing found.\n\n## Own parts, and what made, scales or watches it (3)\n\n\
        None of these is a use.\n\n- contains: stack [";
    assert!(page.contains(text), "{page}");
    assert!(page.contains("\n- watches: alarm [high]"), "{page}");
    let index = copy.read(&format!("{folder}/index.md"));
    assert!(index.contains("| 0 | 0 |\n"), "{index}");

    // What a stack uses itself, and what a group of servers holds, still counts.
    let more = vec![
        about("lambda", "function", "f", "reads_from"),
        about("autoscaling", "group", "g", "contains"),
        about("cloudformation", "stack", "other", "assumes_role"),
    ];
    let copy = Copy::write("pages-use", all(more), Status::Ok);
    let mut users = users(&copy);
    users.sort();
    assert_eq!(users, ["function/f", "group/g", "stack/other"]);
    let page = copy.read(&format!("{folder}/table/visits/summary.md"));
    assert!(page.contains("\n## Used by (3)\n"), "{page}");
    let index = copy.read(&format!("{folder}/index.md"));
    assert!(index.contains("| 0 | 3 |\n"), "{index}");
}
