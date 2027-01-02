//! Syncs the seeded AWS Emulator and compares the result with `testdata/answers.toml`.
//! Run it with `scripts/check-emulator.sh`.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};
use std::{env, fs};

use super::common::{TempDir, contains, everything, workspace};
use rusqlite::Connection;
use toml::{Table, Value};

const SERVICES: &[&str] = &[
    "acm",
    "apigateway",
    "apigatewayv2",
    "application-autoscaling",
    "autoscaling",
    "cloudformation",
    "cloudfront",
    "cloudwatch",
    "cognito-identity",
    "cognito-idp",
    "dynamodb",
    "ec2",
    "ecr",
    "ecs",
    "efs",
    "eks",
    "elasticache",
    "elbv2",
    "events",
    "firehose",
    "iam",
    "kinesis",
    "kms",
    "lambda",
    "logs",
    "rds",
    "route53",
    "s3",
    "scheduler",
    "secretsmanager",
    "sfn",
    "sns",
    "sqs",
    "ssm",
    "wafv2",
];

/// How to answer each test question from the database. Each query returns resource IDs.
/// `start` holds the resource that the question is about.
const QUESTIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "iam/role/web-role",
        "WITH RECURSIVE users(id) AS (SELECT id FROM start UNION
            SELECT from_id FROM links JOIN users ON to_id = users.id
            WHERE kind IN ('assumes_role', 'runs'))
         SELECT id FROM users WHERE id NOT IN (SELECT id FROM start)",
    ),
    (
        2,
        "ec2/security-group/web-sg",
        "WITH RECURSIVE users(id) AS (SELECT id FROM start UNION
            SELECT from_id FROM links JOIN users ON to_id = users.id
            WHERE kind IN ('protected_by', 'allows_from'))
         SELECT id FROM users WHERE id NOT IN (SELECT id FROM start)",
    ),
    (
        3,
        "",
        "SELECT d.id FROM resources d
            JOIN links ON from_id = d.id AND kind = 'protected_by'
            JOIN resources g ON g.id = to_id
            JOIN json_tree(g.config, '$.DescribeSecurityGroups.ipPermissions') open
         WHERE d.type = 'db-instance' AND open.value IN ('0.0.0.0/0', '::/0')
            AND json_extract(d.config, '$.DescribeDBInstances.PubliclyAccessible') = 'true'",
    ),
    (
        4,
        "kms/key/main",
        "SELECT from_id FROM links JOIN start ON to_id = start.id WHERE kind = 'encrypted_by'",
    ),
    (
        5,
        "lambda/function/worker",
        "WITH RECURSIVE path(id, kind) AS (SELECT id, '' FROM start UNION
            SELECT to_id, links.kind FROM links JOIN path ON from_id = path.id
            WHERE links.kind IN ('assumes_role', 'has_policy', 'member_of', 'grants_access_to'))
         SELECT id FROM path WHERE kind = 'grants_access_to'",
    ),
    (
        6,
        "elbv2/load-balancer/web",
        "WITH RECURSIVE path(id) AS (SELECT id FROM start UNION
            SELECT to_id FROM links JOIN path ON from_id = path.id
                JOIN resources r ON r.id = to_id
            WHERE kind IN ('routes_to', 'runs') OR kind = 'mentions' AND r.type = 'db-instance')
         SELECT id FROM path",
    ),
    (
        7,
        "",
        "SELECT id FROM resources r WHERE type IN ('volume', 'address')
            AND NOT EXISTS (SELECT 1 FROM links WHERE from_id = r.id AND kind = 'attached_to')
         UNION SELECT id FROM resources r WHERE type = 'security-group' AND name != 'default'
            AND NOT EXISTS (SELECT 1 FROM links WHERE to_id = r.id AND kind = 'protected_by')",
    ),
    (
        8,
        "",
        "SELECT r.id FROM resources r,
            json_tree(r.config, '$.GetBucketPolicy.Policy.Statement') who
         WHERE r.type = 'bucket' AND who.path LIKE '%Principal%' AND who.value LIKE 'arn:%'
            AND who.value NOT LIKE '%:' || r.account || ':%'
         UNION SELECT r.id FROM resources r,
            json_tree(r.config, '$.GetBucketPolicy.Policy.Statement') who
         WHERE r.type = 'bucket' AND who.key = 'Principal' AND who.value = '*'",
    ),
    (
        9,
        "",
        "SELECT from_id FROM links JOIN resources r ON r.id = to_id
         WHERE kind = 'has_policy' AND r.name = 'AdministratorAccess'",
    ),
    (
        10,
        "",
        "SELECT id FROM resources r WHERE type = 'queue' AND NOT EXISTS
            (SELECT 1 FROM links WHERE from_id = r.id AND kind = 'sends_failures_to')",
    ),
];

fn rows<'a>(key: &'a Table, name: &str) -> &'a Vec<Value> {
    key[name].as_array().unwrap()
}

/// All answer files as one.
fn answer_key() -> Table {
    let mut key: Table = include_str!("../../../../testdata/answers.toml")
        .parse()
        .unwrap();
    for more in [
        include_str!("../../../../testdata/answers/a.toml"),
        include_str!("../../../../testdata/answers/b.toml"),
        include_str!("../../../../testdata/answers/c.toml"),
        include_str!("../../../../testdata/answers/aws.toml"),
    ] {
        for (name, rows) in more.parse::<Table>().unwrap() {
            let all = key.entry(name).or_insert(Value::Array(Vec::new()));
            let all = all.as_array_mut().unwrap();
            all.extend(rows.as_array().unwrap().iter().cloned());
        }
    }
    key
}

fn covered(id: &str) -> bool {
    SERVICES.contains(&id.split('/').next().unwrap())
}

/// `*` stands for any text without a comma, so for one name in a list.
fn fits(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((start, rest)) => text.strip_prefix(start).is_some_and(|text| {
            let ends = (0..=text.len()).filter(|end| text.is_char_boundary(*end));
            let mut ends = ends.take_while(|end| !text[..*end].contains(','));
            ends.any(|end| fits(rest, &text[end..]))
        }),
    }
}

/// Runs the commands of the answer key on the copy.
fn commands_say_what_the_key_says(key: &Table, out: &Path) {
    for command in rows(key, "command") {
        let texts = |name: &str| -> Vec<&str> {
            let all = command[name].as_array().unwrap().iter();
            all.map(|text| text.as_str().unwrap()).collect()
        };
        let run = texts("run");
        let output = Command::new(env!("CARGO_BIN_EXE_cloudlore"))
            .args(&run)
            .arg("--from")
            .arg(out)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let answer = String::from_utf8(output.stdout).unwrap();
        let expected = texts("lines");
        if let Some(title) = command.get("under") {
            let part = answer
                .lines()
                .skip_while(|line| *line != title.as_str().unwrap());
            let part: Vec<_> = part
                .skip(1)
                .take_while(|line| line.starts_with("- "))
                .collect();
            let is_same = part.len() == expected.len()
                && part
                    .iter()
                    .zip(&expected)
                    .all(|(line, wanted)| fits(wanted, line));
            assert!(is_same, "{run:?} {title}: {part:#?}");
        } else {
            for wanted in expected {
                let is_there = answer.lines().any(|line| fits(wanted, line));
                assert!(is_there, "{run:?} does not say: {wanted}\n{answer}");
            }
        }
    }
}

/// The emulator gives full rights to these credentials, so only cloudlore itself holds it back.
fn only_approved_calls_were_sent() {
    let list: Table = fs::read_to_string(workspace("testdata/allowlist.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let approved: Vec<(&str, Option<&str>)> = rows(&list, "call")
        .iter()
        .map(|row| {
            let route = row.get("http").map(|http| http.as_str().unwrap());
            (row["name"].as_str().unwrap(), route)
        })
        .collect();
    let log = fs::read_to_string(env::var("REQUEST_LOG").unwrap()).unwrap();
    let mut services = BTreeSet::new();
    for line in log.lines() {
        let [service, method, path, action] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}")
        };
        let known = approved.iter().any(|(name, route)| {
            if let Some(route) = route {
                action == "-" && is_route(route, method, path)
            } else {
                let (ours, call) = name.split_once(':').unwrap();
                let iam = match ours {
                    "cloudwatch" => "monitoring",
                    "elbv2" => "elasticloadbalancing",
                    "sfn" => "states",
                    "tag" => "tagging",
                    other => other,
                };
                method == "POST" && service == iam && action == call
            }
        });
        assert!(known, "not approved: {line}");
        services.insert(service);
    }
    // 35 services and the calls for the account and the tags. Both API Gateways sign alike.
    assert_eq!(services.len(), 36, "{services:?}");
}

/// Whether a request fits a route such as `GET /restapis/{id}/stages` or `GET /{Bucket}?policy`.
fn is_route(route: &str, method: &str, path: &str) -> bool {
    let (wanted_method, wanted) = route.split_once(' ').unwrap();
    let (wanted, wanted_query) = wanted.split_once('?').unwrap_or((wanted, ""));
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    // Without a query in the route, only S3 could mean another call. `/{Bucket}` alone lists objects.
    let same_query = wanted_query.is_empty()
        || query
            .split('&')
            .any(|q| q.trim_end_matches('=') == wanted_query);
    let (wanted, path): (Vec<_>, Vec<_>) = (wanted.split('/').collect(), path.split('/').collect());
    method == wanted_method
        && same_query
        && wanted.len() == path.len()
        && wanted.iter().zip(&path).all(|(wanted, step)| {
            if wanted.starts_with('{') {
                !step.is_empty()
            } else {
                wanted == step
            }
        })
}

/// What the library in `NETWORK_LOG_LIB` wrote down. A test that sees no connection is broken.
fn only_the_emulator_was_contacted(url: &str) {
    let port = url.rsplit(':').next().unwrap();
    let log = fs::read_to_string(env::var("NETWORK_LOG").unwrap()).unwrap();
    let wanted = format!("connect 127.0.0.1 {port}");
    assert!(log.lines().any(|line| line == wanted), "no connection seen");
    let others: BTreeSet<&str> = log.lines().filter(|line| **line != *wanted).collect();
    assert!(others.is_empty(), "{others:?}");
}

fn sync_emulator(out: &Path) -> Output {
    // Writes every connection to NETWORK_LOG. macOS uses the first name, Linux the second.
    let logger = env::var("NETWORK_LOG_LIB").expect("run scripts/check-emulator.sh");
    Command::new(env!("CARGO_BIN_EXE_cloudlore"))
        .env("DYLD_INSERT_LIBRARIES", &logger)
        .env("LD_PRELOAD", &logger)
        .args([
            "sync",
            "--region",
            "us-east-1",
            "--only",
            &SERVICES.join(","),
            "--out",
        ])
        .arg(out)
        .arg("--test-allowlist")
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap()
}

/// The first column of a query on the copy, without duplicates.
fn column(db: &Connection, sql: &str) -> BTreeSet<String> {
    let mut query = db.prepare(sql).unwrap();
    let found = query.query_map([], |row| row.get(0)).unwrap();
    found.map(Result::unwrap).collect()
}

fn resources_are_those_of_the_key(key: &Table, db: &Connection) {
    let expected: BTreeSet<String> = rows(key, "resource")
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .filter(|id| covered(id))
        .collect();
    let found = column(
        db,
        "SELECT service || '/' || type || '/' || name FROM resources",
    );
    let missing: Vec<_> = expected.difference(&found).collect();
    assert!(missing.is_empty(), "missing: {missing:?}");
    // What AWS makes by itself. Two of those can have the same name.
    let made: Vec<(&str, i64)> = rows(key, "made")
        .iter()
        .map(|row| {
            let count = row["count"].as_integer().unwrap();
            (row["id"].as_str().unwrap(), count)
        })
        .collect();
    let extra: Vec<_> = found
        .difference(&expected)
        .filter(|id| !made.iter().any(|(made, _)| fits(made, id)))
        .collect();
    assert!(extra.is_empty(), "not in the key: {extra:?}");
    let all: Vec<String> = db
        .prepare("SELECT service || '/' || type || '/' || name FROM resources")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (made, count) in made {
        let fits = |id: &&String| fits(made, id) && !expected.contains(*id);
        let found = i64::try_from(all.iter().filter(fits).count()).unwrap();
        assert_eq!(found, count, "{made}");
    }
}

fn links_are_those_of_the_key(key: &Table, db: &Connection) {
    // Links to services we do not collect yet have no target, so only their kind is compared.
    let expected: BTreeSet<String> = rows(key, "link")
        .iter()
        .map(|link| ["from", "kind", "to"].map(|part| link[part].as_str().unwrap()))
        .filter(|[from, _, _]| covered(from))
        .map(|[from, kind, to]| format!("{from} {kind} {}", if covered(to) { to } else { "-" }))
        .collect();
    let found = column(
        db,
        "SELECT f.service || '/' || f.type || '/' || f.name || ' ' || kind || ' ' ||
            coalesce(t.service || '/' || t.type || '/' || t.name, '-')
         FROM links JOIN resources f ON f.id = from_id LEFT JOIN resources t ON t.id = to_id",
    );
    let missing: Vec<_> = expected.difference(&found).collect();
    assert!(missing.is_empty(), "missing: {missing:?}");
    // Any other link is about something that AWS made, or mentions something outside of the copy.
    let made: Vec<String> = rows(key, "made_link")
        .iter()
        .map(|link| ["from", "kind", "to"].map(|part| link[part].as_str().unwrap()))
        .map(|link| link.join(" "))
        .collect();
    let others: Vec<_> = found
        .difference(&expected)
        .filter(|link| !link.ends_with(" mentions -"))
        .collect();
    let wrong: Vec<_> = others
        .iter()
        .filter(|link| !made.iter().any(|made| fits(made, link)))
        .collect();
    assert!(wrong.is_empty(), "not in the key: {wrong:?}");
    for made in made {
        assert!(
            others.iter().any(|link| fits(&made, link)),
            "missing: {made}"
        );
    }
}

fn no_link_leads_nowhere(db: &Connection) {
    // The seed only uses these things that are not in the account: public images, and roles and
    // policies that AWS owns. Any other link that leads nowhere is a mistake.
    let nowhere = column(
        db,
        "SELECT DISTINCT to_ref FROM connections
         WHERE to_name IS NULL AND NOT is_pattern AND kind != 'mentions'
            AND to_ref NOT IN ('nginx', 'busybox')
            AND to_ref NOT LIKE 'arn:aws:iam::%:role/aws-service-role/%'
            AND to_ref NOT LIKE 'arn:aws:eks::aws:cluster-access-policy/%'",
    );
    assert!(nowhere.is_empty(), "lead nowhere: {nowhere:?}");
}

fn the_worker_has_the_access_of_the_seed(db: &Connection) {
    // What worker.json in the seed allows, seen from the function that has the role.
    let access = column(
        db,
        "SELECT actions || ' on ' || to_name || ' by ' || policy_name || ' ' || denied_by
         FROM access WHERE from_type = 'function' AND from_name = 'worker'",
    );
    let expected = [
        "dynamodb:PutItem, dynamodb:GetItem on orders by worker-access ",
        "kms:Decrypt on main by worker-access ",
        "sqs:ReceiveMessage, sqs:DeleteMessage, sqs:GetQueueAttributes on jobs by worker-access ",
    ];
    assert_eq!(access, expected.map(str::to_owned).into());
}

fn questions_have_the_answers_of_the_key(key: &Table, db: &Connection) {
    for question in rows(key, "question") {
        let number = question["number"].as_integer().unwrap();
        let (_, about, sql) = QUESTIONS.iter().find(|(n, ..)| *n == number).unwrap();
        db.execute_batch(&format!(
            "DROP TABLE IF EXISTS temp.start; CREATE TEMP TABLE start AS
             SELECT id FROM resources WHERE service || '/' || type || '/' || name = '{about}'"
        ))
        .unwrap();
        let found = column(
            db,
            &format!(
                "SELECT service || '/' || type || '/' || name FROM resources WHERE id IN ({sql})"
            ),
        );
        let made = question.get("made").and_then(Value::as_array);
        let made: Vec<_> = made.into_iter().flatten().collect();
        let fits_one = |id: &String| {
            let mut made = made.iter().map(|made| made["id"].as_str().unwrap());
            made.any(|made| fits(made, id))
        };
        let (extra, found): (BTreeSet<_>, BTreeSet<_>) = found.into_iter().partition(fits_one);
        let counts = made.iter().map(|made| made["count"].as_integer().unwrap());
        let count = i64::try_from(extra.len()).unwrap();
        assert_eq!(count, counts.sum::<i64>(), "question {number}: {extra:?}");
        let expected: BTreeSet<String> = question["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(found, expected, "question {number}");
    }
}

fn nothing_is_a_gap(db: &Connection) {
    let gaps = column(
        db,
        "SELECT service || ':' || call || ' ' || status FROM coverage
        WHERE status NOT IN ('ok', 'not_set', 'skipped', 'not_supported')",
    );
    assert!(gaps.is_empty(), "{gaps:?}");
}

/// Neither in the copy nor on the screen.
fn no_secret_was_shown(key: &Table, out: &Path, output: Output) {
    let mut all = everything(out);
    all.extend(output.stdout);
    all.extend(output.stderr);
    // The seed plants a secret in a queue tag, so something must have been hidden.
    assert!(contains(&all, "[hidden]"));
    for secret in rows(key, "secret") {
        if secret["rule"].as_str() != Some("report") {
            let marker = secret["marker"].as_str().unwrap();
            assert!(!contains(&all, marker), "{marker} leaked");
        }
    }
}

#[test]
#[ignore = "needs the emulator, see scripts/check-emulator.sh"]
fn matches_the_answer_key() {
    let url = env::var("AWS_ENDPOINT_URL").expect("run scripts/check-emulator.sh");
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "refusing to test against {url}"
    );

    let home = TempDir::new();
    let out = home.path().join("out");
    let output = sync_emulator(&out);
    assert!(output.status.success(), "{output:?}");
    only_the_emulator_was_contacted(&url);
    only_approved_calls_were_sent();

    let key = answer_key();
    let db = Connection::open(out.join("cloudlore.db")).unwrap();
    resources_are_those_of_the_key(&key, &db);
    links_are_those_of_the_key(&key, &db);
    no_link_leads_nowhere(&db);
    the_worker_has_the_access_of_the_seed(&db);
    questions_have_the_answers_of_the_key(&key, &db);
    nothing_is_a_gap(&db);
    commands_say_what_the_key_says(&key, &out);

    no_secret_was_shown(&key, &out, output);
}
