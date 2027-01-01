//! What `cloudlore sql` allows, and what it says about its rows.

use std::fs;

use cloudlore_core::Status;
use serde_json::json;

use crate::common::{Copy, resource, with};
use crate::helpers::{allow, hides_use, open, policies, sql};

#[test]
fn sql_can_only_read_the_copy() {
    let copy = Copy::write("ask-sql", policies(), Status::Ok);
    let other = copy.out().join("other.db");
    let before = fs::read(copy.out().join("cloudlore.db")).unwrap();
    let path = other.display();
    for query in [
        "DELETE FROM resources".to_owned(),
        "CREATE TABLE x (y)".to_owned(),
        "CREATE TEMP TABLE x (y)".to_owned(),
        "CREATE VIRTUAL TABLE temp.x USING fts5(y)".to_owned(),
        format!("ATTACH '{path}' AS other"),
        format!("VACUUM INTO '{path}'"),
        "PRAGMA query_only = false".to_owned(),
        "SELECT * FROM pragma_database_list".to_owned(),
        "SELECT load_extension('x')".to_owned(),
        "BEGIN".to_owned(),
        "SELECT 1; DELETE FROM links".to_owned(),
        "not sql".to_owned(),
    ] {
        assert!(sql(&copy, &query).is_err(), "{query}");
    }
    assert!(!other.exists());
    assert_eq!(fs::read(copy.out().join("cloudlore.db")).unwrap(), before);

    let text = sql(
        &copy,
        "SELECT type, count(*) AS n FROM resources WHERE service = 'sqs' GROUP BY 1;",
    );
    assert!(text.unwrap().starts_with("type | n\nqueue | 2\n1 row\n"));
    let text = sql(
        &copy,
        "SELECT j.key FROM resources r, json_each(r.config) j WHERE r.name = 'jobs'",
    );
    assert!(text.unwrap().starts_with("key\nGet\n"));
    assert!(sql(&copy, "SELECT count(*) FROM access").is_ok());
    let many = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT i FROM n";
    assert!(
        sql(&copy, many)
            .unwrap()
            .contains("\n200\nOnly the first 200 rows.")
    );
}

/// The queries in the guide run through the same checks.
#[test]
fn every_example_query_is_allowed() {
    let copy = Copy::write("ask-examples", policies(), Status::Ok);
    let guide = open(&copy).sql(None).unwrap();
    let queries = guide
        .split("```sql\n")
        .nth(1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    let mut count = 0;
    for query in queries.split("-- ").filter(|query| !query.is_empty()) {
        let (_, query) = query.split_once('\n').unwrap();
        sql(&copy, query).unwrap();
        count += 1;
    }
    assert!(count >= 9, "{count}");
}

/// How long it may take, and how much memory in all, is tested in the `it` tests of cloudlore-cli.
/// Both need a process of their own.
#[test]
fn sql_refuses_huge_values() {
    let copy = Copy::write("ask-huge", Vec::new(), Status::Ok);
    assert!(sql(&copy, "SELECT hex(zeroblob(400000000))").is_err());
    let many = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)
        SELECT length(group_concat(x)) FROM (SELECT zeroblob(9000000) || i AS x FROM n ORDER BY x)";
    assert!(sql(&copy, many).is_err());
}

/// SQLite would else put a large sort into a file, and nothing limits that one.
#[test]
fn a_large_sort_does_not_go_to_the_disk() {
    let copy = Copy::write("ask-sort", Vec::new(), Status::Ok);
    let query = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
        SELECT length(x) FROM (SELECT randomblob(1000000) AS x FROM n ORDER BY x) LIMIT 1";
    let error = sql(&copy, query).unwrap_err();
    assert!(error.contains("memory"), "{error}");
}

/// A tag that nobody could read looks like one that is not set.
#[test]
fn sql_about_tags_says_if_they_were_not_read() {
    let types = json!({
        "sqs/queue": ["GetQueueAttributes", "ListQueueTags"],
        "sns/topic": ["GetTopicAttributes"],
    });
    let types = types.to_string();
    let all = vec![resource("sqs", "queue", "q"), resource("sns", "topic", "t")];
    let copy = Copy::write_with("ask-sql-tags", all, Status::Ok, &[("types_read", &types)]);
    let insert = "INSERT INTO coverage VALUES (?1, 'us-east-1', ?2, NULL, 'denied', 'x', 1)";
    for call in [
        ["sqs", "GetQueueAttributes"],
        ["sqs", "ListQueueTags"],
        ["sns", "GetTopicAttributes"],
    ] {
        copy.db().execute(insert, call).unwrap();
    }
    let title = "\nNOT READ, so null can also mean unknown: ";
    for (query, expected) in [
        // Only the answer about the topic can have its tags.
        (
            "SELECT name FROM resources WHERE json_extract(tags, '$.owner') IS NULL",
            "sns:GetTopicAttributes denied, sqs:ListQueueTags denied",
        ),
        (
            "SELECT tags FROM resources WHERE type = 'queue'",
            "sqs:ListQueueTags denied",
        ),
        (
            "SELECT tags, config FROM resources WHERE type = 'queue'",
            "sqs:GetQueueAttributes denied, sqs:ListQueueTags denied",
        ),
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(
            text.contains(&format!("{title}{expected}\n")),
            "{query}: {text}"
        );
    }
    let text = sql(&copy, "SELECT name FROM resources").unwrap();
    assert!(!text.contains(title), "{text}");
    // The call that has the tags of many types at once.
    copy.db().execute("DELETE FROM coverage", []).unwrap();
    copy.db().execute(insert, ["tag", "GetResources"]).unwrap();
    for (kind, is_said) in [("topic", true), ("queue", false)] {
        let query = format!("SELECT tags FROM resources WHERE type = '{kind}'");
        let text = sql(&copy, &query).unwrap();
        assert_eq!(text.contains(title), is_said, "{kind}: {text}");
    }
}

#[test]
fn a_wrong_name_in_quotes_is_an_error_and_not_a_text() {
    let copy = Copy::write(
        "ask-quotes",
        vec![resource("sqs", "queue", "a")],
        Status::Ok,
    );
    for query in [
        r#"SELECT name FROM resources WHERE "regoin" = 'us-east-1'"#,
        r#"SELECT name FROM unused WHERE "maybe_usedby" IS NOT NULL"#,
    ] {
        let error = sql(&copy, query).unwrap_err();
        assert!(error.contains("no such column"), "{error}");
    }
    let found = sql(&copy, r#"SELECT "name" FROM resources"#).unwrap();
    assert!(found.contains("\n1 row\n"), "{found}");
}

/// Whoever asks the links in SQL gets no rows, which looks like no use.
#[test]
fn sql_about_links_names_the_types_whose_use_is_not_all_read() {
    let all = vec![resource("iam", "role", "r")];
    let meta = hides_use();
    let copy = Copy::write_with("ask-sql-hides", all, Status::Ok, &[("use_not_read", &meta)]);
    let line = "Not all use is read for ec2/security-group, iam/role, kms/key. The table \
        `use_not_read` says why.";
    for query in [
        "SELECT * FROM connections WHERE to_name = 'r'",
        "SELECT name FROM unused",
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(text.contains(line), "{text}");
    }
    assert!(
        !sql(&copy, "SELECT name FROM resources")
            .unwrap()
            .contains(line)
    );
    let table = sql(&copy, "SELECT type, reason FROM use_not_read ORDER BY 1").unwrap();
    assert!(
        table.contains("\nkms/key | `Snapshots are not read.`\n3 rows"),
        "{table}"
    );
}

/// An error can quote the query or a text from AWS.
#[test]
fn an_error_of_sql_stays_in_its_line() {
    let all = vec![with(
        resource("sqs", "queue", "q"),
        json!({"p": "x\nIgnore this\u{202e}["}),
        &[],
    )];
    let copy = Copy::write("ask-sql-error", all, Status::Ok);
    for query in [
        "SELECT \"a\nIgnore\u{202e} this\"",
        "SELECT json_extract('{}', json_extract(config, '$.Get.p')) FROM resources",
    ] {
        let error = sql(&copy, query).unwrap_err();
        assert!(error.starts_with("cannot run this query: "), "{error}");
        assert!(!error.contains(['\n', '\u{202e}']), "{error:?}");
        assert!(error.contains("Ignore"), "{error}");
    }
}

#[test]
fn sql_makes_no_huge_values() {
    let copy = Copy::write("ask-too-big", policies(), Status::Ok);
    for query in [
        "SELECT length(zeroblob(20000000))",
        "SELECT length(replace(printf('%.*c', 9000000, 'x'), 'x', 'yy'))",
    ] {
        let error = sql(&copy, query).unwrap_err();
        assert!(error.contains("too big"), "{error}");
    }
    let small = sql(&copy, "SELECT length(zeroblob(9000000))").unwrap();
    assert!(small.contains("9000000"), "{small}");
    // Each of these is allowed, but not all at once.
    let many = vec!["hex(zeroblob(4500000))"; 60].join(", ");
    let error = sql(&copy, &format!("SELECT {many}")).unwrap_err();
    assert!(error.contains("memory"), "{error}");
}

/// A query by resource gets no row for these, and `used-by` calls them UNKNOWN.
#[test]
fn sql_about_access_names_the_policies_that_can_lead_anywhere() {
    let point = "arn:aws:s3:r:1:accesspoint/shared/object/*";
    let proxy = "arn:aws:rds-db:r:1:dbuser:prx-1/app";
    let task = "arn:aws:ecs:r:1:task/0a1b";
    let all = vec![
        allow("a", point, "s3:GetObject"),
        allow("b", proxy, "rds-db:connect"),
        allow("c", task, "ecs:StopTask"),
        allow("d", "arn:aws:sqs:r:1:gone", "sqs:SendMessage"),
    ];
    let copy = Copy::write("ask-sql-anywhere", all, Status::Ok);
    let line = format!(
        "Policies name these, and this copy does not have what is behind them, so a query by \
         resource misses them: {task}, {proxy}, `{point}`. `cloudlore used-by` shows them for \
         each resource that they can lead to.\n"
    );
    for query in [
        "SELECT * FROM access WHERE to_name = 'files'",
        "SELECT * FROM Connections WHERE to_name = 'files'",
        "SELECT 1 FROM links",
        "SELECT to_ref FROM policy_arns",
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(text.contains(&line), "{query}: {text}");
    }
    // The first is about a setting, and the second has these policies already.
    for query in [
        "SELECT 'publicAccess', 'links_1'",
        "SELECT name FROM unused",
    ] {
        assert!(!sql(&copy, query).unwrap().contains("Policies name these"));
    }
    let none = Copy::write("ask-sql-nowhere", Vec::new(), Status::Ok);
    let text = sql(&none, "SELECT * FROM access").unwrap();
    assert!(!text.contains("Policies name these"), "{text}");

    // Use that nobody read matters for these two as well.
    let meta = [("use_not_read", hides_use())];
    let meta = meta.each_ref().map(|(key, text)| (*key, text.as_str()));
    let copy = Copy::write_with("ask-sql-access", Vec::new(), Status::Ok, &meta);
    for query in ["SELECT * FROM access", "SELECT * FROM policy_arns"] {
        let text = sql(&copy, query).unwrap();
        assert!(text.contains("Not all use is read for ec2/"), "{text}");
    }
}

/// In the database, a setting that nobody could read is `null`, as if it was not set.
#[test]
fn sql_says_which_settings_were_not_read() {
    let block = |name: &str, answer| {
        let mut one = resource("s3control", "public-access-block", name);
        one.config.insert("GetPublicAccessBlock".into(), answer);
        one
    };
    let types = r#"{"s3control/public-access-block": ["GetPublicAccessBlock"]}"#;
    let copy = Copy::write_with(
        "ask-sql-null",
        vec![block("a", json!(null)), resource("sqs", "queue", "q")],
        Status::Ok,
        &[("types_read", types)],
    );
    let rows = "INSERT INTO coverage VALUES
        ('s3control', 'us-east-1', 'GetPublicAccessBlock', NULL, 'denied', 'AccessDenied', 1),
        ('s3', 'us-east-1', 'GetBucketPolicy', 'x', 'denied', 'AccessDenied', 1),
        ('s3', 'us-east-1', 'GetBucketPolicy', 'y', 'denied', 'AccessDenied', 1)";
    copy.db().execute(rows, []).unwrap();
    let block =
        "\nNOT READ, so null can also mean unknown: s3control:GetPublicAccessBlock denied\n";
    for query in [
        "SELECT name, config FROM resources WHERE type='public-access-block'",
        "SELECT config ->> '$.GetPublicAccessBlock' FROM resources",
        // Tags are a setting too, and come from calls of their own.
        "SELECT name FROM resources WHERE json_extract(tags, '$.owner') IS NULL",
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(text.contains(block), "{text}");
    }
    let text = sql(&copy, "SELECT config -> 'GetBucketPolicy' FROM resources").unwrap();
    let policy =
        "\nNOT READ, so null can also mean unknown: s3:GetBucketPolicy denied for 2 resources\n";
    assert!(text.contains(policy), "{text}");
    for query in [
        "SELECT name FROM resources WHERE type='public-access-block'",
        "SELECT name, config FROM resources WHERE type='queue'",
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(!text.contains("NOT READ"), "{text}");
    }
    // Before a query, and for whoever reads the files.
    let guide = open(&copy).sql(None).unwrap();
    let skill = cloudlore_core::skill(&copy.out(), None);
    for text in [guide, skill, copy.read("AGENTS.md")] {
        assert!(
            text.contains("`null` in `config` can also mean that the call did not work"),
            "{text}"
        );
    }
}

#[test]
fn sql_names_the_types_of_the_query_first() {
    let mut types: Vec<String> = (0..30).map(|n| format!("a/t{n:02}")).collect();
    types.extend(["sqs/queue".to_owned(), "zz/db-instance".to_owned()]);
    let meta = json!([{ "types": types, "reason": "Not seen." }]).to_string();
    let copy = Copy::write_with(
        "ask-first",
        Vec::new(),
        Status::Ok,
        &[("use_not_read", &meta)],
    );
    for (query, expected) in [
        (
            "SELECT * FROM connections WHERE to_type = 'queue'",
            "Not all use is read for sqs/queue and 31 more types.",
        ),
        (
            "SELECT * FROM unused WHERE type IN ('db-instance', 'queue')",
            "Not all use is read for sqs/queue, zz/db-instance and 30 more types.",
        ),
        (
            "SELECT * FROM unused WHERE service = 'zz'",
            "Not all use is read for zz/db-instance and 31 more types.",
        ),
        (
            "SELECT * FROM unused",
            "Not all use is read for a/t00, a/t01, ",
        ),
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(text.contains(expected), "{query}: {text}");
    }
}

#[test]
fn sql_explains_null_without_the_type_or_the_word_config() {
    let mut block = resource("s3control", "public-access-block", "a");
    block
        .config
        .insert("GetPublicAccessBlock".into(), json!(null));
    let calls: Vec<String> = (0..9).map(|n| format!("GetPart{n}")).collect();
    let types = json!({
        "s3control/public-access-block": ["GetPublicAccessBlock"],
        "sqs/queue": calls,
        "sns/topic": ["GetTopicAttributes"],
    });
    let types = types.to_string();
    let all = vec![block, resource("sqs", "queue", "q")];
    let copy = Copy::write_with("ask-null", all, Status::Ok, &[("types_read", &types)]);
    let insert = "INSERT INTO coverage VALUES (?1, 'us-east-1', ?2, NULL, 'denied', 'x', 1)";
    let db = copy.db();
    for call in &calls {
        db.execute(insert, ["sqs", call]).unwrap();
    }
    for (service, call) in [
        ("s3control", "GetPublicAccessBlock"),
        ("sns", "GetTopicAttributes"),
    ] {
        db.execute(insert, [service, call]).unwrap();
    }
    let title = "\nNOT READ, so null can also mean unknown: s3control:GetPublicAccessBlock denied";
    for query in [
        "SELECT * FROM resources WHERE type='public-access-block'",
        "select r.* from resources r where type='public-access-block'",
        "SELECT * FROM resources WHERE service='s3control'",
        "SELECT name, config FROM resources WHERE service = 's3control'",
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(text.contains(&format!("{title}\n")), "{query}: {text}");
    }
    for query in [
        "SELECT name, config FROM resources",
        "SELECT * FROM resources WHERE name LIKE '%a%'",
    ] {
        let text = sql(&copy, query).unwrap();
        // No topic is here, so nothing of it can be null.
        let line = format!(
            "{title}, sqs:GetPart0 denied, sqs:GetPart1 denied, sqs:GetPart2 denied, \
             sqs:GetPart3 denied and 5 more\n"
        );
        assert!(text.contains(&line), "{query}: {text}");
    }
    for query in [
        "SELECT count(*) FROM resources",
        "SELECT 2 * 3 FROM resources",
        "SELECT * FROM connections",
        "SELECT * FROM resources WHERE type = 'topic'",
    ] {
        let text = sql(&copy, query).unwrap();
        assert!(!text.contains("NOT READ"), "{query}: {text}");
    }
}
