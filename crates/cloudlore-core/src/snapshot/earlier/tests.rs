//! When a new copy replaces the one before, and when that one stays.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use serde_json::Map;

use super::*;
use crate::snapshot::tests::{home, snapshot, write};
use crate::snapshot::{NOT_COMPARED, Output};
use crate::{Hider, RawResource};

#[test]
fn a_copy_with_less_does_not_replace_one_with_more() {
    use Status::{Denied, Failed, Ok, Partial, Skipped};
    let home = home("worse");
    let coverage = |rows: &[(Status, usize)]| -> Vec<CoverageRow> {
        rows.iter()
            .map(|(status, count)| CoverageRow {
                service: "sqs".into(),
                region: "us-east-1".into(),
                call: "ListQueues".into(),
                reach: if *status == Skipped {
                    Reach::One
                } else {
                    Reach::List
                },
                parent: None,
                status: *status,
                reason: "".into(),
                count: *count,
            })
            .collect()
    };
    for (number, (before, now, replaced)) in [
        // `Skipped` is there in every sync.
        (
            vec![(Ok, 100), (Skipped, 0)],
            vec![(Denied, 0), (Skipped, 0)],
            false,
        ),
        (vec![(Ok, 500), (Skipped, 3)], vec![(Partial, 5)], false),
        (vec![(Ok, 0)], vec![(Denied, 0)], false),
        (vec![(Skipped, 0)], vec![(Denied, 0), (Skipped, 0)], true),
        (
            vec![(Partial, 8), (Denied, 0)],
            vec![(Partial, 8), (Denied, 0)],
            true,
        ),
        // The same gap, with less than half, half, and nothing before.
        (vec![(Partial, 9)], vec![(Partial, 4)], false),
        (vec![(Partial, 8)], vec![(Partial, 4)], true),
        (vec![(Failed, 0)], vec![(Denied, 0)], true),
    ]
    .into_iter()
    .enumerate()
    {
        let out = home.join(number.to_string());
        for (rows, works) in [(&before, true), (&now, replaced)] {
            let mut snapshot = snapshot(1);
            snapshot.coverage = coverage(rows);
            let result = snapshot.write(&Output::open(&out).unwrap());
            assert_eq!(result.is_ok(), works, "{before:?} {now:?}");
        }
    }
    fs::remove_dir_all(&home).unwrap();
}

/// `a` had an answer before and `x` did not, in a call that never works for `x`.
#[test]
fn a_gap_only_counts_for_resources_that_still_exist() {
    let home = home("ids");
    let copy = |names: &str| {
        let raw = names.split(' ').map(|name| {
            let (name, works) = match name.strip_suffix('!') {
                Some(name) => (name, false),
                None => (name, true),
            };
            let mut config = Map::new();
            if works {
                config.insert("DescribeTags".into(), true.into());
            }
            RawResource {
                account: "000000000000".into(),
                region: "us-east-1".into(),
                service: "sqs".into(),
                kind: "queue".into(),
                name: name.into(),
                arn: None,
                unique_id: None,
                config,
                tags_path: None,
                links: Vec::new(),
                summary: Vec::new(),
            }
        });
        let row = |status, count| CoverageRow {
            service: "sqs".into(),
            region: "us-east-1".into(),
            call: "DescribeTags".into(),
            reach: Reach::Join,
            parent: None,
            status,
            reason: "".into(),
            count,
        };
        let missing = names.matches('!').count();
        Snapshot {
            resources: Hider::new(Vec::new()).unwrap().resources(raw.collect()),
            coverage: vec![
                row(Status::Ok, names.split(' ').count() - missing),
                row(Status::Denied, missing),
            ],
            meta: BTreeMap::new(),
            changes: None,
        }
    };
    for (number, (before, now, replaced)) in [
        ("a b c d x!", "a x!", true),
        ("a b c d x!", "x!", true),
        ("a b c d x!", "a new! x!", true),
        ("a b c d x!", "a b c d! x!", true),
        ("a b c d x!", "a b c! d! x!", false),
        // As many are missing as before, but others.
        ("a b x! y!", "a! b!", false),
    ]
    .into_iter()
    .enumerate()
    {
        let out = home.join(number.to_string());
        copy(before).write(&Output::open(&out).unwrap()).unwrap();
        let result = copy(now).write(&Output::open(&out).unwrap());
        assert_eq!(result.is_ok(), replaced, "{before} -> {now}");
    }
    fs::remove_dir_all(&home).unwrap();
}

/// Such a folder can come with a repository that someone cloned.
#[test]
fn a_planted_copy_that_never_ends_does_not_hold_up_a_sync() {
    let home = home("endless");
    let out = home.join("out");
    for (table, column) in [("resources", "path"), ("meta", "value")] {
        write(1, &out).unwrap();
        let db = rusqlite::Connection::open(out.join(DATABASE)).unwrap();
        db.execute_batch(&format!(
            "ALTER TABLE {table} RENAME TO other;
             CREATE VIEW {table} AS WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n FROM x)
                SELECT 'synced' AS key, 'a' AS {column} FROM x;"
        ))
        .unwrap();
        drop(db);
        let start = std::time::Instant::now();
        write(1, &out).unwrap();
        assert!(start.elapsed() < Duration::from_secs(20), "{table}");
        fs::remove_dir_all(&out).unwrap();
    }
    // One step of this can take hours, so counting steps does not end it.
    write(1, &out).unwrap();
    let db = rusqlite::Connection::open(out.join(DATABASE)).unwrap();
    db.execute_batch(
        "PRAGMA writable_schema = ON;
         CREATE TABLE other AS SELECT * FROM resources;
         DROP TABLE not_used; DROP TABLE links; DROP TABLE resources;
         CREATE TABLE resources (id, account, region, service, type, name, arn, tags, config,
             path AS (length(hex(zeroblob(400000000 + length(id))))));
         INSERT INTO resources SELECT id || n, account, region, service, type, name, arn, tags,
             config FROM other, (WITH RECURSIVE x(n) AS
                 (SELECT 1 UNION ALL SELECT n + 1 FROM x WHERE n < 50) SELECT n FROM x);",
    )
    .unwrap();
    drop(db);
    let start = std::time::Instant::now();
    write(1, &out).unwrap();
    assert!(start.elapsed() < Duration::from_secs(20));
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn a_database_that_is_only_busy_is_not_damaged() {
    let home = home("held");
    let out = home.join("out");
    write(1, &out).unwrap();
    let db = rusqlite::Connection::open(out.join(DATABASE)).unwrap();
    db.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let mut worse = snapshot(1);
    worse.coverage = vec![CoverageRow {
        service: "sqs".into(),
        region: "us-east-1".into(),
        call: "ListQueues".into(),
        reach: Reach::List,
        parent: None,
        status: Status::Denied,
        reason: "".into(),
        count: 0,
    }];
    let result = worse.write(&Output::open(&out).unwrap());
    assert!(matches!(result, Err(WriteError::EarlierCopy { .. })));
    let text = result.unwrap_err().to_string();
    assert!(text.contains("delete that folder first"), "{text}");
    assert!(out.join(DATABASE).is_file());
    // A call that did not work for a few resources is only worth a note.
    worse.coverage[0].reach = Reach::One;
    worse.coverage[0].status = Status::Failed;
    let result = worse.write(&Output::open(&out).unwrap()).unwrap();
    assert_eq!(result.as_deref(), Some(NOT_COMPARED));
    fs::remove_dir_all(&home).unwrap();
}
