//! The commands that read a finished copy.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::common::{FakeAws, TempDir, cloudlore, everything, sync};
use serde_json::json;

const QUEUE: &str = "https://sqs.us-east-1.amazonaws.com/111122223333/jobs";

fn account() -> FakeAws {
    FakeAws::start(|call, _| {
        let body = match call {
            "ListQueues" => json!({ "QueueUrls": [QUEUE] }),
            "GetQueueAttributes" => json!({"Attributes": {
                "QueueArn": "arn:aws:sqs:us-east-1:111122223333:jobs",
            }}),
            _ => json!({"Tags": {"password": "CANARY-plain"}}),
        };
        (200, body.to_string())
    })
}

fn run(home: &Path, args: &[&str]) -> Output {
    // Port 9 refuses, so anything that wants to reach AWS fails.
    let mut command = cloudlore(home, "http://127.0.0.1:9");
    command.args(args).output().unwrap()
}

fn text(output: &Output) -> String {
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{error}");
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn questions_need_only_the_copy() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let sent = aws.calls().len();
    let before = everything(&home.path().join("out"));
    for (args, expected) in [
        (&["show", "queue/jobs"][..], "## sqs/queue/jobs\n"),
        (&["used-by", "jobs"], "Who has access is UNKNOWN"),
        (&["find", "queue"], "## sqs/queue (1)\njobs\n"),
        (&["find"], "- sqs/queue 1\n"),
        (&["unused", "queue"], "- sqs/queue: jobs\n"),
        (&["sql", "SELECT name FROM resources"], "name\njobs\n"),
        (&["sql"], "-- Find a resource\n"),
    ] {
        let mut args = args.to_vec();
        args.extend(["--from", "out"]);
        let answer = text(&run(home.path(), &args));
        assert!(answer.contains(expected), "{answer}");
        assert!(!answer.contains("CANARY"), "{answer}");
        assert!(
            answer.contains("Copied from AWS account 111122223333 at 20"),
            "{answer}"
        );
    }
    assert_eq!(aws.calls().len(), sent);
    assert!(everything(&home.path().join("out")) == before);

    // Without --from, it looks where a sync puts the copy by default.
    let failed = run(home.path(), &["show", "jobs"]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("cloudlore is not a copy"));
}

/// The answer of `sql`, which has to be an error.
fn refused(home: &Path, query: &str) -> String {
    fails(home, &["sql", query, "--from", "out"])
}

fn fails(home: &Path, args: &[&str]) -> String {
    String::from_utf8(failed(home, args, Stdio::piped())).unwrap()
}

/// What it wrote to `stderr`, if that is a pipe of its own.
fn failed(home: &Path, args: &[&str], stderr: Stdio) -> Vec<u8> {
    let mut child = cloudlore(home, "http://127.0.0.1:9")
        .args(args)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap();
    // On a slow computer it can take longer than cloudlore allows, but never this long.
    let end = Instant::now() + Duration::from_secs(90);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            panic!("still running: {args:?}");
        }
        thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{args:?}");
    output.stderr
}

#[test]
fn a_query_that_never_ends_is_stopped() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let endless = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
        SELECT count(*) FROM n";
    let error = refused(home.path(), endless);
    assert!(error.contains("took longer than 20 seconds"), "{error}");
}

/// SQLite can only stop between two steps, and this is one. It would need many minutes.
const ENDLESS_STEP: &str = "WITH t(x) AS (SELECT hex(zeroblob(4000000)))
    SELECT instr(x, substr(x, 1, 4000000) || '1') FROM t";

#[test]
fn a_single_function_that_never_ends_is_stopped() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let error = refused(home.path(), ENDLESS_STEP);
    assert!(
        error.starts_with("Error: the query took longer than 20 seconds"),
        "{error}"
    );
}

/// As after an agent is gone. Then nobody is left to stop the query.
#[test]
fn an_error_that_nobody_reads_still_ends_the_program() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    for args in [
        ["show", "jobs", "--from", "nowhere"],
        ["sql", ENDLESS_STEP, "--from", "out"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        failed(home.path(), &args, writer.into());
    }
}

/// Somebody can hand over a copy that keeps every command busy.
#[test]
fn a_copy_that_keeps_a_command_busy_is_given_up() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let db = Connection::open(home.path().join("out/cloudlore.db")).unwrap();
    db.execute_batch(
        "DROP VIEW connections; DROP VIEW access; DROP VIEW unused; DROP TABLE links;
         CREATE VIEW links AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
         SELECT i AS from_id, i AS to_id, '' AS to_ref, '' AS kind, '' AS detail,
             '' AS source_field, 0 AS is_pattern FROM n",
    )
    .unwrap();
    let error = fails(home.path(), &["used-by", "jobs", "--from", "out"]);
    assert!(
        error.starts_with("Error: the answer took longer than 30 seconds"),
        "{error}"
    );
}

/// Many values that are small enough, and too much together.
#[test]
fn a_query_that_needs_too_much_memory_is_stopped() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let query = |size: usize| {
        let values: Vec<String> = (0..80)
            .map(|n| format!("length(group_concat(zeroblob({size}) || {n}))"))
            .collect();
        format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100)
            SELECT {} FROM n",
            values.join(", ")
        )
    };
    let values = vec!["hex(zeroblob(4500000))"; 60].join(", ");
    let numbers = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)";
    for large in [
        query(90_000),
        format!("SELECT {values}"),
        // SQLite would else put a large sort into a file, and nothing limits that one.
        format!(
            "{numbers} SELECT length(x) FROM (SELECT randomblob(1000000) AS x FROM n ORDER BY x)
            LIMIT 1"
        ),
        format!(
            "{numbers} SELECT length(group_concat(x))
            FROM (SELECT zeroblob(9000000) || i AS x FROM n ORDER BY x)"
        ),
    ] {
        let error = refused(home.path(), &large);
        assert!(error.contains("out of memory"), "{large}: {error}");
    }
    text(&run(home.path(), &["sql", &query(90), "--from", "out"]));
}

/// The examples in `AGENTS.md` start with a comment.
#[test]
fn a_query_may_start_with_a_comment() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let query = "-- All names\nSELECT name FROM resources";
    for args in [
        ["sql", query, "--from", "out"],
        ["sql", "--from", "out", query],
    ] {
        let answer = text(&run(home.path(), &args));
        assert!(answer.starts_with("name\n"), "{args:?}: {answer}");
    }
    for args in [&["sql", "--help"][..], &["sql", "--from", "out"]] {
        let answer = text(&run(home.path(), args));
        assert!(!answer.starts_with("name\n"), "{args:?}: {answer}");
    }
    assert!(text(&run(home.path(), &["sql", "--help"])).contains("Usage: cloudlore sql"));
}

#[test]
fn a_reader_may_stop_early() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let mut child = cloudlore(home.path(), "http://127.0.0.1:9")
        .args(["sql", "--from", "out"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let mut error = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert!(child.wait().unwrap().success(), "{error}");
    assert_eq!(error, "");
}

/// An agent that followed a path from an answer is in one of these.
#[test]
fn commands_work_in_every_folder_of_the_copy() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let out = home.path().join("out");
    let mut folders = vec![out.clone()];
    let deepest = loop {
        let last = folders.last().unwrap();
        let mut inside: Vec<_> = fs::read_dir(last)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_dir())
            .map(|entry| entry.path())
            .collect();
        inside.sort();
        match inside.into_iter().next() {
            Some(folder) => folders.push(folder),
            None => break folders.len(),
        }
    };
    assert!(deepest > 5);
    let ask = |folder: &Path| {
        let mut command = cloudlore(home.path(), "http://127.0.0.1:9");
        text(&command.current_dir(folder).arg("find").output().unwrap())
    };
    let expected = ask(&out);
    for folder in folders {
        assert_eq!(ask(&folder), expected, "{}", folder.display());
    }
    // Next to a copy with another name, there is none.
    let mut command = cloudlore(home.path(), "http://127.0.0.1:9");
    let output = command.current_dir(home.path()).arg("find").output();
    assert!(!output.unwrap().status.success());
}

/// With a file for the sort, this query has enough memory, and fills the disk with 600 MB.
#[test]
fn a_sort_that_needs_a_file_is_refused() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let query = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 600)
        SELECT sum(length(x)) FROM (SELECT randomblob(1000000) AS x FROM n ORDER BY x LIMIT 600)";
    let error = refused(home.path(), query);
    assert!(error.contains("out of memory"), "{error}");
}

#[test]
fn the_skill_names_the_copy_and_replaces_only_itself() {
    let (home, aws) = (TempDir::new(), account());
    text(&sync(home.path(), &aws.url));
    let printed = text(&run(home.path(), &["skill", "--from", "out"]));
    assert!(printed.starts_with("---\nname: cloudlore\ndescription: "));
    let out = fs::canonicalize(home.path().join("out")).unwrap();
    assert!(
        printed.contains(&format!("`--from '{}'`", out.display())),
        "{printed}"
    );
    assert!(
        printed.contains("the AWS account 111122223333"),
        "{printed}"
    );
    // Every command that it names exists.
    for command in ["show", "used-by", "find", "unused", "sql"] {
        assert!(
            printed.contains(&format!("- `cloudlore {command} ")),
            "{command}"
        );
        text(&run(home.path(), &[command, "--help"]));
    }

    let args = ["skill", "--from", "out", "--into", "skills"];
    let file = home.path().join("skills/cloudlore/SKILL.md");
    for _ in 0..2 {
        text(&run(home.path(), &args));
        assert_eq!(fs::read_to_string(&file).unwrap(), printed);
    }
    fs::write(&file, "mine").unwrap();
    assert!(!run(home.path(), &args).status.success());
    assert_eq!(fs::read_to_string(&file).unwrap(), "mine");
    assert!(
        !run(home.path(), &["skill", "--from", "nowhere"])
            .status
            .success()
    );
}
