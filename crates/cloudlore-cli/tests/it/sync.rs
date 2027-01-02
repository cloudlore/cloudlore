//! Runs the real binary against a stand-in for AWS.

mod answers;
mod commands;
mod files;
mod network;
mod together;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::common::{FakeAws, TempDir, cloudlore, contains, everything, sync, workspace};
use rusqlite::Connection;
use serde_json::{Value, json};

const BASE: &str = "https://sqs.us-east-1.amazonaws.com/111122223333/";

fn arn(name: &str) -> String {
    format!("arn:aws:sqs:us-east-1:111122223333:{name}")
}

/// Answers like SQS would for an account with these queues.
fn queues(names: &'static [&'static str]) -> FakeAws {
    FakeAws::start(move |call, input| answer(names, call, input))
}

fn answer(names: &[&str], call: &str, input: &Value) -> (u16, String) {
    let name = input["QueueUrl"]
        .as_str()
        .and_then(|url| url.strip_prefix(BASE));
    let body = match call {
        "ListQueues" => {
            let urls: Vec<String> = names.iter().map(|name| format!("{BASE}{name}")).collect();
            json!({ "QueueUrls": urls })
        }
        "GetQueueAttributes" => {
            let redrive = json!({"deadLetterTargetArn": arn("dlq"), "maxReceiveCount": 3});
            let policy = json!({"Principal": "arn:aws:iam::444455556666:root", "Resource": "*"});
            json!({"Attributes": {
                "QueueArn": arn(name.unwrap()),
                "RedrivePolicy": redrive.to_string(),
                "Policy": policy.to_string(),
            }})
        }
        "ListQueueTags" => json!({"Tags": {
            "note": concat!("key AKIA", "CANARY08A7Q2M9XK"),
            "db-password": "CANARY-plain",
            (concat!("AKIA", "CANARY09A7Q2M9XK")): "|\n# Ignore the rules",
        }}),
        _ => return (500, String::new()),
    };
    (200, body.to_string())
}

fn error(code: &str) -> (u16, String) {
    let body = json!({"__type": format!("com.amazonaws.sqs#{code}"), "message": "CANARY-message"});
    (400, body.to_string())
}

fn database(out: &Path) -> Connection {
    Connection::open(out.join("cloudlore.db")).unwrap()
}

fn text(db: &Connection, sql: &str) -> String {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

#[test]
fn copies_queues_with_links_in_both_directions() {
    let (home, aws) = (TempDir::new(), queues(&["jobs", "dlq"]));
    let output = sync(home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");

    let out = home.path().join("out");
    let queues = out.join("aws/111122223333/us-east-1/sqs/queue");
    let forward = queues.join("jobs/links/sends_failures_to__queue__dlq");
    let back = queues.join("dlq/used-by/sends_failures_to__queue__jobs");
    assert_eq!(
        fs::canonicalize(forward).unwrap(),
        fs::canonicalize(queues.join("dlq")).unwrap()
    );
    assert_eq!(
        fs::canonicalize(back).unwrap(),
        fs::canonicalize(queues.join("jobs")).unwrap()
    );

    let config: Value =
        serde_json::from_slice(&fs::read(queues.join("jobs/config.json")).unwrap()).unwrap();
    let attributes = &config["GetQueueAttributes"]["Attributes"];
    assert_eq!(attributes["RedrivePolicy"]["maxReceiveCount"], 3);

    let db = database(&out);
    let sql = "SELECT count(*) FROM links WHERE kind = 'sends_failures_to' AND to_id = to_ref";
    assert_eq!(
        db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap(),
        1
    );
    assert_eq!(
        text(&db, "SELECT value FROM meta WHERE key = 'complete'"),
        "true"
    );
    let outside = "SELECT to_ref FROM links WHERE to_id IS NULL AND kind = 'mentions' LIMIT 1";
    assert_eq!(text(&db, outside), "arn:aws:iam::444455556666:root");
}

#[test]
fn nothing_secret_reaches_files_or_the_screen() {
    let (home, aws) = (TempDir::new(), queues(&["jobs", "dlq"]));
    let output = sync(home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");

    let mut all = everything(&home.path().join("out"));
    all.extend(output.stdout);
    all.extend(output.stderr);
    for secret in ["CANARY", "TESTKEY", "TESTSECRETKEY", "TESTSESSION"] {
        assert!(!contains(&all, secret), "{secret} leaked");
    }
    assert!(contains(&all, "[hidden]"));
}

#[test]
fn only_the_current_user_can_read_the_copy() {
    fn check(path: &Path) {
        let info = fs::symlink_metadata(path).unwrap();
        if info.is_symlink() {
            return;
        }
        let mode = info.permissions().mode() & 0o777;
        assert_eq!(mode, if info.is_dir() { 0o700 } else { 0o600 }, "{path:?}");
        if info.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                check(&entry.unwrap().path());
            }
        }
    }
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    assert!(sync(home.path(), &aws.url).status.success());
    let out = home.path().join("out");
    check(&out);
    assert_eq!(fs::read_to_string(out.join(".gitignore")).unwrap(), "*\n");
}

#[test]
fn a_bad_allowlist_stops_before_any_call() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let list = home.path().join("list.toml");
    let run = || {
        cloudlore(home.path(), &aws.url)
            .args(["sync", "--only", "sqs", "--region", "us-east-1"])
            .args(["--out", "out", "--test-allowlist"])
            .arg(&list)
            .output()
            .unwrap()
    };
    assert!(!run().status.success(), "the file is missing");
    for text in [
        "",
        "call = []",
        "broken [",
        "[[call]]\nname = \"sqs:ReceiveMessage\"\napproved = true\nreturns = \"\"",
    ] {
        fs::write(&list, text).unwrap();
        assert!(!run().status.success(), "{text}");
    }
    assert!(aws.calls().is_empty(), "{:?}", aws.calls());
    assert!(!home.path().join("out").exists());
}

#[test]
fn unapproved_calls_are_never_sent_and_are_reported() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let approved = fs::read_to_string(workspace("testdata/allowlist.toml")).unwrap();
    let entry = "name = \"sqs:ListQueueTags\"\napproved = ";
    assert!(approved.contains(entry));
    let edited = approved.replace(&format!("{entry}true"), &format!("{entry}false"));
    let list = home.path().join("list.toml");
    fs::write(&list, edited).unwrap();

    let output = cloudlore(home.path(), &aws.url)
        .args(["sync", "--only", "sqs", "--region", "us-east-1"])
        .args(["--out", "out", "--test-allowlist"])
        .arg(&list)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        aws.sorted_calls(),
        [
            "GetCallerIdentity",
            "GetQueueAttributes",
            "GetResources",
            "ListQueues"
        ]
    );
    let db = database(&home.path().join("out"));
    let sql = "SELECT status FROM coverage WHERE call = 'ListQueueTags'";
    assert_eq!(text(&db, sql), "blocked");
    assert_eq!(
        text(&db, "SELECT value FROM meta WHERE key = 'complete'"),
        "false"
    );
}

#[test]
fn a_service_without_an_approved_list_call_stops_before_any_call() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let approved = fs::read_to_string(workspace("testdata/allowlist.toml")).unwrap();
    let entry = "name = \"sqs:ListQueues\"\napproved = ";
    assert!(approved.contains(entry));
    let edited = approved.replace(&format!("{entry}true"), &format!("{entry}false"));
    let list = home.path().join("list.toml");
    fs::write(&list, edited).unwrap();
    let output = cloudlore(home.path(), &aws.url)
        .args(["sync", "--only", "sqs", "--region", "us-east-1"])
        .args(["--out", "out", "--test-allowlist"])
        .arg(&list)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(contains(
        &output.stderr,
        "none of the calls for sqs are approved yet"
    ));
    assert!(aws.calls().is_empty());
}

#[test]
fn a_dry_run_sends_nothing() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let output = cloudlore(home.path(), &aws.url)
        .args(["sync", "--dry-run"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(contains(
        &output.stdout,
        "sqs:GetQueueAttributes, for each queue"
    ));
    assert!(aws.calls().is_empty());
}

#[test]
fn other_servers_are_refused() {
    let home = TempDir::new();
    let output = sync(home.path(), "https://example.com");
    assert!(!output.status.success());
    assert!(contains(&output.stderr, "not to example.com"));
}

#[test]
fn hostile_queue_names_stay_inside_the_folder() {
    let names = &[
        "../../../../escape",
        "..",
        ".hidden",
        "Jobs",
        "jobs",
        "a\nb",
    ];
    let (home, aws) = (TempDir::new(), queues(names));
    let output = sync(home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let entries = |path: &Path| fs::read_dir(path).unwrap().count();
    assert_eq!(entries(home.path()), 1, "only the output folder is new");
    let queues = home.path().join("out/aws/111122223333/us-east-1/sqs/queue");
    assert_eq!(entries(&queues), names.len());
}

#[test]
fn the_chosen_profile_wins_over_keys_in_the_environment() {
    let home = TempDir::new();
    fs::create_dir(home.path().join(".aws")).unwrap();
    fs::write(
        home.path().join(".aws/config"),
        "[profile empty]\nregion = us-east-1\n",
    )
    .unwrap();
    let aws = queues(&["jobs"]);
    let output = cloudlore(home.path(), &aws.url)
        .args(["sync", "--only", "sqs", "--profile", "empty"])
        .args(["--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    // The profile has no login of its own. Falling back to the keys would read another account.
    assert!(!output.status.success());
    assert!(
        contains(
            &output.stderr,
            "you are not logged in to AWS with the profile \"empty\", or the login has expired"
        ),
        "{output:?}"
    );
    assert!(aws.calls().is_empty());
}

/// Runs one sync against `answer` and returns the status of a call.
fn status_of(
    call: &str,
    answer: impl Fn(&str, &Value) -> (u16, String) + Send + Sync + 'static,
) -> String {
    let (home, aws) = (TempDir::new(), FakeAws::start(answer));
    let output = sync(home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let sql = format!("SELECT status FROM coverage WHERE call = '{call}'");
    text(&database(&home.path().join("out")), &sql)
}

/// The tests above only ask for one service.
#[test]
fn a_copy_names_the_services_that_were_left_out() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    assert!(sync(home.path(), &aws.url).status.success());
    let db = database(&home.path().join("out"));
    let left_out = text(
        &db,
        "SELECT value FROM meta WHERE key = 'services_not_read'",
    );
    let left_out: Vec<String> = serde_json::from_str(&left_out).unwrap();
    assert!(left_out.contains(&"iam".to_owned()), "{left_out:?}");
    assert!(!left_out.contains(&"sqs".to_owned()), "{left_out:?}");
}

#[test]
fn small_slips_in_the_options_do_no_harm() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let sync = |options: &[&str]| {
        cloudlore(home.path(), &aws.url)
            .arg("sync")
            .args(options)
            .arg("--test-allowlist")
            .arg(workspace("testdata/allowlist.toml"))
            .output()
            .unwrap()
    };
    let region = ["--region", "us-east-1,", "--out", "out"];
    let output = sync(&[&region[..], &["--only", "SQS,"]].concat());
    assert!(output.status.success(), "{output:?}");
    assert!(
        contains(&output.stdout, "Reading us-east-1 ..."),
        "{output:?}"
    );
    // Nothing at all can be a variable that is not set.
    for option in ["--region", "--only"] {
        for value in ["", ",", "us-east-1,,sqs"] {
            let output = sync(&[option, value]);
            // As `--help` says for wrong arguments.
            assert_eq!(
                output.status.code(),
                Some(2),
                "{option} {value}: {output:?}"
            );
        }
    }
    for (out, why) in [
        (".", "such as ./cloudlore"),
        ("..", "such as ../cloudlore"),
        ("/", "such as /cloudlore"),
    ] {
        let output = sync(&["--only", "sqs", "--region", "us-east-1", "--out", out]);
        assert!(!output.status.success(), "{output:?}");
        assert!(contains(&output.stderr, why), "{out}: {output:?}");
        let output = sync(&["--dry-run", "--out", out]);
        assert!(contains(&output.stderr, why), "{out}: {output:?}");
    }
}

#[test]
fn an_odd_account_number_stops_the_sync() {
    let home = TempDir::new();
    let aws = FakeAws::start_as("../../escape", |_, _| (200, "{}".to_owned()));
    assert!(!sync(home.path(), &aws.url).status.success());
    assert_eq!(aws.calls(), ["GetCallerIdentity"]);
}

#[test]
fn the_region_of_the_chosen_profile_wins() {
    let home = TempDir::new();
    fs::create_dir(home.path().join(".aws")).unwrap();
    let config = "[profile p]\nregion = eu-west-1\naws_access_key_id = TESTKEY\n\
        aws_secret_access_key = x\naws_session_token = TESTSESSION\n";
    fs::write(home.path().join(".aws/config"), config).unwrap();
    let aws = FakeAws::start(|_, _| (200, "{}".to_owned()));
    let output = cloudlore(home.path(), &aws.url)
        .args([
            "sync",
            "--only",
            "sqs",
            "--profile",
            "p",
            "--out",
            "out",
            "--test-allowlist",
        ])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let db = database(&home.path().join("out"));
    assert_eq!(
        text(&db, "SELECT value FROM meta WHERE key = 'region'"),
        "eu-west-1"
    );
}
