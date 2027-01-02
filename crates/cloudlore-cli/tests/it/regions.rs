//! Which regions are read, and what happens if one of several does not work.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use super::common::{FakeAws, HANGS_UP, TempDir, cloudlore, contains, workspace};
use rusqlite::Connection;
use serde_json::{Value, json};

const EMPTY: &str = "{}";

/// All regions that the account has switched on.
fn switched_on(names: &[&str]) -> (u16, String) {
    let items: String = names
        .iter()
        .map(|name| format!("<item><regionName>{name}</regionName></item>"))
        .collect();
    let list = format!("<regionInfo>{items}</regionInfo>");
    (
        200,
        format!("<DescribeRegionsResponse>{list}</DescribeRegionsResponse>"),
    )
}

/// Answers of a region with these queues and nothing else.
fn region_with(region: &str, queues: &[&str], call: &str) -> Option<(u16, String)> {
    let urls = queues
        .iter()
        .map(|name| format!("https://sqs.{region}.amazonaws.com/111122223333/{name}"));
    let answer = match call {
        "ListQueues" => json!({"QueueUrls": urls.collect::<Vec<_>>()}).to_string(),
        "GetQueueAttributes" => json!({"Attributes": {"DelaySeconds": "0"}}).to_string(),
        "ListQueueTags" => EMPTY.to_owned(),
        "DescribeInstances" => {
            "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>".to_owned()
        }
        "DescribeDBInstances" => "<DescribeDBInstancesResponse><DescribeDBInstancesResult>\
             <DBInstances/></DescribeDBInstancesResult></DescribeDBInstancesResponse>"
            .to_owned(),
        "ListClusters" => json!({"clusterArns": []}).to_string(),
        "ListTables" => json!({"TableNames": []}).to_string(),
        "/2015-03-31/functions" => json!({"Functions": []}).to_string(),
        _ => return None,
    };
    Some((200, answer))
}

/// Queues in some of three regions.
fn account(all: &'static [(&'static str, &'static [&'static str])]) -> FakeAws {
    FakeAws::start_in_regions(move |region, call, _| {
        if call == "DescribeRegions" {
            return Some(switched_on(&["ap-south-1", "eu-west-1", "us-east-1"]));
        }
        let queues = all.iter().find(|(name, _)| *name == region);
        region_with(region, queues.map_or(&[], |(_, queues)| *queues), call)
    })
}

fn sync(home: &Path, aws: &FakeAws, options: &[&str]) -> Output {
    sync_command(home, aws, options).output().unwrap()
}

fn sync_command(home: &Path, aws: &FakeAws, options: &[&str]) -> Command {
    let mut command = cloudlore(home, &aws.url);
    command
        .args(["sync", "--only", "sqs", "--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .args(options);
    command
}

fn rows(home: &Path, sql: &str) -> Vec<String> {
    let db = Connection::open(home.join("out/cloudlore.db")).unwrap();
    let mut query = db.prepare(sql).unwrap();
    let rows = query.query_map([], |row| row.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

const IDS: &str = "SELECT id FROM resources ORDER BY id";
const REGION: &str = "SELECT value FROM meta WHERE key = 'region'";

/// The regions that a call was made in, sorted and without repeats.
fn asked(aws: &FakeAws, call: &str) -> Vec<String> {
    let calls = aws.calls().into_iter().zip(aws.scopes());
    let mut regions: Vec<String> = calls
        .filter(|(name, _)| name == call)
        .map(|(_, scope)| scope.split('/').next().unwrap().to_owned())
        .collect();
    regions.sort();
    regions.dedup();
    regions
}

#[test]
fn a_single_region_in_use_is_read_without_a_question() {
    let home = TempDir::new();
    // Not the region of the user's setup.
    let aws = account(&[("eu-west-1", &["jobs"])]);
    let output = sync(home.path(), &aws, &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        contains(&output.stdout, "Found something only in eu-west-1."),
        "{output:?}"
    );
    let note = "Nothing found in 2 other regions. --region can add them.";
    assert!(contains(&output.stdout, note), "{output:?}");
    assert_eq!(
        rows(home.path(), IDS),
        ["arn:aws:sqs:eu-west-1:111122223333:jobs"]
    );
    assert_eq!(rows(home.path(), REGION), ["eu-west-1"]);
    // Looking is not reading.
    assert_eq!(asked(&aws, "GetQueueAttributes"), ["eu-west-1"]);
    let all = ["ap-south-1", "eu-west-1", "us-east-1"];
    assert_eq!(asked(&aws, "ListQueues"), all);
}

/// The same names in both, as when one stack is deployed twice.
#[test]
fn without_a_terminal_all_regions_in_use_are_read_and_remembered() {
    let home = TempDir::new();
    let aws = account(&[("eu-west-1", &["jobs", "old"]), ("us-east-1", &["jobs"])]);
    let output = sync(home.path(), &aws, &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        contains(&output.stdout, "Reading eu-west-1, us-east-1 ..."),
        "{output:?}"
    );
    let ids = [
        "arn:aws:sqs:eu-west-1:111122223333:jobs",
        "arn:aws:sqs:eu-west-1:111122223333:old",
        "arn:aws:sqs:us-east-1:111122223333:jobs",
    ];
    assert_eq!(rows(home.path(), IDS), ids);
    assert_eq!(rows(home.path(), REGION), ["eu-west-1,us-east-1"]);
    let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    assert!(
        coverage.contains("in eu-west-1 and us-east-1."),
        "{coverage}"
    );
    let show = |name: &str| {
        let mut command = cloudlore(home.path(), "");
        let output = command
            .args(["show", name, "--from", "out"])
            .output()
            .unwrap();
        String::from_utf8([output.stdout, output.stderr].concat()).unwrap()
    };
    let both = show("queue/jobs");
    assert!(both.contains(ids[0]) && both.contains(ids[2]), "{both}");

    // The plan has the calls that look, because it cannot know the account of the next sync.
    let plan = |out: &str| {
        let output = sync(home.path(), &aws, &["--dry-run"]);
        assert!(output.status.success(), "{out}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let known = "\nThe copy in out knows its regions. A sync of the same account reads those, and \
        does not send the calls that find the regions.\n";
    assert!(plan("with a copy").contains(known));
    let moved = home.path().join("moved");
    fs::rename(home.path().join("out"), &moved).unwrap();
    assert!(!plan("without one").contains("knows its regions"));
    fs::rename(&moved, home.path().join("out")).unwrap();

    // Another region is in use now, but nobody looks again.
    let aws = account(&[("ap-south-1", &["new"]), ("us-east-1", &["jobs"])]);
    let output = sync(home.path(), &aws, &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        contains(&output.stdout, "Same regions as last time."),
        "{output:?}"
    );
    assert_eq!(asked(&aws, "ListQueues"), ["eu-west-1", "us-east-1"]);
    assert!(!aws.calls().contains(&"DescribeRegions".to_owned()));

    // Unless the copy is of another account.
    let db = Connection::open(home.path().join("out/cloudlore.db")).unwrap();
    db.execute(
        "UPDATE meta SET value = '999999999999' WHERE key = 'account'",
        [],
    )
    .unwrap();
    let output = sync(home.path(), &aws, &[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(rows(home.path(), REGION), ["ap-south-1,us-east-1"]);
}

#[test]
fn named_regions_are_read_without_looking() {
    let home = TempDir::new();
    let aws = account(&[("eu-west-1", &["jobs"]), ("us-east-1", &["jobs"])]);
    let output = sync(home.path(), &aws, &["--region", "ap-south-1,eu-west-1"]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(asked(&aws, "ListQueues"), ["ap-south-1", "eu-west-1"]);
    assert!(!aws.calls().contains(&"DescribeRegions".to_owned()));
    let output = sync(home.path(), &aws, &["--region", "eu-west-1,evil.example/"]);
    assert!(
        contains(&output.stderr, "\"evil.example/\" is not the name of"),
        "{output:?}"
    );
}

#[test]
fn if_nobody_may_look_the_region_of_the_setup_is_read() {
    let home = TempDir::new();
    let aws = FakeAws::start_in_regions(|region, call, _| match call {
        "DescribeRegions" => Some((403, String::new())),
        _ => region_with(region, &["jobs"], call),
    });
    let output = sync(home.path(), &aws, &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        contains(&output.stdout, "so only us-east-1 is read"),
        "{output:?}"
    );
    assert_eq!(asked(&aws, "ListQueues"), ["us-east-1"]);

    let home = TempDir::new();
    let output = cloudlore(home.path(), &aws.url)
        .env_remove("AWS_REGION")
        .args(["sync", "--only", "sqs", "--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        contains(&output.stderr, "Name one with --region"),
        "{output:?}"
    );
}

/// A login that may not list queues cannot say that there are none. So such a region is read too.
#[test]
fn a_region_that_was_not_fully_seen_is_not_left_out() {
    let home = TempDir::new();
    let aws = FakeAws::start_in_regions(|region, call, _| match (region, call) {
        (_, "DescribeRegions") => Some(switched_on(&["ap-south-1", "eu-west-1", "us-east-1"])),
        ("ap-south-1", "ListQueues") => Some((403, String::new())),
        ("eu-west-1", _) => region_with(region, &["jobs"], call),
        _ => region_with(region, &[], call),
    });
    let output = sync(home.path(), &aws, &[]);
    assert!(output.status.success(), "{output:?}");
    let note = "Not every call worked in ap-south-1.";
    assert!(contains(&output.stdout, note), "{output:?}");
    assert_eq!(rows(home.path(), REGION), ["ap-south-1,eu-west-1"]);
    let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    assert!(coverage.contains("This copy is incomplete."), "{coverage}");
}

#[test]
fn a_region_that_was_switched_off_is_left_out_with_a_note() {
    let home = TempDir::new();
    let good = account(&[("ap-south-1", &["jobs"]), ("eu-west-1", &["jobs"])]);
    assert!(sync(home.path(), &good, &[]).status.success());
    let aws = FakeAws::start_in_regions(|region, call, _| match (region, call) {
        (_, "DescribeRegions") => Some(switched_on(&["eu-west-1", "us-east-1"])),
        ("ap-south-1", _) => Some(broken("refuses", call)),
        ("eu-west-1", _) => region_with(region, &["jobs"], call),
        _ => region_with(region, &[], call),
    });
    let output = sync(home.path(), &aws, &["--choose"]);
    assert!(output.status.success(), "{output:?}");
    let note = "switched off now, so left out: ap-south-1.";
    assert!(contains(&output.stdout, note), "{output:?}");
    assert_eq!(rows(home.path(), REGION), ["eu-west-1"]);
}

/// In a private network, or behind a firewall, often only the own region can be reached. Each question to
/// the others takes a minute to fail.
#[test]
fn a_region_that_gives_no_answer_is_left_out_and_named() {
    let is_open = Arc::new(AtomicBool::new(false));
    let switch = Arc::clone(&is_open);
    let aws = FakeAws::start_in_regions(move |region, call, _| {
        let is_lost = region != "eu-west-1" && !switch.load(Ordering::SeqCst);
        match (region, call) {
            (_, "DescribeRegions") => Some(switched_on(&["ap-south-1", "eu-west-1", "us-east-1"])),
            _ if is_lost => Some((HANGS_UP, String::new())),
            ("us-east-1", _) => region_with(region, &[], call),
            _ => region_with(region, &["jobs"], call),
        }
    });
    let home = TempDir::new();
    let run = |region: &str| {
        cloudlore(home.path(), &aws.url)
            .env("AWS_REGION", region)
            .args(["sync", "--only", "sqs", "--out", "out", "--test-allowlist"])
            .arg(workspace("testdata/allowlist.toml"))
            .output()
            .unwrap()
    };
    let output = run("eu-west-1");
    assert!(output.status.success(), "{output:?}");
    let note = "No answer from ap-south-1, us-east-1, so nothing there is read.";
    assert!(contains(&output.stdout, note), "{output:?}");
    let jobs = ["arn:aws:sqs:eu-west-1:111122223333:jobs"];
    assert_eq!(rows(home.path(), IDS), jobs);
    // The five tries of one question, and one of each other.
    let calls = aws.calls().into_iter().zip(aws.scopes());
    let lost = calls.filter(|(_, scope)| scope.starts_with("us-east-1/"));
    assert_eq!(lost.count(), 5 + 6);
    // The copy says what it does not have.
    let gaps = "SELECT region || ' ' || call || ': ' || reason FROM coverage
         WHERE status = 'failed' ORDER BY region";
    let why = "ListQueues: AWS did not answer in this region, so nothing was asked there";
    assert_eq!(
        rows(home.path(), gaps),
        [format!("ap-south-1 {why}"), format!("us-east-1 {why}")]
    );
    assert_eq!(rows(home.path(), REGION), ["eu-west-1"]);

    // Nobody chose that, so the next sync looks again.
    is_open.store(true, Ordering::SeqCst);
    let output = run("eu-west-1");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(rows(home.path(), REGION), ["ap-south-1,eu-west-1"]);
    assert_eq!(rows(home.path(), IDS).len(), 2);
    // Now the copy has it, and a copy without it must not replace that one.
    is_open.store(false, Ordering::SeqCst);
    let output = sync(home.path(), &aws, &["--choose"]);
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(rows(home.path(), IDS).len(), 2);
}

/// In a private network each service has an address of its own, and some are missing.
#[test]
fn a_region_where_one_service_gives_no_answer_is_still_read() {
    for silent in ["DescribeInstances", "GetResources"] {
        let aws = FakeAws::start_in_regions(move |region, call, _| match (region, call) {
            (_, "DescribeRegions") => Some(switched_on(&["eu-west-1", "us-east-1"])),
            ("eu-west-1", call) if call == silent => Some((HANGS_UP, String::new())),
            ("eu-west-1", _) => region_with(region, &["jobs"], call),
            _ => region_with(region, &[], call),
        });
        let home = TempDir::new();
        let output = sync(home.path(), &aws, &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(rows(home.path(), REGION), ["eu-west-1"], "{silent}");
        assert_eq!(rows(home.path(), IDS).len(), 1, "{silent}");
    }
}

/// `--choose` looks again, and must not forget what the copy has if one region does not answer.
#[test]
fn looking_again_never_drops_a_region_of_the_copy_silently() {
    for broken_call in ["DescribeRegions", "ListQueues"] {
        let home = TempDir::new();
        let good = account(&[("eu-west-1", &["jobs"]), ("us-east-1", &["jobs"])]);
        assert!(sync(home.path(), &good, &[]).status.success());
        let aws = FakeAws::start_in_regions(move |region, call, _| match (region, call) {
            _ if call == broken_call && (region == "eu-west-1" || call == "DescribeRegions") => {
                Some((403, String::new()))
            }
            (_, "DescribeRegions") => Some(switched_on(&["eu-west-1", "us-east-1"])),
            _ => region_with(region, &["jobs"], call),
        });
        let output = sync(home.path(), &aws, &["--choose"]);
        // If it can be read, it is. If not, the copy that has it stays.
        let is_readable = broken_call == "DescribeRegions";
        assert_eq!(output.status.success(), is_readable, "{output:?}");
        assert_eq!(rows(home.path(), IDS).len(), 2, "{output:?}");
    }
}

/// Without a service that has regions, nobody looked. A later sync must not take that for a choice.
/// Somebody else can have made the copy, and their text would end up in the terminal.
#[test]
fn what_is_no_region_in_the_copy_is_passed_over() {
    let aws = account(&[("us-east-1", &["jobs"])]);
    let home = TempDir::new();
    let first = sync(home.path(), &aws, &["--region", "us-east-1"]);
    assert!(first.status.success(), "{first:?}");
    let db = Connection::open(home.path().join("out/cloudlore.db")).unwrap();
    let odd = "UPDATE meta SET value = 'CANARY\u{1b}[2J,us-east-1' WHERE key = 'region'";
    assert_eq!(db.execute(odd, []).unwrap(), 1);
    let second = sync(home.path(), &aws, &[]);
    assert!(second.status.success(), "{second:?}");
    for said in [&second.stdout, &second.stderr] {
        assert!(!contains(said, "CANARY"), "{second:?}");
    }
    let regions = "SELECT value FROM meta WHERE key = 'region'";
    assert_eq!(rows(home.path(), regions), ["us-east-1"]);
}

#[test]
fn a_region_that_nobody_chose_is_not_remembered() {
    let home = TempDir::new();
    let aws = account(&[("eu-west-1", &["jobs"])]);
    let run = |only: &str| {
        cloudlore(home.path(), &aws.url)
            .args(["sync", "--only", only, "--out", "out", "--test-allowlist"])
            .arg(workspace("testdata/allowlist.toml"))
            .output()
            .unwrap()
    };
    let first = run("route53");
    assert!(first.status.success(), "{first:?}");
    assert_eq!(rows(home.path(), REGION), ["us-east-1"]);
    let second = run("sqs");
    assert!(second.status.success(), "{second:?}");
    assert_eq!(rows(home.path(), REGION), ["eu-west-1"]);
}

/// The first region also has what belongs to no region. If it is switched off, that is not a
/// problem of the login.
#[test]
fn a_switched_off_home_region_is_named() {
    let home = TempDir::new();
    let aws = FakeAws::start_in_regions(|region, call, _| {
        if region == "ap-south-1" {
            return Some(broken("refuses", call));
        }
        region_with(region, &["jobs"], call)
    });
    let good = account(&[("ap-south-1", &["jobs"]), ("eu-west-1", &["jobs"])]);
    assert!(sync(home.path(), &good, &[]).status.success());
    let output = sync(home.path(), &aws, &[]);
    assert!(
        contains(&output.stderr, "ap-south-1 does not work"),
        "{output:?}"
    );
    assert!(
        contains(&output.stderr, "Leave it out with --region"),
        "{output:?}"
    );
}

/// Buckets and roles are read anyway, so they do not make a region one that is in use.
#[test]
fn only_tags_of_the_region_itself_count() {
    let home = TempDir::new();
    let aws = FakeAws::start_in_regions(|region, call, _| {
        let arn = match (region, call) {
            (_, "DescribeRegions") => return Some(switched_on(&["eu-west-1", "us-east-1"])),
            ("us-east-1", "GetResources") => "arn:aws:iam::111122223333:role/x",
            ("eu-west-1", "GetResources") => "arn:aws:sns:eu-west-1:111122223333:x",
            _ => return region_with(region, &[], call),
        };
        let list = json!([{"ResourceARN": arn, "Tags": []}]);
        Some((200, json!({"ResourceTagMappingList": list}).to_string()))
    });
    let output = sync(home.path(), &aws, &[]);
    assert!(
        contains(&output.stdout, "Found something only in eu-west-1."),
        "{output:?}"
    );
}

#[test]
fn strict_mode_checks_the_login_before_it_looks() {
    let home = TempDir::new();
    let aws = account(&[("eu-west-1", &["jobs"])]);
    let output = sync(home.path(), &aws, &["--strict"]);
    assert!(contains(&output.stderr, "strict mode"), "{output:?}");
    let calls = ["GetCallerIdentity", "GetAccountAuthorizationDetails"];
    assert_eq!(aws.calls(), calls);
}

/// What `ap-south-1` answers while it does not work.
fn broken(how: &str, call: &str) -> (u16, String) {
    match how {
        "refuses" => (
            403,
            json!({"__type": "UnrecognizedClientException"}).to_string(),
        ),
        "denies" if call == "ListQueues" => {
            (400, json!({"__type": "AccessDeniedException"}).to_string())
        }
        "denies" => (200, EMPTY.to_owned()),
        _ => (HANGS_UP, String::new()),
    }
}

#[test]
fn a_region_that_does_not_work_is_a_gap_and_not_the_end() {
    for how in ["refuses", "denies", "hangs up"] {
        let is_broken = Arc::new(AtomicBool::new(true));
        let switch = Arc::clone(&is_broken);
        let aws = FakeAws::start_in_regions(move |region, call, _| {
            if region == "ap-south-1" && switch.load(Ordering::SeqCst) {
                let is_login = how == "denies" && call == "GetCallerIdentity";
                return (!is_login).then(|| broken(how, call));
            }
            region_with(region, &["jobs"], call)
        });
        let home = TempDir::new();
        let regions = ["--region", "ap-south-1,us-east-1"];
        let first = sync(home.path(), &aws, &regions);
        assert!(first.status.success(), "{how}: {first:?}");
        assert_eq!(
            rows(home.path(), IDS),
            ["arn:aws:sqs:us-east-1:111122223333:jobs"]
        );
        let gaps = "SELECT DISTINCT region || ' ' || service FROM coverage
             WHERE status IN ('failed', 'denied')";
        assert_eq!(rows(home.path(), gaps), ["ap-south-1 sqs"], "{how}");
        let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
        assert!(coverage.contains("This copy is incomplete."), "{how}");
        let find = cloudlore(home.path(), "")
            .args(["find", "jobs", "--from", "out"])
            .output();
        let find = find.unwrap();
        assert!(
            contains(&find.stdout, "sqs:ListQueues") && contains(&find.stdout, " in ap-south-1"),
            "{find:?}"
        );

        is_broken.store(false, Ordering::SeqCst);
        let good = sync(home.path(), &aws, &regions);
        assert!(good.status.success(), "{how}: {good:?}");
        assert_eq!(rows(home.path(), IDS).len(), 2, "{how}");

        // The copy that has this region is worth more.
        is_broken.store(true, Ordering::SeqCst);
        let worse = sync(home.path(), &aws, &regions);
        assert!(!worse.status.success(), "{how}: {worse:?}");
        assert!(
            contains(
                &worse.stderr,
                "sqs:ListQueues in ap-south-1 worked last time"
            ),
            "{worse:?}"
        );
        assert_eq!(rows(home.path(), IDS).len(), 2, "{how}");
        // The rest is about the copies, not about how it fails, and every try takes a while.
        if how == "hangs up" {
            continue;
        }
        // Without it, there is nothing worse about the rest.
        let without = sync(home.path(), &aws, &["--region", "us-east-1"]);
        assert!(without.status.success(), "{how}: {without:?}");
        // A new region that does not work takes nothing away.
        let added = sync(home.path(), &aws, &regions);
        assert!(added.status.success(), "{how}: {added:?}");
    }
}

/// If the login ends, the region that everything else is read in must not look like the only one
/// that works.
#[test]
fn a_login_that_ends_stops_everything() {
    let home = TempDir::new();
    let aws = FakeAws::start_in_regions(|region, call, _| match call {
        "GetQueueAttributes" => Some((400, json!({"__type": "ExpiredTokenException"}).to_string())),
        _ => region_with(region, &["jobs"], call),
    });
    let output = sync(home.path(), &aws, &["--region", "eu-west-1,us-east-1"]);
    assert!(
        contains(&output.stderr, "login stopped working"),
        "{output:?}"
    );
    assert!(!home.path().join("out").exists());
}

/// Each region has its own address that says whether the login works. A slow one is no reason for
/// the other regions to wait.
#[test]
fn a_slow_answer_about_the_login_only_holds_up_its_region() {
    // The regions that wait for that answer, and whether they ever did so together.
    let waiting = Arc::new((Mutex::new(HashSet::new()), Condvar::new()));
    let together = Arc::new(AtomicBool::new(false));
    let (state, seen) = (Arc::clone(&waiting), Arc::clone(&together));
    let started = AtomicBool::new(false);
    let aws = FakeAws::start_in_regions(move |region, call, _| match call {
        "ListQueues" => {
            started.store(true, Ordering::SeqCst);
            Some((400, json!({"__type": "InvalidClientTokenId"}).to_string()))
        }
        "GetCallerIdentity" if started.load(Ordering::SeqCst) => {
            let (regions, changed) = &*state;
            let mut regions = regions.lock().unwrap();
            regions.insert(region.to_owned());
            changed.notify_all();
            let limit = Duration::from_secs(8);
            let (regions, _) = changed
                .wait_timeout_while(regions, limit, |regions| regions.len() < 2)
                .unwrap();
            seen.fetch_or(regions.len() > 1, Ordering::SeqCst);
            drop(regions);
            // After the limit, the other region must not count as one that waited with it.
            if !seen.load(Ordering::SeqCst) {
                state.0.lock().unwrap().remove(region);
            }
            None
        }
        _ => region_with(region, &["jobs"], call),
    });
    let home = TempDir::new();
    let output = sync(home.path(), &aws, &["--region", "eu-west-1,us-east-1"]);
    assert!(output.status.success(), "{output:?}");
    assert!(together.load(Ordering::SeqCst), "{:?}", aws.calls());
}

/// What belongs to no region is read once, in us-east-1 if that is one of them.
#[test]
fn buckets_are_read_once() {
    for (regions, home_region) in [
        ("eu-west-1,us-east-1", "us-east-1"),
        ("eu-west-1,ap-south-1", "ap-south-1"),
    ] {
        let aws = FakeAws::start_in_regions(|region, call, _| match call {
            "/?max-buckets=1000" => Some((
                200,
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>files</Name>\
                 <BucketRegion>eu-west-1</BucketRegion></Bucket></Buckets>\
                 </ListAllMyBucketsResult>"
                    .to_owned(),
            )),
            _ => region_with(region, &["jobs"], call),
        });
        let home = TempDir::new();
        let output = sync(home.path(), &aws, &["--only", "s3", "--region", regions]);
        assert!(output.status.success(), "{output:?}");
        let sql = "SELECT id FROM resources WHERE service = 's3'";
        assert_eq!(
            rows(home.path(), sql),
            ["arn:aws:s3:::files"],
            "{:?}",
            aws.calls()
        );
        let sql = "SELECT DISTINCT region FROM coverage WHERE call = 'ListBuckets'";
        assert_eq!(rows(home.path(), sql), [home_region]);
        let lists = aws
            .calls()
            .iter()
            .zip(aws.scopes())
            .filter(|(call, scope)| {
                scope.ends_with("/s3") && !call.contains("files") && call.starts_with("/?")
            })
            .count();
        assert_eq!(lists, 1, "{:?}", aws.calls());
    }
}

#[test]
fn a_login_without_a_region_can_look() {
    let home = TempDir::new();
    let aws = account(&[("eu-west-1", &["jobs"])]);
    let output = cloudlore(home.path(), &aws.url)
        .env_remove("AWS_REGION")
        .args(["sync", "--only", "sqs", "--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(rows(home.path(), REGION), ["eu-west-1"]);
    assert_eq!(asked(&aws, "DescribeRegions"), ["us-east-1"]);
}

#[test]
fn a_dry_run_shows_how_regions_are_found() {
    let home = TempDir::new();
    let aws = FakeAws::start_in_regions(|_, _, _: &Value| None);
    let output = sync(home.path(), &aws, &["--dry-run"]);
    assert!(
        contains(&output.stdout, "ec2:DescribeRegions, once"),
        "{output:?}"
    );
    // A space after a comma changes nothing.
    let options = [
        "--dry-run",
        "--region",
        "eu-west-1, us-east-1",
        "--only",
        "sqs, sns",
    ];
    let output = sync(home.path(), &aws, &options);
    assert!(contains(&output.stdout, "sns:ListTopics"), "{output:?}");
    assert!(
        !contains(&output.stdout, "ec2:DescribeRegions"),
        "{output:?}"
    );
    assert!(aws.calls().is_empty());
}

/// As with `| head -1`, where the reader is gone before cloudlore is done.
#[test]
fn a_sync_goes_on_if_nobody_reads_what_it_prints() {
    let (home, aws) = (
        TempDir::new(),
        account(&[("us-east-1", &["a"]), ("eu-west-1", &["b"])]),
    );
    let run = |options: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = sync_command(home.path(), &aws, options)
            .stdout(writer)
            .output()
            .unwrap();
        assert!(output.status.success(), "{options:?}: {output:?}");
    };
    run(&["--dry-run"]);
    assert!(aws.calls().is_empty());
    run(&[]);
    assert_eq!(rows(home.path(), IDS).len(), 2);
}
