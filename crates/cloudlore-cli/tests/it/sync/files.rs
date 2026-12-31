//! What a new sync does to the copy and the files that are already there.

use std::fs;

use super::{BASE, answer, database, error, queues, text};
use crate::common::{FakeAws, TempDir, cloudlore, contains, sync, workspace};
use serde_json::json;

#[test]
fn a_new_sync_replaces_only_our_own_folder() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let out = home.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::write(out.join("thesis.txt"), "mine").unwrap();
    assert!(!sync(home.path(), &aws.url).status.success());
    assert_eq!(fs::read_to_string(out.join("thesis.txt")).unwrap(), "mine");
    assert!(aws.calls().is_empty(), "refused before contacting AWS");

    fs::remove_dir_all(&out).unwrap();
    assert!(sync(home.path(), &aws.url).status.success());
    assert!(sync(home.path(), &aws.url).status.success());
    assert_eq!(
        fs::read_dir(home.path()).unwrap().count(),
        1,
        "nothing left behind"
    );

    // Nobody is listening here, so this sync fails and the copy must survive.
    assert!(!sync(home.path(), "http://127.0.0.1:1").status.success());
    assert!(out.join("cloudlore.db").exists());
}

/// People and agents write notes next to what they read.
#[test]
fn files_of_the_user_in_the_copy_are_never_deleted() {
    let (home, aws) = (TempDir::new(), queues(&["jobs", "dlq"]));
    let out = home.path().join("out");
    let queue = "aws/111122223333/us-east-1/sqs/queue/jobs";
    fs::create_dir(home.path().join("mine")).unwrap();
    fs::write(home.path().join("mine/thesis.txt"), "mine").unwrap();
    for (name, shown) in [
        ("findings.md", "findings.md"),
        (".claude/settings.local.json", ".claude/"),
        ("aws/note", "aws/note"),
        (&*format!("{queue}/note.md"), &*format!("{queue}/note.md")),
        ("a b\u{1b}[2J", "`a b [2J`"),
        // Written by cloudlore, and then changed.
        ("AGENTS.md", "AGENTS.md (changed)"),
        (
            &*format!("{queue}/summary.md"),
            &*format!("{queue}/summary.md (changed)"),
        ),
    ] {
        let _ = fs::remove_dir_all(&out);
        assert!(sync(home.path(), &aws.url).status.success());
        let calls = aws.calls().len();
        let file = out.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "mine").unwrap();
        let output = sync(home.path(), &aws.url);
        assert!(!output.status.success(), "{name}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(&format!(": {shown}.")), "{name}: {error}");
        assert_eq!(aws.calls().len(), calls, "refused before contacting AWS");
        assert_eq!(fs::read_to_string(&file).unwrap(), "mine");
        assert!(out.join("cloudlore.db").is_file(), "{name}");
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 2, "{name}");
        // Out of the way, the sync goes on.
        fs::remove_file(&file).unwrap();
        if name.starts_with(".claude") {
            fs::remove_dir(out.join(".claude")).unwrap();
        }
        assert!(sync(home.path(), &aws.url).status.success(), "{name}");
    }

    // A link to a folder of the user. Nobody goes in there.
    std::os::unix::fs::symlink(home.path().join("mine"), out.join("aws/link")).unwrap();
    let output = sync(home.path(), &aws.url);
    assert!(contains(&output.stderr, ": aws/link."), "{output:?}");
    assert!(home.path().join("mine/thesis.txt").is_file());
    fs::remove_file(out.join("aws/link")).unwrap();

    // The Finder makes these in every folder that someone looks at.
    fs::write(out.join(".DS_Store"), "").unwrap();
    fs::write(out.join("aws/.DS_Store"), "").unwrap();
    assert!(sync(home.path(), &aws.url).status.success());

    for n in 0..9 {
        fs::write(out.join(format!("note{n}")), "").unwrap();
    }
    let output = sync(home.path(), &aws.url);
    let shown = ": note0, note1, note2, note3, note4 and 4 more.";
    assert!(contains(&output.stderr, shown), "{output:?}");
}

/// The check at the start cannot see these.
#[test]
fn files_that_appear_during_a_sync_are_never_deleted() {
    for (has_copy, name) in [(true, "note"), (false, "note"), (true, "aws/x/note")] {
        let home = TempDir::new();
        let out = home.path().join("out");
        if has_copy {
            assert!(sync(home.path(), &queues(&["jobs"]).url).status.success());
        }
        let file = out.join(name);
        let written = file.clone();
        let aws = FakeAws::start(move |call, input| {
            fs::create_dir_all(written.parent().unwrap()).unwrap();
            fs::write(&written, "mine").unwrap();
            answer(&["jobs", "new"], call, input)
        });
        let output = sync(home.path(), &aws.url);
        assert!(!output.status.success(), "{name}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "mine");
        assert_eq!(out.join("cloudlore.db").is_file(), has_copy);
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
    }
}

#[test]
fn an_unreadable_database_blocks_no_sync_and_deletes_no_files() {
    let denied = || {
        FakeAws::start(|call, input| match call {
            "ListQueues" => error("AccessDenied"),
            _ => answer(&["jobs"], call, input),
        })
    };
    for damage in ["", "not a database at all, but some other text", "missing"] {
        let home = TempDir::new();
        let out = home.path().join("out");
        assert!(sync(home.path(), &queues(&["jobs"]).url).status.success());
        let file = out.join("cloudlore.db");
        if damage == "missing" {
            fs::remove_file(&file).unwrap();
        } else {
            fs::write(&file, damage).unwrap();
        }
        fs::write(out.join("aws/note"), "mine").unwrap();
        let output = sync(home.path(), &denied().url);
        assert!(contains(&output.stderr, ": aws/note."), "{output:?}");
        assert!(out.join("aws/note").is_file());
        fs::remove_file(out.join("aws/note")).unwrap();

        // Nobody can compare the two, and every command refuses the older one.
        let output = sync(home.path(), &denied().url);
        assert!(output.status.success(), "{damage}: {output:?}");
        let note = "The copy before this one could not be read, so nobody compared them.";
        assert!(contains(&output.stdout, note), "{damage}: {output:?}");
        let coverage = fs::read_to_string(out.join("COVERAGE.md")).unwrap();
        assert!(coverage.contains(note), "{damage}");
    }
}

/// Opening a pipe to write waits until someone reads.
#[test]
fn a_planted_lock_file_stops_the_sync_at_once() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let lock = home.path().join(".out.lock");
    let made = std::process::Command::new("mkfifo").arg(&lock).status();
    assert!(made.unwrap().success());
    let mut child = cloudlore(home.path(), &aws.url)
        .args(["sync", "--only", "sqs", "--region", "us-east-1"])
        .args(["--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .spawn()
        .unwrap();
    let mut left = 100;
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break Some(status),
            None if left == 0 => break None,
            None => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
        left -= 1;
    };
    let _ = child.kill();
    assert!(!status.expect("it waits for ever").success());
    assert!(fs::symlink_metadata(&lock).is_ok(), "not ours to delete");
}

#[test]
fn a_worse_copy_never_replaces_a_better_one() {
    let (home, good) = (TempDir::new(), queues(&["jobs"]));
    let out = home.path().join("out");
    assert!(sync(home.path(), &good.url).status.success());

    for code in ["AccessDenied", "ExpiredToken"] {
        let bad = FakeAws::start(move |_, _| error(code));
        assert!(!sync(home.path(), &bad.url).status.success(), "{code}");
        assert_eq!(text(&database(&out), "SELECT name FROM resources"), "jobs");
    }
    // The login ends halfway.
    let bad = FakeAws::start(|call, _| match call {
        "ListQueues" => (
            200,
            json!({"QueueUrls": [format!("{BASE}jobs")]}).to_string(),
        ),
        _ => error("ExpiredToken"),
    });
    assert!(!sync(home.path(), &bad.url).status.success());
    assert_eq!(
        text(
            &database(&out),
            "SELECT value FROM meta WHERE key = 'complete'"
        ),
        "true"
    );
}

/// AWS says that the call worked, so nothing else would show it.
#[test]
fn a_list_that_shrank_a_lot_is_reported() {
    let (home, before) = (TempDir::new(), queues(&["a", "b", "c", "d", "e"]));
    let first = sync(home.path(), &before.url);
    assert!(!String::from_utf8(first.stdout).unwrap().contains("fewer"));
    let short = queues(&["a"]);
    let output = sync(home.path(), &short.url);
    assert!(output.status.success());
    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(
        shown.contains("Far fewer than in the copy before this one: sqs/queue from 5 to 1."),
        "{shown}"
    );
    assert!(shown.contains("COVERAGE.md"), "{shown}");
}

#[test]
fn an_older_file_of_the_user_is_never_deleted() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    assert!(sync(home.path(), &aws.url).status.success());
    // Such as a file that was written last week, and moved here now.
    let file = home.path().join("AGENTS.md");
    fs::write(&file, "mine").unwrap();
    let week = std::time::Duration::from_hours(168);
    let time = std::time::SystemTime::now() - week;
    let open = fs::File::options().write(true).open(&file).unwrap();
    open.set_modified(time).unwrap();
    let place = home.path().join("out/AGENTS.md");
    fs::rename(&file, &place).unwrap();
    let calls = aws.calls().len();
    let output = sync(home.path(), &aws.url);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        contains(&output.stderr, "AGENTS.md (changed)"),
        "{output:?}"
    );
    assert_eq!(fs::read(&place).unwrap(), b"mine");
    assert_eq!(aws.calls().len(), calls);
}

/// AWS still knows the login, but one service does not take it, or does not work.
#[test]
fn answers_that_are_gone_are_never_lost_without_a_word() {
    const NAMES: [&str; 9] = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let broken = |code: &'static str, bad: &'static [&'static str]| {
        FakeAws::start(move |call, input| {
            let url = input["QueueUrl"].as_str().unwrap_or_default();
            let is_bad = bad.contains(&url.rsplit('/').next().unwrap());
            if call == "GetQueueAttributes" && is_bad {
                return error(code);
            }
            answer(&NAMES, call, input)
        })
    };
    let settings = |home: &TempDir| {
        let sql = "SELECT CAST(count(config -> '$.GetQueueAttributes') AS TEXT) FROM resources";
        text(&database(&home.path().join("out")), sql)
    };
    let refused = "UnrecognizedClientException";

    let home = TempDir::new();
    assert!(sync(home.path(), &queues(&NAMES).url).status.success());
    let output = sync(home.path(), &broken(refused, &NAMES).url);
    assert!(!output.status.success(), "{output:?}");
    let expected = "sqs:GetQueueAttributes worked last time but not now";
    assert!(contains(&output.stderr, expected), "{output:?}");
    assert_eq!(settings(&home), "9");
    // One of them is no reason to keep the old copy, but it is said.
    let output = sync(home.path(), &broken(refused, &["a"]).url);
    assert!(output.status.success(), "{output:?}");
    let note = "had answers that AWS refuses now: sqs:GetQueueAttributes for 1 resource.";
    assert!(contains(&output.stdout, note), "{output:?}");

    // Another problem says nothing about the login, so the new copy counts.
    let home = TempDir::new();
    assert!(sync(home.path(), &queues(&NAMES).url).status.success());
    let odd = broken("InvalidParameterValue", &NAMES);
    let output = sync(home.path(), &odd.url);
    assert!(output.status.success(), "{output:?}");
    let note =
        "had answers to calls that did not work now: sqs:GetQueueAttributes for 9 resources.";
    assert!(contains(&output.stdout, note), "{output:?}");
    assert!(!contains(&output.stdout, "AWS refuses now"), "{output:?}");
    let coverage = fs::read_to_string(home.path().join("out/COVERAGE.md")).unwrap();
    assert!(coverage.contains(note), "{coverage}");
    assert_eq!(settings(&home), "0");
    // The same again is nothing new.
    let output = sync(home.path(), &odd.url);
    assert!(!contains(&output.stdout, "had answers"), "{output:?}");
}
