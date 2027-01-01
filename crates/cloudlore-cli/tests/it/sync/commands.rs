//! Commands that run on a finished copy, and the skill that teaches them.

use std::fs;

use super::queues;
use crate::common::{TempDir, cloudlore, contains, sync};

/// An agent often runs in the folder of the copy.
#[test]
fn commands_find_the_copy_that_they_run_in() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    assert!(sync(home.path(), &aws.url).status.success());
    let run = |folder: &str, arguments: &[&str]| {
        cloudlore(&home.path().join(folder), "")
            .args(arguments)
            .output()
            .unwrap()
    };
    let output = run("out", &["show", "jobs"]);
    assert!(output.status.success(), "{output:?}");
    // The folder that somebody names is the one that counts.
    let output = run("out", &["show", "jobs", "--from", "cloudlore"]);
    assert!(!output.status.success(), "{output:?}");
    assert!(run("", &["show", "jobs", "--from", "out"]).status.success());
    assert!(!run("", &["show", "jobs"]).status.success());
    fs::rename(home.path().join("out"), home.path().join("cloudlore")).unwrap();
    assert!(run("", &["show", "jobs"]).status.success());
}

#[test]
fn a_skill_never_goes_into_a_copy_or_a_folder_called_tilde() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    assert!(sync(home.path(), &aws.url).status.success());
    fs::rename(home.path().join("out"), home.path().join("cloudlore")).unwrap();
    for (into, why) in [
        (".", "inside a copy"),
        ("cloudlore", "inside a copy"),
        ("cloudlore/skills", "inside a copy"),
        ("~/.claude/skills", "starts with ~"),
    ] {
        let mut command = cloudlore(home.path(), "");
        let output = command.args(["skill", "--into", into]).output().unwrap();
        assert!(!output.status.success(), "{into}: {output:?}");
        assert!(contains(&output.stderr, why), "{into}: {output:?}");
    }
    assert!(!home.path().join("~").exists());
    assert!(!home.path().join("cloudlore/SKILL.md").exists());
}

#[test]
fn a_skill_that_somebody_changed_is_never_replaced() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    assert!(sync(home.path(), &aws.url).status.success());
    let save = |from: &str| {
        cloudlore(home.path(), "")
            .args(["skill", "--into", "skills", "--from", from])
            .output()
            .unwrap()
    };
    let file = home.path().join("skills/cloudlore/SKILL.md");
    assert!(save("out").status.success());
    let ours = fs::read_to_string(&file).unwrap();
    // Nothing changed, so there is nothing to say.
    let again = save("out");
    assert!(!contains(&again.stdout, "replaced"), "{again:?}");
    // The same skill for another folder is still ours. But that can be another account, and then
    // the agent does not know the first one any more.
    let old = fs::canonicalize(home.path().join("out")).unwrap();
    fs::rename(home.path().join("out"), home.path().join("moved")).unwrap();
    let output = save("moved");
    assert!(output.status.success());
    let replaced = format!("replaced the skill for the copy in '{}'", old.display());
    assert!(contains(&output.stdout, &replaced), "{output:?}");
    assert_ne!(fs::read_to_string(&file).unwrap(), ours);

    // A stopped program can have left an empty file. One of somebody else stays next to it.
    fs::write(&file, "").unwrap();
    fs::write(file.with_file_name("mine.md"), "mine").unwrap();
    assert!(save("moved").status.success());
    assert!(contains(&fs::read(&file).unwrap(), "name: cloudlore"));
    let mut names: Vec<_> = fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["SKILL.md", "mine.md"]);
    // A link to one of ours stays a link.
    let target = home.path().join("target.md");
    fs::rename(&file, &target).unwrap();
    std::os::unix::fs::symlink(&target, &file).unwrap();
    fs::write(&target, &ours).unwrap();
    assert!(save("moved").status.success());
    assert!(fs::symlink_metadata(&file).unwrap().is_symlink());
    assert_ne!(fs::read_to_string(&target).unwrap(), ours);
    fs::remove_file(&file).unwrap();
    fs::rename(&target, &file).unwrap();

    for changed in [
        format!("{ours}\nMy own notes.\n"),
        format!("My own notes.\n{ours}"),
        ours.replace("cloudlore show", "cloudlore display"),
        // Somebody's own skill that names the command.
        "Run `cloudlore used-by NAME...` first.\n".to_owned(),
    ] {
        fs::write(&file, &changed).unwrap();
        let output = save("moved");
        assert!(!output.status.success(), "{output:?}");
        assert!(contains(&output.stderr, "so it was kept"), "{output:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), changed);
    }

    // Writing behind a link to nowhere would make a file wherever it points.
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(home.path().join("elsewhere"), &file).unwrap();
    let output = save("moved");
    assert!(!output.status.success(), "{output:?}");
    assert!(contains(&output.stderr, "is a broken link"), "{output:?}");
    assert!(!home.path().join("elsewhere").exists());
    assert!(fs::symlink_metadata(&file).unwrap().is_symlink());
}

/// Runs a command whose reader is gone before the first line, as after `| head -0`.
fn without_a_reader(home: &TempDir, url: &str, args: &[&str]) {
    let (read, stdout) = std::io::pipe().unwrap();
    let stderr = stdout.try_clone().unwrap();
    drop(read);
    let status = cloudlore(home.path(), url)
        .args(args)
        .stdout(stdout)
        .stderr(stderr)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0), "{args:?}");
}

/// `println!` would stop the sync right before it reads the account.
#[test]
fn a_sync_goes_on_if_nobody_reads_its_output() {
    let (home, aws) = (TempDir::new(), queues(&["jobs"]));
    let allowlist = crate::common::workspace("testdata/allowlist.toml");
    let all = ["sync", "--only", "sqs", "--out", "out", "--test-allowlist"];
    let all = [&all[..], &[allowlist.to_str().unwrap()]].concat();
    without_a_reader(&home, &aws.url, &[&all[..], &["--dry-run"]].concat());
    assert_eq!(aws.calls().len(), 0);
    // With and without the lines about the regions in use.
    without_a_reader(
        &home,
        &aws.url,
        &[&all[..], &["--region", "us-east-1"]].concat(),
    );
    fs::remove_dir_all(home.path().join("out")).unwrap();
    without_a_reader(&home, &aws.url, &[&all[..], &["--verbose"]].concat());
    let output = cloudlore(home.path(), "")
        .args(["show", "jobs", "--from", "out"])
        .output()
        .unwrap();
    assert!(contains(&output.stdout, "## sqs/queue/jobs"), "{output:?}");
    // An error has nobody to tell it to, and the exit code still says it.
    let (read, stderr) = std::io::pipe().unwrap();
    drop(read);
    let mut command = cloudlore(home.path(), "");
    let status = command.args(["show", "x", "--from", "no"]).stderr(stderr);
    assert_eq!(status.status().unwrap().code(), Some(1));
}
