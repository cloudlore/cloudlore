//! Files that the user put into a copy or changed there. No sync may delete them.

use std::fs::File;
use std::os::unix::fs::symlink;
use std::time::{Duration, SystemTime};

use super::*;
use crate::folder::{GITIGNORE, HAS_LINKS};

#[test]
fn files_of_the_user_in_what_a_killed_sync_left_stay() {
    let home = home("left");
    let out = home.join("out");
    for (left, is_whole) in [(".out.old", true), (".out.old", false), (".out.new", false)] {
        let left = home.join(left);
        write(1, &out).unwrap();
        fs::rename(&out, &left).unwrap();
        if !is_whole {
            fs::remove_file(left.join(DATABASE)).unwrap();
        }
        fs::write(left.join("aws/note"), "mine").unwrap();
        assert_eq!(foreign(write(1, &out)), "aws/note");
        // A whole copy goes back to its place first.
        let place = if is_whole { &out } else { &left };
        assert_eq!(fs::read(place.join("aws/note")).unwrap(), b"mine");
        fs::remove_file(place.join("aws/note")).unwrap();
        write(1, &out).unwrap();
        assert_eq!(names(&home), ["out"]);
        fs::remove_dir_all(&out).unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// The same for a file of cloudlore that the user changed. Only its text says so.
#[test]
fn files_that_the_user_changed_in_what_a_killed_sync_left_stay() {
    let home = home("left-changed");
    let out = home.join("out");
    for left in [".out.old", ".out.new"] {
        let left = home.join(left);
        write(1, &out).unwrap();
        fs::rename(&out, &left).unwrap();
        fs::remove_file(left.join(DATABASE)).unwrap();
        let guide = left.join("AGENTS.md");
        let ours = fs::read_to_string(&guide).unwrap();
        fs::write(&guide, format!("{ours}My own notes.\n")).unwrap();
        assert_eq!(foreign(write(1, &out)), "AGENTS.md (changed)");
        assert!(
            fs::read_to_string(&guide)
                .unwrap()
                .ends_with("My own notes.\n")
        );
        fs::write(&guide, ours).unwrap();
        write(1, &out).unwrap();
        assert_eq!(names(&home), ["out"]);
        fs::remove_dir_all(&out).unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// Everything that cloudlore writes has to count as its own, with links in both directions.
#[test]
fn a_copy_that_nobody_touched_is_replaced_also_without_its_database() {
    let home = home("untouched");
    let out = home.join("out");
    let linked = || {
        let all = linked(&[("a/../b", "-c"), ("-c", "a/../b")]);
        all.write(&Output::open(&out)?).map(|_| ())
    };
    linked().unwrap();
    let used_by = out.join("aws/0/r/sqs/queue");
    let folder = &names(&used_by)[0];
    assert_eq!(names(&used_by.join(folder).join("used-by")).len(), 1);
    linked().unwrap();
    // One of an earlier version, which said nothing about its end.
    let earlier = "Made by cloudlore. Each sync replaces this folder.\n";
    fs::write(out.join(MARKER), earlier).unwrap();
    linked().unwrap();
    fs::write(out.join(MARKER), earlier).unwrap();
    fs::write(out.join("AGENTS.md"), "mine").unwrap();
    assert_eq!(foreign(linked()), "AGENTS.md (changed)");
    fs::remove_file(out.join("AGENTS.md")).unwrap();
    linked().unwrap();
    for damaged in [None, Some(""), Some("not a database")] {
        fs::remove_file(out.join(DATABASE)).unwrap();
        if let Some(text) = damaged {
            fs::write(out.join(DATABASE), text).unwrap();
        }
        linked().unwrap();
    }

    // These look like ours, but the copy has no such resource.
    let mine = out.join("aws/0/r/sqs/topic/x");
    fs::create_dir_all(&mine).unwrap();
    fs::write(mine.join("summary.md"), "mine").unwrap();
    assert_eq!(foreign(linked()), "aws/0/r/sqs/topic/");
    fs::remove_dir_all(out.join("aws/0/r/sqs/topic")).unwrap();
    let links = used_by.join(folder).join("links");
    symlink("/tmp", links.join("mine")).unwrap();
    let found = foreign(linked());
    assert!(found.ends_with("/links/mine`"), "{found}");
    fs::remove_dir_all(&home).unwrap();
}

/// Without a database, nobody knows which resources the copy has. A link that leaves the folder is
/// still not one of ours, also if it has as many parts as one of ours.
#[test]
fn a_link_that_leads_out_of_the_copy_is_not_ours() {
    let home = home("leads-out");
    let out = home.join("out");
    let linked = || {
        let all = linked(&[("a", "b"), ("b", "a")]);
        all.write(&Output::open(&out)?).map(|_| ())
    };
    linked().unwrap();
    let links = out.join("aws/0/r/sqs/queue/a/links");
    let up = "../".repeat(7);
    let theirs = links.join("mine");
    for to in ["aws/../../x/y/mine", "aws/a/b/../../mine"] {
        symlink(format!("{up}{to}"), &theirs).unwrap();
        assert!(foreign(linked()).ends_with("/links/mine"), "{to}");
        fs::write(out.join(DATABASE), "not a database").unwrap();
        assert!(foreign(linked()).ends_with("/links/mine"), "{to}");
        // An earlier version did not list its links.
        let list = fs::read_to_string(out.join(HASHES)).unwrap();
        let lines = list.split_inclusive('\n');
        let texts: String = lines.filter(|line| !line.ends_with(" ->\n")).collect();
        assert_ne!(texts, list);
        fs::write(out.join(HASHES), texts).unwrap();
        assert!(foreign(linked()).ends_with("/links/mine"), "{to}");
        fs::remove_file(&theirs).unwrap();
        linked().unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// Replaces a file like `mv`, `cp -p` or `tar x`, which keep the time of the file.
fn put(file: &Path, text: &str, time: SystemTime) {
    fs::write(file, text).unwrap();
    let file = File::options().write(true).open(file).unwrap();
    file.set_modified(time).unwrap();
}

/// The time of a file does not say who wrote it.
#[test]
fn a_changed_file_stays_whatever_its_time_is() {
    let home = home("times");
    let out = home.join("out");
    let old = SystemTime::now() - Duration::from_hours(24);
    write(1, &out).unwrap();
    let queue = "aws/000000000000/us-east-1/sqs/queue/jobs/config.json";
    for name in ["AGENTS.md", "COVERAGE.md", GITIGNORE, queue] {
        let file = out.join(name);
        let ours = fs::read_to_string(&file).unwrap();
        put(&file, "mine", old);
        let failed = write(1, &out);
        // A formatter can change every file, and then nothing in there is worth keeping.
        let said = failed.as_ref().unwrap_err().to_string();
        assert!(said.contains("delete the whole folder"), "{said}");
        assert_eq!(foreign(failed), format!("{name} (changed)"));
        assert_eq!(fs::read(&file).unwrap(), b"mine");
        // Between the renames too.
        let [new, aside] = ["new", "aside"].map(|name| home.join(name));
        write(1, &new).unwrap();
        assert_eq!(
            foreign(swap(&new, &aside, &out)),
            format!("{name} (changed)")
        );
        assert_eq!(fs::read(&file).unwrap(), b"mine");
        fs::remove_dir_all(&new).unwrap();
        put(&file, &ours, old);
    }
    write(1, &out).unwrap();

    // `cp -R` gives every file the time of now, in any order.
    let mut time = SystemTime::now();
    for name in ["COVERAGE.md", MARKER, "AGENTS.md", DATABASE, queue] {
        time += Duration::from_secs(60);
        let file = File::options().write(true).open(out.join(name)).unwrap();
        file.set_modified(time).unwrap();
    }
    write(1, &out).unwrap();
    fs::remove_dir_all(&home).unwrap();
}

/// The list of hashes comes from the folder too, so it can say anything.
#[test]
fn a_wrong_list_of_hashes_makes_nothing_ours() {
    let home = home("hashes");
    let out = home.join("out");
    let outside = home.join("outside.md");
    fs::write(&outside, "mine").unwrap();
    let mine = hash(b"mine");
    write(1, &out).unwrap();
    let good = fs::read_to_string(out.join(HASHES)).unwrap();
    let topic = "aws/000000000000/us-east-1/sqs/topic";
    let all = [
        "../outside.md",
        outside.to_str().unwrap(),
        "notes.md",
        "aws/../../outside.md",
        &format!("{topic}/x/summary.md"),
    ];
    let hostile: String = all.map(|name| format!("{mine:016x} {name}\n")).concat();
    fs::write(out.join(HASHES), format!("{good}{hostile}")).unwrap();
    fs::write(out.join("notes.md"), "mine").unwrap();
    fs::create_dir_all(out.join(topic).join("x")).unwrap();
    fs::write(out.join(topic).join("x/summary.md"), "mine").unwrap();
    assert_eq!(foreign(write(1, &out)), format!("notes.md, {topic}/"));
    fs::remove_file(out.join("notes.md")).unwrap();
    fs::remove_dir_all(out.join(topic)).unwrap();
    write(1, &out).unwrap();
    assert_eq!(fs::read(&outside).unwrap(), b"mine");

    // Without a good hash, nobody knows who wrote the text.
    for damaged in [&b""[..], b"\xff\xfe", b"0 AGENTS.md\nzz\n\n ", b"mine"] {
        fs::write(out.join(HASHES), damaged).unwrap();
        assert!(foreign(write(1, &out)).starts_with("AGENTS.md (changed)"));
    }
    fs::remove_file(out.join(HASHES)).unwrap();
    assert!(foreign(write(1, &out)).starts_with("AGENTS.md (changed)"));
    // Nor if the marker is damaged.
    for marker in ["", "Made by cloud", "x"] {
        fs::write(out.join(HASHES), &good).unwrap();
        fs::write(out.join(MARKER), marker).unwrap();
        fs::write(out.join("AGENTS.md"), "mine").unwrap();
        assert_eq!(foreign(write(1, &out)), "AGENTS.md (changed)");
        fs::remove_file(out.join("AGENTS.md")).unwrap();
        write(1, &out).unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// A copy of an earlier version has no hashes, so the times have to do.
#[test]
fn a_copy_without_hashes_goes_by_time() {
    let home = home("by-time");
    let out = home.join("out");
    write(1, &out).unwrap();
    let earlier = "Made by cloudlore. A sync replaces this folder, and stops if it has files \
        that cloudlore did not write.\n";
    fs::remove_file(out.join(HASHES)).unwrap();
    fs::write(out.join(MARKER), earlier).unwrap();
    let later = SystemTime::now() + Duration::from_secs(60);
    let ours = fs::read_to_string(out.join("AGENTS.md")).unwrap();
    put(&out.join("AGENTS.md"), "mine", later);
    assert_eq!(foreign(write(1, &out)), "AGENTS.md (changed)");
    put(
        &out.join("AGENTS.md"),
        &ours,
        SystemTime::now() - Duration::from_secs(60),
    );
    write(1, &out).unwrap();
    assert!(out.join(HASHES).is_file());
    fs::remove_dir_all(&home).unwrap();
}

/// It has the form of ours, but cloudlore did not make it.
#[test]
fn a_link_that_someone_else_made_is_not_ours() {
    let home = home("unknown");
    let out = home.join("out");
    write(1, &out).unwrap();
    let links = "aws/000000000000/us-east-1/sqs/queue/jobs/links";
    let to = |name: &str| {
        format!(
            "{}aws/000000000000/us-east-1/sqs/queue/{name}",
            "../".repeat(7)
        )
    };
    fs::create_dir(out.join(links)).unwrap();
    let mine = out.join(links).join("mine");
    let list = fs::read_to_string(out.join(HASHES)).unwrap();
    for name in ["gone", "jobs"] {
        symlink(to(name), &mine).unwrap();
        assert_eq!(foreign(write(1, &out)), format!("{links}/mine"));
        assert!(fs::symlink_metadata(&mine).unwrap().is_symlink());
        // An earlier version did not list its links, so this could be one.
        let without = list.replace(HAS_LINKS, "");
        assert_ne!(without, list);
        fs::write(out.join(HASHES), without).unwrap();
        if name == "gone" {
            assert_eq!(foreign(write(1, &out)), format!("{links}/mine"));
            fs::write(out.join(HASHES), &list).unwrap();
            fs::remove_file(&mine).unwrap();
        } else {
            write(1, &out).unwrap();
        }
    }
    fs::remove_dir_all(&home).unwrap();
}

/// The marker says whose folder this is, and `.gitignore` keeps the file out of git.
#[test]
fn a_file_that_comes_during_the_deletion_keeps_the_marker() {
    let home = home("late-file");
    let out = home.join("out");
    write(1, &out).unwrap();
    let contents = Contents::of(&out, Look::Full).unwrap();
    fs::write(out.join("late"), "mine").unwrap();
    assert!(contents.delete().is_err());
    assert_eq!(names(&out), [MARKER, GITIGNORE, "late"]);
    fs::remove_dir_all(&home).unwrap();
}

/// Without the list, the next sync would take the rest for texts that someone changed.
#[test]
fn a_deletion_that_stops_halfway_can_go_on() {
    let home = home("halfway");
    let out = home.join("out");
    let queue = "aws/000000000000/us-east-1/sqs/queue/jobs/config.json";
    for name in ["AGENTS.md", "COVERAGE.md", queue] {
        write(1, &out).unwrap();
        let contents = Contents::of(&out, Look::Full).unwrap();
        let file = out.join(name);
        fs::remove_file(&file).unwrap();
        // Deleting stops here, because this is no file.
        fs::create_dir(&file).unwrap();
        assert!(contents.delete().is_err());
        assert!(out.join(HASHES).is_file(), "{name}");
        fs::remove_dir(&file).unwrap();
        write(1, &out).unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// `cp -r` on macOS does this.
/// macOS keeps attributes in files of its own if the disk has no place for them, such as exFAT.
#[test]
fn what_macos_puts_next_to_our_files_is_no_file_of_the_user() {
    let home = home("apple-double");
    let out = home.join("out");
    let again = || write(1, &out);
    again().unwrap();
    let attributes = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X";
    for name in ["._AGENTS.md", "._.gitignore", "._aws"] {
        fs::write(out.join(name), attributes).unwrap();
    }
    again().unwrap();
    assert!(!out.join("._AGENTS.md").exists());
    // Another text, or one next to nothing, can be the user's.
    for (name, text) in [("._AGENTS.md", &b"my notes"[..]), ("._notes", attributes)] {
        fs::write(out.join(name), text).unwrap();
        let error = again().unwrap_err().to_string();
        assert!(error.contains(name), "{error}");
        assert_eq!(fs::read(out.join(name)).unwrap(), text);
        fs::remove_file(out.join(name)).unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// The links of a copy are all in its list, also after `cp -R`. One that leads elsewhere now is not.
#[test]
fn a_link_that_someone_changed_is_not_ours() {
    let home = home("changed-link");
    let out = home.join("out");
    let linked = || {
        let all = linked(&[("a", "b"), ("b", "a"), ("c", "a")]);
        all.write(&Output::open(&out)?).map(|_| ())
    };
    linked().unwrap();
    linked().unwrap();
    let link = out.join("aws/0/r/sqs/queue/a/links/mentions__queue__b");
    let target = fs::read_link(&link).unwrap();
    fs::remove_file(&link).unwrap();
    symlink(target.with_file_name("c"), &link).unwrap();
    assert!(foreign(linked()).ends_with("/links/mentions__queue__b"));
    // One that somebody deleted is no loss.
    fs::remove_file(&link).unwrap();
    linked().unwrap();
    assert_eq!(fs::read_link(&link).unwrap(), target);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn folders_in_place_of_links_are_explained() {
    let home = home("folders");
    let out = home.join("out");
    let linked = || {
        let all = linked(&[("a", "b"), ("b", "a")]);
        all.write(&Output::open(&out)?).map(|_| ())
    };
    linked().unwrap();
    fs::write(out.join("note"), "mine").unwrap();
    assert_eq!(foreign(linked()), "note");
    fs::remove_file(out.join("note")).unwrap();
    for name in ["a", "b"] {
        let links = out.join("aws/0/r/sqs/queue").join(name).join("links");
        let link = links.join(&names(&links)[0]);
        fs::remove_file(&link).unwrap();
        fs::create_dir(&link).unwrap();
    }
    let text = foreign(linked());
    assert!(text.starts_with("aws/0/r/sqs/queue/a/links/"), "{text}");
    assert_eq!(text.matches("`cp -R` keeps them").count(), 1, "{text}");
    fs::remove_dir_all(&home).unwrap();
}

/// The program that wrote it still has the file open in the folder that was moved away.
#[test]
fn a_text_that_changes_during_the_deletion_stays() {
    let home = home("late-change");
    let out = home.join("out");
    for name in [
        "COVERAGE.md",
        "aws/000000000000/us-east-1/sqs/queue/jobs/config.json",
    ] {
        write(1, &out).unwrap();
        let contents = Contents::of(&out, Look::Full).unwrap();
        let file = out.join(name);
        let time = fs::metadata(&file).unwrap().modified().unwrap();
        let text = fs::read_to_string(&file).unwrap();
        // The same length and time, so only the time of the last change tells.
        fs::write(&file, "x".repeat(text.len())).unwrap();
        File::options()
            .append(true)
            .open(&file)
            .unwrap()
            .set_modified(time)
            .unwrap();
        assert!(contents.delete().is_err(), "{name}");
        assert!(fs::read_to_string(&file).unwrap().starts_with("xx"));
        assert!(matches!(write(1, &out), Err(WriteError::Foreign { .. })));
        fs::remove_dir_all(&out).unwrap();
    }
    fs::remove_dir_all(&home).unwrap();
}

/// A sync that was killed before the first word was in the marker has written nothing else.
#[test]
fn an_empty_marker_does_not_make_the_files_of_the_user_ours() {
    let home = home("empty-marker");
    let out = home.join("out");
    fs::create_dir(&out).unwrap();
    fs::write(out.join(MARKER), "").unwrap();
    fs::write(out.join("AGENTS.md"), "mine").unwrap();
    assert!(matches!(write(1, &out), Err(WriteError::Foreign { .. })));
    assert_eq!(fs::read(out.join("AGENTS.md")).unwrap(), b"mine");
    fs::remove_dir_all(&home).unwrap();
}
