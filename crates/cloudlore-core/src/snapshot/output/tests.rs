//! Which folders are refused, and what is left if a sync is killed or two run at once.

use std::os::unix::fs::symlink;

use super::*;
use crate::snapshot::tests::{foreign, home, names, snapshot, write};

#[test]
fn a_failed_write_keeps_the_old_copy_and_cleans_up() {
    let home = home("failed");
    let out = home.join("out");
    write(1, &out).unwrap();
    // The database refuses two resources with the same ID.
    assert!(write(2, &out).is_err());
    assert!(out.join("cloudlore.db").is_file());

    // The new folder is missing, so the last step fails and the old one must come back.
    assert!(swap(&home.join("missing"), &home.join("old"), &out).is_err());
    assert!(out.join("cloudlore.db").is_file());
    assert_eq!(names(&home), ["out"]);
    fs::remove_dir_all(&home).unwrap();
}

/// Somebody else who can write there could put a file or a link into the new folder.
#[test]
fn a_file_that_is_already_there_is_never_written_to() {
    let home = home("taken");
    let (mine, link) = (home.join("mine"), home.join("link"));
    fs::write(&mine, "mine").unwrap();
    symlink(&mine, &link).unwrap();
    for path in [&mine, &link] {
        assert!(make_file(path, "ours").is_err());
        assert_eq!(fs::read_to_string(&mine).unwrap(), "mine");
    }
    symlink(home.join("nowhere"), home.join("open")).unwrap();
    assert!(make_file(&home.join("open"), "ours").is_err());
    assert!(!home.join("nowhere").exists());
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn cleans_up_after_a_sync_that_was_killed() {
    let home = home("killed");
    let out = home.join("out");
    write(1, &out).unwrap();
    // Killed while writing, by a sync that left a folder that others can read.
    let new = home.join(".out.new");
    fs::create_dir(&new).unwrap();
    fs::set_permissions(&new, Permissions::from_mode(0o777)).unwrap();
    fs::write(new.join(MARKER), "").unwrap();
    // Killed between the two renames.
    fs::rename(&out, home.join(".out.old")).unwrap();

    let output = Output::open(&out).unwrap();
    assert!(out.join("cloudlore.db").is_file());
    snapshot(1).write(&output).unwrap();
    drop(output);
    assert_eq!(names(&home), ["out"]);
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o700);

    // The same, and then someone made the folder again.
    fs::rename(&out, home.join(".out.old")).unwrap();
    fs::create_dir(&out).unwrap();
    drop(Output::open(&out).unwrap());
    assert!(out.join("cloudlore.db").is_file());

    // Killed after the new copy was in place, and before the old one was gone.
    let old = home.join(".out.old");
    fs::create_dir(&old).unwrap();
    for file in [MARKER, DATABASE] {
        fs::write(old.join(file), "old").unwrap();
    }
    drop(Output::open(&out).unwrap());
    assert_ne!(fs::read(out.join(DATABASE)).unwrap(), b"old");
    assert_eq!(names(&home), ["out"]);

    // A deletion that stops halfway leaves the marker, and nothing that git would take.
    let contents = Contents::of(&out, Look::Full).unwrap();
    fs::write(out.join("aws/late"), "").unwrap();
    assert!(contents.delete().is_err());
    assert_eq!(names(&out), [MARKER, GITIGNORE, "aws"]);
    assert_eq!(names(&out.join("aws")), ["late"]);
    fs::remove_file(out.join("aws/late")).unwrap();
    // What is left is not a copy to go back to.
    fs::rename(&out, home.join(".out.old")).unwrap();
    drop(Output::open(&out).unwrap());
    assert!(names(&home).is_empty());
    write(1, &out).unwrap();

    // These are not ours.
    let lock = home.join(".out.lock");
    fs::write(&lock, "mine").unwrap();
    assert!(matches!(write(1, &out), Err(WriteError::NotOurs(_))));
    assert_eq!(fs::read(&lock).unwrap(), b"mine");
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&new).unwrap();
    fs::write(new.join("mine"), "").unwrap();
    assert!(matches!(write(1, &out), Err(WriteError::NotOurs(_))));
    assert!(new.join("mine").is_file());
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn two_syncs_cannot_write_at_the_same_time() {
    let home = home("busy");
    let out = home.join("out");
    let first = Output::open(&out).unwrap();
    assert!(matches!(Output::open(&out), Err(WriteError::Busy(_))));
    snapshot(1).write(&first).unwrap();
    drop(first);
    write(1, &out).unwrap();
    assert_eq!(names(&home), ["out"]);
    fs::remove_dir_all(&home).unwrap();
}

/// A sync deletes its lock file at the end. Another one can hold the deleted file, while a third
/// makes a new one.
#[test]
fn a_deleted_lock_file_is_no_lock() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
    let home = home("lock");
    let (path, out) = (home.join(".out.lock"), home.join("out"));
    let (is_held, times) = (AtomicBool::new(false), AtomicU32::new(0));
    let end = std::time::Instant::now() + std::time::Duration::from_secs(1);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                while std::time::Instant::now() < end {
                    let Ok(lock) = Lock::take(path.clone(), &out) else {
                        continue;
                    };
                    assert!(!is_held.swap(true, SeqCst), "two have the lock");
                    times.fetch_add(1, SeqCst);
                    std::thread::yield_now();
                    is_held.store(false, SeqCst);
                    drop(lock);
                }
            });
        }
    });
    assert!(times.into_inner() > 10);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn a_folder_that_someone_made_during_the_sync_stays() {
    let home = home("late");
    let out = home.join("out");
    let output = Output::open(&out).unwrap();
    fs::create_dir(&out).unwrap();
    fs::write(out.join("mine"), "x").unwrap();
    let result = snapshot(1).write(&output);
    assert!(matches!(result, Err(WriteError::NotOurs(_))));
    drop(output);
    assert_eq!(fs::read(out.join("mine")).unwrap(), b"x");
    assert_eq!(names(&home), ["out"]);
    fs::remove_dir_all(&home).unwrap();
}

/// Between the first rename and the deletion, someone can still have the folder open.
#[test]
fn a_file_that_comes_while_the_folders_are_swapped_stays() {
    let home = home("swap");
    let [out, new, old] = ["out", "new", "old"].map(|name| home.join(name));
    write(1, &out).unwrap();
    write(1, &new).unwrap();
    fs::write(out.join("note"), "mine").unwrap();
    assert_eq!(foreign(swap(&new, &old, &out)), "note");
    assert_eq!(fs::read(out.join("note")).unwrap(), b"mine");
    assert_eq!(names(&home), ["new", "out"]);

    // The same with a folder that is not a copy at all.
    fs::remove_dir_all(&out).unwrap();
    fs::create_dir(&out).unwrap();
    fs::write(out.join("note"), "mine").unwrap();
    let result = swap(&new, &old, &out);
    assert!(matches!(result, Err(WriteError::NotOurs(path)) if path == out));
    assert_eq!(names(&out), ["note"]);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn a_copy_inside_a_copy_is_refused_at_any_depth() {
    let home = home("inside");
    let outer = home.join("outer");
    write(1, &outer).unwrap();
    symlink(&outer, home.join("link")).unwrap();
    for inside in [
        "outer/a",
        "outer/a/b",
        "outer/a/b/c",
        "link/a/b",
        "outer/aws/x",
    ] {
        let result = Output::open(&home.join(inside)).map(|_| ());
        assert!(matches!(result, Err(WriteError::InsideCopy(_))), "{inside}");
    }
    assert_eq!(names(&home), ["link", "outer"]);
    // Nothing was made in there.
    write(1, &outer).unwrap();
    // This only looks as if it was inside.
    write(1, &home.join("outer/../other/copy")).unwrap();
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn a_link_to_a_copy_is_never_followed() {
    let home = home("link");
    let (out, real) = (home.join("out"), home.join("real"));
    write(1, &real).unwrap();
    for name in ["out", ".out.old", ".out.new"] {
        symlink(&real, home.join(name)).unwrap();
        assert!(matches!(write(1, &out), Err(WriteError::NotOurs(_))));
        assert!(real.join(DATABASE).is_file(), "{name}");
        fs::remove_file(home.join(name)).unwrap();
    }
    let inside = real.join("cloudlore");
    assert!(matches!(
        check_output_folder(&inside),
        Err(WriteError::InsideCopy(_))
    ));
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn replaces_a_copy_that_the_user_made_read_only() {
    let home = home("read-only");
    let out = home.join("out");
    write(1, &out).unwrap();
    fs::set_permissions(out.join("aws"), Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&out, Permissions::from_mode(0o500)).unwrap();
    // The new folder is missing, so the old one comes back as it was.
    assert!(swap(&home.join("missing"), &home.join("old"), &out).is_err());
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o500);
    write(1, &out).unwrap();
    assert_eq!(names(&home), ["out"]);
    assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o700);

    // The same after a sync that was killed between the two renames.
    fs::set_permissions(&out, Permissions::from_mode(0o500)).unwrap();
    let old = home.join(".out.old");
    move_copy(&out, &old).unwrap();
    drop(Output::open(&out).unwrap());
    assert!(out.join(DATABASE).is_file());
    write(1, &out).unwrap();
    assert_eq!(names(&home), ["out"]);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn a_slash_at_the_end_changes_nothing() {
    let home = home("slash");
    let real = home.join("real");
    write(1, &real).unwrap();
    symlink(&real, home.join("link")).unwrap();
    for end in ["link/", "link/."] {
        let link = home.join(end);
        assert!(matches!(write(1, &link), Err(WriteError::NotOurs(_))));
        assert!(matches!(
            check_output_folder(&link),
            Err(WriteError::NotOurs(_))
        ));
    }
    // The same folder, so also the same lock.
    let output = Output::open(&home.join("real/")).unwrap();
    for end in ["real", "real/."] {
        let busy = Output::open(&home.join(end));
        assert!(matches!(busy, Err(WriteError::Busy(_))), "{end}");
    }
    snapshot(1).write(&output).unwrap();
    drop(output);
    write(1, &home.join("real/.")).unwrap();
    assert_eq!(names(&home), ["link", "real"]);
    fs::remove_dir_all(&home).unwrap();
}

/// Moving the finished copy there would fail, after everything was read.
#[test]
fn a_disk_of_its_own_is_refused() {
    let disk = Path::new("/dev");
    assert!(matches!(
        check_output_folder(disk),
        Err(WriteError::OwnDisk(_))
    ));
    assert!(matches!(Output::open(disk), Err(WriteError::OwnDisk(_))));
}

#[test]
fn a_folder_that_cannot_work_is_refused_before_anything_is_read() {
    let home = home("bad");
    for bad in [
        PathBuf::from("."),
        home.join("x".repeat(250)),
        home.join(".."),
        PathBuf::from("~/copy"),
        PathBuf::from("~ann/copy"),
    ] {
        assert!(Output::open(&bad).is_err(), "{}", bad.display());
    }
    assert!(names(&home).is_empty());
    fs::remove_dir_all(&home).unwrap();
}

/// The copy is moved away for a moment, and then such a path leads nowhere.
#[test]
fn a_path_through_the_copy_itself_never_takes_it_away() {
    let home = home("dot-dot");
    let out = home.join("out");
    for path in ["out/../out", "out/aws/../../out", "other/../out"] {
        write(1, &out).unwrap();
        fs::write(out.join("note"), "mine").unwrap();
        assert!(write(1, &home.join(path)).is_err());
        fs::remove_file(out.join("note")).unwrap();
        write(1, &home.join(path)).unwrap();
        assert!(out.join(DATABASE).is_file(), "{path}");
        // It is the same folder, so also the same lock.
        let output = Output::open(&home.join(path)).unwrap();
        assert!(matches!(Output::open(&out), Err(WriteError::Busy(_))));
        drop(output);
    }
    assert_eq!(names(&home), ["other", "out"]);
    fs::remove_dir_all(&home).unwrap();
}

/// A sync finds that out before it reads the account.
#[test]
fn a_path_that_is_too_long_for_the_database_is_refused_at_once() {
    let home = home("long");
    let long = home
        .join("x".repeat(200))
        .join("y".repeat(200))
        .join("z".repeat(100));
    let result = Output::open(&long).map(|_| ());
    assert!(matches!(result, Err(WriteError::Database(_))), "{result:?}");
    assert_eq!(names(long.parent().unwrap()).len(), 0);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn git_ignores_a_copy_that_is_not_finished() {
    let home = home("unfinished");
    let output = Output::open(&home.join("out")).unwrap();
    assert_eq!(names(&output.new), [MARKER, GITIGNORE]);
    drop(output);
    assert!(names(&home).is_empty());
    fs::remove_dir_all(&home).unwrap();
}
