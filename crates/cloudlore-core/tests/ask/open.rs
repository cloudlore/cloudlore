//! Copies that cannot be opened right now, and names that nothing can have.

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cloudlore_core::{AskError, Copy as Answers, Status};

use crate::common::{Copy, resource};
use crate::helpers::open;

/// A sync moves the old copy away before it puts the new one there.
#[test]
fn a_question_works_while_a_sync_replaces_the_copy() {
    let copy = Copy::write("ask-swap", vec![resource("sqs", "queue", "q")], Status::Ok);
    let (out, old) = (copy.out(), copy.out().with_file_name(".out.old"));
    let is_done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_done.load(Ordering::Relaxed) {
                fs::rename(&out, &old).unwrap();
                fs::rename(&old, &out).unwrap();
                thread::sleep(Duration::from_millis(5));
            }
        });
        let all: Vec<_> = (0..5_000).map(|_| Answers::open(&out).err()).collect();
        is_done.store(true, Ordering::Relaxed);
        let failed: Vec<_> = all.into_iter().flatten().collect();
        assert!(failed.is_empty(), "{} failed: {failed:?}", failed.len());
    });
    // A sync that was killed in between.
    fs::rename(&out, &old).unwrap();
    let error = Answers::open(&out).err().unwrap();
    assert!(matches!(error, AskError::MovedAway { .. }), "{error}");
    let text = error.to_string();
    assert!(
        text.contains("/.out.old. The next `cloudlore sync` puts it back"),
        "{text}"
    );
    fs::remove_dir_all(&old).unwrap();
    let error = Answers::open(&out).err().unwrap();
    assert!(matches!(error, AskError::NotACopy(_)), "{error}");
}

#[test]
fn a_damaged_database_says_what_to_do() {
    let copy = Copy::write("ask-damaged", Vec::new(), Status::Ok);
    copy.db().execute("DROP TABLE meta", []).unwrap();
    let error = Answers::open(&copy.out()).err().unwrap().to_string();
    assert!(
        error.contains("`no such table: meta`")
            && error.contains("`cloudlore sync` makes a new one"),
        "{error}"
    );
}

/// Looking for it in every name would take minutes.
#[test]
fn a_name_that_is_far_too_long_is_refused() {
    let copy = Copy::write("ask-long", vec![resource("sqs", "queue", "q")], Status::Ok);
    let (fits, long) = ("x".repeat(2_048), "x".repeat(2_049));
    for name in [&fits, &long] {
        let names = [name.clone()];
        let is_long = |result: Result<String, AskError>| matches!(result, Err(AskError::LongName));
        let expected = name == &long;
        assert_eq!(is_long(open(&copy).show(&names)), expected);
        assert_eq!(is_long(open(&copy).used_by(&names)), expected);
        assert_eq!(is_long(open(&copy).find(Some(name))), expected);
        assert_eq!(is_long(open(&copy).unused(Some(name))), expected);
    }
}
