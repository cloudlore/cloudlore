//! What changed since the copy before.

use std::fs;

use cloudlore_core::Status;

use crate::common::{Copy, resource};
use crate::helpers::open;

#[test]
fn a_type_that_shrank_a_lot_is_named() {
    // Leaves both copies in the same folder, and returns what the second one says about the first.
    let compare = |before: usize, now: usize, services: [&str; 2], region: &str| {
        let write = |count: usize, services, region| {
            let all = (0..count).map(|n| resource("sqs", "queue", &format!("q{n}")));
            let meta = [("region", region), ("services", services)];
            Copy::write_again("ask-shrank", all.collect(), Status::Ok, &meta)
        };
        let (copy, none) = write(before, services[0], "us-east-1");
        assert_eq!(none, None);
        copy.keep();
        let (copy, note) = write(now, services[1], region);
        let text = open(&copy).find(None).unwrap();
        let page = copy.read("COVERAGE.md");
        for text in [&text, &page] {
            assert_eq!(text.contains("Far fewer"), note.is_some(), "{text}");
            assert!(text.contains(note.as_deref().unwrap_or_default()), "{text}");
        }
        note
    };
    let (same, here) = (["ec2,sqs", "ec2,sqs"], "us-east-1");
    // Half is not a lot, and neither are two.
    for (before, now) in [(20, 10), (3, 1), (2, 0), (5, 20)] {
        assert_eq!(compare(before, now, same, here), None, "{before} {now}");
    }
    let all = "Far fewer than in the copy before this one: sqs/queue from 3 to 0. They may be \
        deleted, or AWS left them out.";
    assert_eq!(compare(3, 0, same, here).unwrap(), all);
    let more = ["ec2,sqs", "ec2,iam,sqs"];
    let note = compare(20, 9, more, here).unwrap();
    assert!(note.contains(": sqs/queue from 20 to 9. "), "{note}");
    // A service can also name resources of another one, so these copies cannot be compared.
    assert_eq!(compare(20, 1, ["ec2,sqs", "sqs"], here), None);
    // Another region has other resources.
    assert_eq!(compare(20, 1, same, "eu-west-1"), None);
}

/// It must not stop the sync, and nobody may read it as fewer resources.
#[test]
fn a_copy_before_that_cannot_be_read_is_reported() {
    let write = |account| {
        let meta = [("account", account)];
        Copy::write_again("ask-broken", Vec::new(), Status::Ok, &meta)
    };
    let (copy, _) = write("1");
    fs::write(copy.out().join("cloudlore.db"), "broken").unwrap();
    copy.keep();
    let (copy, note) = write("1");
    let expected = "The copy before this one could not be read, so nobody compared them.";
    assert_eq!(note.unwrap(), expected);
    assert!(copy.read("COVERAGE.md").contains(expected));
    let text = open(&copy).find(None).unwrap();
    assert!(
        text.ends_with(&format!("are unknown. {expected}\n")),
        "{text}"
    );
}

#[test]
fn copies_of_two_accounts_are_not_compared() {
    let write = |account, count: usize| {
        let all = (0..count).map(|n| resource("sqs", "queue", &format!("q{n}")));
        Copy::write_again(
            "ask-accounts",
            all.collect(),
            Status::Ok,
            &[("account", account)],
        )
    };
    write("1", 9).0.keep();
    assert_eq!(write("2", 1).1, None);
}

/// The folder had a copy, but without a database there was nothing to compare with.
#[test]
fn a_copy_without_its_database_is_not_called_the_first() {
    let all = || vec![resource("sqs", "queue", "q")];
    let copy = Copy::write("ask-no-db", all(), Status::Ok);
    let first = open(&copy).diff().unwrap();
    assert!(first.contains("This is the first copy"), "{first}");
    fs::remove_file(copy.out().join("cloudlore.db")).unwrap();
    copy.keep();
    let copy = Copy::write("ask-no-db", all(), Status::Ok);
    let text = open(&copy).diff().unwrap();
    assert!(!text.contains("first copy"), "{text}");
    assert!(
        text.starts_with(
            "Nothing was compared, because the copy before this one could not be read, or was of \
             another account. The next sync compares.\n"
        ),
        "{text}"
    );
}
