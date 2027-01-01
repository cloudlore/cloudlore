//! Taking ARNs, addresses and encoded text apart.

use cloudlore_core::glob;

use super::*;
use crate::links::arn::{innermost, only_host, plain_host};

#[test]
fn base64_with_every_kind_of_character_is_read() {
    assert_eq!(from_base64("Pz8+").as_deref(), Some("??>"));
    assert_eq!(from_base64("Pz8/\nYTA=").as_deref(), Some("???a0"));
    assert_eq!(from_base64("Pz8*"), None);
}

#[test]
fn only_a_whole_arn_can_hold_another_one() {
    let text = format!("run {}", arn("jobs"));
    assert_eq!(innermost(&text), text);
    assert_eq!(innermost(&format!("arn:x:{}", arn("jobs"))), arn("jobs"));
}

#[test]
fn a_text_that_is_no_address_is_compared_as_it_is() {
    assert_eq!(
        plain_host("A.Example.com."),
        Some("a.example.com".to_owned())
    );
    for text in ["a.b/C", "localhost", "a.b c"] {
        assert_eq!(plain_host(text), None, "{text}");
    }
    assert_eq!(aws_host("https://token@x.amazonaws.com/a"), None);
    assert_eq!(aws_host("https://x.example.com/a"), None);
}

#[test]
fn glob_matches_like_iam() {
    for (pattern, text, expected) in [
        ("*", "", true),
        ("a*c", "abbc", true),
        ("a*c", "abcb", false),
        ("a*b*c", "aXbXbc", true),
        ("a?c", "abc", true),
        ("a?c", "ac", false),
        ("abc", "abcd", false),
        ("a*c", "ac", true),
        ("*a", "ba", true),
        ("a*b*c", "abab", false),
    ] {
        assert_eq!(
            glob(pattern.as_bytes(), text.as_bytes()),
            expected,
            "{pattern} {text}"
        );
    }
}

#[test]
fn only_a_wildcard_in_the_name_covers_a_resource() {
    let secret = "arn:aws:secretsmanager:us-east-1:1:secret:db-AbCdEf";
    let queue = "arn:aws:sqs:us-east-1:1:jobs";
    for (text, id, wanted) in [
        (queue, queue, false),
        ("arn:aws:sqs:us-east-1:1:jo*", queue, true),
        ("arn:aws:sqs:us-east-1:1:job?", queue, true),
        ("arn:aws:sqs:*:*:jobs", queue, false),
        ("arn:aws:s3:::files/*", "arn:aws:s3:::files", false),
        ("arn:aws:s3:::fi*/x", "arn:aws:s3:::files", true),
        // How a policy writes the exact name of a secret.
        (
            "arn:aws:secretsmanager:us-east-1:1:secret:db-??????",
            secret,
            false,
        ),
        (
            "arn:aws:secretsmanager:us-east-1:1:secret:db-*",
            secret,
            true,
        ),
        (
            "arn:aws:secretsmanager:us-east-1:1:secret:d*-??????",
            secret,
            true,
        ),
    ] {
        assert_eq!(is_wildcard_for(text, id), wanted, "{text}");
    }
}

#[test]
fn only_an_address_without_a_path_gives_its_host() {
    for (text, host) in [
        (
            "https://Abc.lambda-url.us-east-1.on.aws/",
            Some("abc.lambda-url.us-east-1.on.aws"),
        ),
        ("https://abc.example.com", Some("abc.example.com")),
        ("https://sqs.us-east-1.amazonaws.com/1/jobs", None),
        ("https://user:secret@example.com/", None),
        ("abc.example.com", None),
    ] {
        assert_eq!(only_host(text).as_deref(), host, "{text}");
    }
}
