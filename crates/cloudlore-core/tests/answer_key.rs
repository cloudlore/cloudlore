//! Checks that the handwritten answer key is consistent with itself.

// Clippy's test exception does not cover helper functions in integration tests.
#![allow(clippy::expect_used, reason = "a test may stop")]

use std::collections::HashSet;

use toml::{Table, Value};

fn load() -> Table {
    let mut key: Table = include_str!("../../../testdata/answers.toml")
        .parse()
        .expect("answers.toml is valid TOML");
    for more in [
        include_str!("../../../testdata/answers/a.toml"),
        include_str!("../../../testdata/answers/b.toml"),
    ] {
        let more: Table = more.parse().expect("the answers are valid TOML");
        for (name, rows) in more {
            let all = key[&name].as_array_mut().expect("a list of tables");
            all.extend(rows.as_array().expect("a list of tables").iter().cloned());
        }
    }
    key
}

fn rows<'a>(key: &'a Table, name: &str) -> &'a Vec<Value> {
    key[name].as_array().expect("a list of tables")
}

fn text<'a>(row: &'a Value, field: &str) -> &'a str {
    row[field].as_str().expect("a string")
}

#[test]
fn resource_ids_are_unique() {
    let key = load();
    let mut seen = HashSet::new();
    for row in rows(&key, "resource") {
        assert!(
            seen.insert(text(row, "id")),
            "duplicate {}",
            text(row, "id")
        );
    }
}

#[test]
fn links_and_answers_point_to_known_resources() {
    let key = load();
    let ids: HashSet<&str> = rows(&key, "resource")
        .iter()
        .map(|r| text(r, "id"))
        .collect();
    for link in rows(&key, "link") {
        for end in ["from", "to"] {
            assert!(ids.contains(text(link, end)), "unknown resource in {link}");
        }
    }
    for question in rows(&key, "question") {
        for id in question["resources"].as_array().expect("a list") {
            let id = id.as_str().expect("a string");
            assert!(ids.contains(id), "unknown resource {id}");
        }
    }
}

#[test]
fn every_question_and_service_is_covered() {
    let key = load();
    let numbers: Vec<i64> = rows(&key, "question")
        .iter()
        .map(|q| q["number"].as_integer().expect("a number"))
        .collect();
    assert_eq!(numbers, (1..=10).collect::<Vec<_>>());

    let services: HashSet<&str> = rows(&key, "resource")
        .iter()
        .filter_map(|r| text(r, "id").split('/').next())
        .collect();
    assert_eq!(services.len(), 26, "{services:?}");
}

#[test]
fn every_planted_secret_is_in_the_seed_script() {
    let key = load();
    let seed = [
        include_str!("../../../scripts/seed.sh"),
        include_str!("../../../scripts/seed/a.sh"),
        include_str!("../../../scripts/seed/b.sh"),
    ]
    .concat();
    for secret in rows(&key, "secret") {
        let marker = text(secret, "marker");
        assert!(seed.contains(marker), "{marker} is never planted");
    }
}
