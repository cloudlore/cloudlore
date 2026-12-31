//! Secrets of AWS keys that stand near an ID, and keys that start with `sk-`.

use std::ops::Range;

use super::Hider;

/// Another key that starts with `sk-`. See `mixed_keys`.
pub(super) const MIXED_KEY: &str = r"\bsk-[A-Za-z0-9_-]{20,}";

/// The ID of an AWS key in one text of some JSON, and its secret in one of the texts close by.
pub(super) const KEY_ID: &str = r"(?:AKIA|ASIA)[A-Z0-9]{16}(?:[^A-Za-z0-9]|$)";
pub(super) const KEY_SECRET: &str = r"^\s*[A-Za-z0-9/+]{40}\s*$";
/// How many characters away in one text. Two IDs can come first, and then their two secrets.
const NEAR_IN_TEXT: usize = 300;
/// How many texts away. Names can stand between them.
pub(super) const NEAR_KEY_ID: usize = 6;

impl Hider {
    /// What looks like the secret of an AWS key and has the ID of one close by. The patterns do the
    /// same for one ID with one secret, however that is written.
    pub(super) fn key_secrets(&self, text: &str) -> Vec<Range<usize>> {
        let ids: Vec<Range<usize>> = self.key_id.find_iter(text).map(|id| id.range()).collect();
        if ids.is_empty() {
            return Vec::new();
        }
        let is_part = |c: char| c.is_ascii_alphanumeric() || "/+".contains(c);
        let runs = text.split(|c| !is_part(c)).map(|run| {
            let start = run.as_ptr() as usize - text.as_ptr() as usize;
            start..start + run.len()
        });
        let is_near = |run: &Range<usize>| {
            // The first ID that ends behind the start of what is close.
            let first = ids.partition_point(|id| id.end + NEAR_IN_TEXT < run.start);
            ids.get(first)
                .is_some_and(|id| id.start < run.end + NEAR_IN_TEXT)
        };
        let is_secret = |run: &Range<usize>| {
            let has = |kind: fn(&u8) -> bool| text[run.clone()].as_bytes().iter().any(kind);
            // The hash of a commit is as long, but has no capital letters.
            run.len() == 40 && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase)
        };
        runs.filter(|run| is_secret(run) && is_near(run)).collect()
    }

    /// Keys that start with `sk-`. A queue can have such a name too, so this wants both cases and a
    /// digit, and leaves out parts of a longer name, ARNs and the addresses of queues.
    pub(super) fn mixed_keys(&self, text: &str) -> Vec<Range<usize>> {
        let is_key = |found: &Range<usize>| {
            let before = &text[..found.start];
            let word = before
                .rsplit(|c: char| c.is_whitespace() || "\"'=,;<>()[]{}".contains(c))
                .next()
                .unwrap_or_default();
            let in_name = before.ends_with(|c: char| c.is_ascii_alphanumeric() || "_-".contains(c));
            let account = before.strip_suffix('/').is_some_and(|before| {
                before.len() > 12 && before.bytes().rev().take(12).all(|b| b.is_ascii_digit())
            });
            !in_name && !word.starts_with("arn:") && !account && is_mixed(&text[found.clone()])
        };
        self.mixed_key
            .find_iter(text)
            .map(|found| found.range())
            .filter(is_key)
            .collect()
    }
}

/// Has small letters, capital letters and digits.
fn is_mixed(key: &str) -> bool {
    // Without the `sk-` that all of them start with.
    let key = key.get(3..).unwrap_or_default();
    // CloudFormation makes names such as `sk-OrdersDead-1A2B3C4D5E6F`, from a stack called `sk`.
    let key = match key.rsplit_once('-') {
        Some((name, end))
            if matches!(end.len(), 12 | 13)
                && end.bytes().any(|b| b.is_ascii_digit())
                && end
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()) =>
        {
            name
        }
        _ => key,
    };
    key.contains(|c: char| c.is_ascii_lowercase())
        && key.contains(|c: char| c.is_ascii_uppercase())
        && key.contains(|c: char| c.is_ascii_digit())
}
