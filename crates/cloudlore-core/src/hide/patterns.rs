//! What the patterns are that find secrets in a text, and their order.

use regex::Regex;

mod addresses;
mod commands;
mod formats;
mod named;
mod programs;
mod sentences;

/// Secrets with a recognizable format, and what to put in their place.
/// They run one after another, so the order counts, inside a table and between them.
const PATTERNS: &[&[(&str, &str)]] = &[
    formats::FORMATS,
    addresses::ADDRESSES,
    commands::COMMANDS,
    programs::PROGRAMS,
    named::NAMED,
    sentences::SENTENCES,
    // A comma, `;` or `&` ends a value only if another name follows. This is here twice, because
    // a match takes the next name with it.
    &[REST_OF_VALUE, REST_OF_VALUE],
];

/// Many patterns start with one of these and only differ in how the value is written. A text without
/// the name has none of them, so it is enough to look for the name once.
pub(super) const NAMES: &[&str] = &[concat!(named!(), ")"), concat!(option!(), ")")];

const REST_OF_VALUE: (&str, &str) = (
    concat!(
        named!(),
        r#"\[hidden\])(?:[&;,][^\s&;,"'\\=:]+)+(?P<end>[&;,][^\s&;,"'\\=:]+[=:]|[&;,]*(?:[\s"'\\]|\z))"#
    ),
    "${start}${end}",
);

/// All patterns in their order, each with what to put in the place of what it finds.
pub(super) fn patterns() -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    PATTERNS.iter().copied().flatten()
}

pub(super) struct Pattern {
    pub(super) regex: Regex,
    pub(super) replacement: &'static str,
    /// Which of [`NAMES`] it starts with.
    pub(super) name: Option<usize>,
}
