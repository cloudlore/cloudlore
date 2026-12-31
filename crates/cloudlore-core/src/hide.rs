//! Hides secrets. Every resource that is written goes through [`Hider`]. It leaves the ID, the ARN
//! and the name of a resource as they are.

use regex::{Regex, RegexSet, RegexSetBuilder};
use serde_json::Value;
use thiserror::Error;

use crate::RawResource;
use crate::path::change_at;

// First, because the modules below use its macros.
#[macro_use]
mod words;

mod arguments;
mod by_name;
mod encoded;
mod json;
mod keys;
mod looks;
mod patterns;
mod replace;
mod safe;
mod settings;
mod tags;
#[cfg(test)]
mod tests;
mod text;
mod yaml;

pub use encoded::decode_base64;
pub use safe::{SafeResource, SafeText};

use arguments::{KEY_FILE, LOGIN_OPTION, PUBLIC_OPTION, SECRET_ARGUMENT, SECRET_OPTION};
use by_name::{KEY_NAME, Names, PUBLIC_KEY_NAME, SECRET_KEY, SECRET_NAME};
use encoded::{BASE64, ENCODED};
use json::IMAGE;
use keys::{KEY_ID, KEY_SECRET, MIXED_KEY};
use patterns::{NAMES, Pattern, patterns};
use settings::Plain;
use yaml::{YAML_NAME, YAML_PAIR};

/// What stands in place of a secret.
pub const HIDDEN: &str = "[hidden]";

/// A field that is always hidden, whatever it contains.
#[derive(Clone, Debug)]
pub struct SensitiveField {
    /// Only resources of this service count, by its short name, such as `lambda`.
    pub service: String,
    /// Only resources of this kind count, such as `function`.
    pub kind: String,
    /// Path inside the resource's configuration, starting with the name of the call.
    pub path: String,
    /// Keeps an ARN, and the host of an address. The rest of an address can be a secret.
    pub keep_host: bool,
}

/// A pattern in our own source code does not compile. It never comes from what a user has.
#[derive(Debug, Error)]
#[error("the built-in secret patterns are broken: {0}")]
pub struct HideError(#[from] regex::Error);

/// Removes secrets. The only way to get a [`SafeResource`] or a [`SafeText`].
pub struct Hider {
    fields: Vec<SensitiveField>,
    any: RegexSet,
    patterns: Vec<Pattern>,
    /// See [`NAMES`].
    names: Vec<Regex>,
    secret_name: Regex,
    secret_option: Regex,
    public_option: Regex,
    secret_argument: Regex,
    key_file: Regex,
    image: Regex,
    secret_key: Regex,
    key_name: Regex,
    public_key_name: Regex,
    encoded: Regex,
    login_option: Regex,
    mixed_key: Regex,
    key_id: Regex,
    key_secret: Regex,
    yaml_name: Regex,
    yaml_pair: Regex,
    base64: Regex,
    basic: Regex,
    /// Names that have the word of a secret in them, and are about something else.
    other_word: Regex,
    plain: Plain,
}

impl Hider {
    /// Compiles all patterns, which is slow. Keep one for the whole run. `fields` are hidden on top of
    /// what the patterns find.
    pub fn new(fields: Vec<SensitiveField>) -> Result<Self, HideError> {
        let name_of = |pattern: &str| {
            let mut starts = NAMES.iter().map(|name| &name[..name.len() - 1]);
            starts.position(|start| pattern.starts_with(start))
        };
        let is_own = |pattern: &&str| name_of(pattern).is_none();
        let own = patterns().map(|(pattern, _)| *pattern).filter(is_own);
        // With the usual 2 MB, it starts over so often that it is 15 times slower.
        let any = RegexSetBuilder::new(own.chain(NAMES.iter().copied()))
            .dfa_size_limit(64 << 20)
            .build()?;
        Ok(Self {
            fields,
            any,
            patterns: patterns()
                .map(|(pattern, replacement)| {
                    Ok(Pattern {
                        regex: Regex::new(pattern)?,
                        replacement,
                        name: name_of(pattern),
                    })
                })
                .collect::<Result<_, regex::Error>>()?,
            names: NAMES
                .iter()
                .map(|name| Regex::new(name))
                .collect::<Result<_, _>>()?,
            secret_name: Regex::new(SECRET_NAME)?,
            secret_option: Regex::new(SECRET_OPTION)?,
            public_option: Regex::new(PUBLIC_OPTION)?,
            secret_argument: Regex::new(SECRET_ARGUMENT)?,
            key_file: Regex::new(KEY_FILE)?,
            image: Regex::new(IMAGE)?,
            secret_key: Regex::new(SECRET_KEY)?,
            key_name: Regex::new(KEY_NAME)?,
            public_key_name: Regex::new(PUBLIC_KEY_NAME)?,
            encoded: Regex::new(ENCODED)?,
            login_option: Regex::new(LOGIN_OPTION)?,
            mixed_key: Regex::new(MIXED_KEY)?,
            key_id: Regex::new(KEY_ID)?,
            key_secret: Regex::new(KEY_SECRET)?,
            yaml_name: Regex::new(YAML_NAME)?,
            yaml_pair: Regex::new(YAML_PAIR)?,
            base64: Regex::new(BASE64)?,
            basic: Regex::new(r"(?i)\bbasic\s+$")?,
            other_word: Regex::new(
                "(?i)tokeni[sz](?:er|ation|ed?)|secretar(?:y|ies)|passwordless",
            )?,
            plain: Plain::new()?,
        })
    }

    /// The configuration without its secrets. What finds links also uses this, so that both agree
    /// on what is a secret.
    pub fn config(&self, raw: &RawResource) -> Value {
        let mut config = Value::Object(raw.config.clone());
        for field in &self.fields {
            if field.service == raw.service && field.kind == raw.kind {
                change_at(&mut config, &field.path, &mut |value| {
                    let kept = value
                        .as_str()
                        .filter(|_| field.keep_host)
                        .and_then(host_only);
                    *value = kept.unwrap_or_else(|| HIDDEN.to_owned()).into();
                });
            }
        }
        if let Some(path) = &raw.tags_path {
            change_at(&mut config, path, &mut |tags| self.hide_named_tags(tags));
        }
        self.hide_json(&mut config, Names::Aws);
        config
    }
}

/// An ARN as it is, or `https://host/[hidden]`. Nothing for any other text.
fn host_only(text: &str) -> Option<String> {
    if text.starts_with("arn:") {
        // An integration with an AWS service can have the whole request behind it.
        let arn = text.split(['?', '&', '#']).next()?;
        let rest = if arn.len() < text.len() { HIDDEN } else { "" };
        return Some(format!("{arn}{rest}"));
    }
    let (scheme, rest) = text.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let plain = |text: &str| {
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    };
    if !plain(scheme) || !plain(host) {
        return None;
    }
    let rest = if host.len() < rest.len() {
        "/[hidden]"
    } else {
        ""
    };
    Some(format!("{scheme}://{host}{rest}"))
}
