//! Secrets in JSON, by itself or inside a text.

use std::borrow::Cow;
use std::collections::HashSet;

use serde_json::{Map, Value};

use super::by_name::Names;
use super::keys::NEAR_KEY_ID;
use super::looks::is_long_code;
use super::{HIDDEN, Hider};

/// The name of an image with its version, and fields that only have such a name in them.
pub(super) const IMAGE: &str =
    "^((?:[a-zA-Z0-9._-]+(?::[0-9]+)?/)*[a-z0-9._-]+):([a-zA-Z0-9_][a-zA-Z0-9_.-]*)$";
const IMAGE_FIELDS: &[&str] = &["image", "imageuri", "resolvedimageuri", "containerimage"];

impl Hider {
    /// Hides what is a secret because of what stands around it, and then every text by itself.
    pub(super) fn hide_json(&self, value: &mut Value, names: Names) {
        // First, because after the others the ID can be gone.
        self.hide_key_secrets(value);
        self.hide_by_name(value, names);
        self.scan_value(value);
    }

    /// The secrets of AWS keys that have an ID close by. Each of the two can be a name or a value.
    fn hide_key_secrets(&self, value: &mut Value) {
        let mut texts = Vec::new();
        self.each_text(value, &mut texts);
        let mut secrets = HashSet::new();
        for (at, _) in (0..)
            .zip(&texts)
            .filter(|(_, text)| self.key_id.is_match(text))
        {
            let near = texts.iter().skip(at - at.min(NEAR_KEY_ID));
            let near = near.take(at.min(NEAR_KEY_ID) + NEAR_KEY_ID + 1);
            let near = near.filter(|text| self.key_secret.is_match(text));
            secrets.extend(near.map(|text| (*text).to_owned()));
        }
        if !secrets.is_empty() {
            hide_texts(value, &secrets);
        }
    }

    /// Every text in some JSON, in its order. Of the names, only those that could be a key count.
    fn each_text<'a>(&self, value: &'a Value, texts: &mut Vec<&'a str>) {
        match value {
            Value::String(text) => texts.push(text),
            Value::Array(list) => list.iter().for_each(|item| self.each_text(item, texts)),
            Value::Object(map) => {
                for (name, item) in map {
                    if self.key_id.is_match(name) || self.key_secret.is_match(name) {
                        texts.push(name);
                    }
                    self.each_text(item, texts);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    pub(super) fn scan_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                if let Cow::Owned(clean) = self.scan(text) {
                    *text = clean;
                }
            }
            Value::Array(list) => {
                self.scan_list(&mut list.iter_mut().collect::<Vec<_>>(), false);
            }
            Value::Object(map) => {
                // Names can hold secrets too: anyone can name a tag.
                let unsafe_keys: Vec<String> = map
                    .keys()
                    .filter(|key| self.has_secret(key))
                    .cloned()
                    .collect();
                for key in unsafe_keys {
                    rename(map, &key, self.scan(&key).into_owned());
                }
                // A container runs the two as one command. So the program can be in the first, and
                // its password in the second.
                let (mut command, mut others) = (Vec::new(), Vec::new());
                for (name, item) in map {
                    match (name.to_lowercase().as_str(), item) {
                        ("entrypoint", Value::Array(list)) => {
                            command.splice(0..0, list);
                        }
                        ("command", Value::Array(list)) => command.extend(list),
                        (name, Value::String(text))
                            if IMAGE_FIELDS.contains(&name) && self.is_image(text) => {}
                        (_, item) => others.push(item),
                    }
                }
                self.scan_list(&mut command, true);
                for item in others {
                    self.scan_value(item);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Whether the text is an image, whatever its name is. It is not if a part of it is a secret on
    /// its own.
    fn is_image(&self, text: &str) -> bool {
        self.image.captures(text).is_some_and(|parts| {
            // A version with capital letters is short, such as `PR-12`.
            let version = parts.get(2).map_or("", |version| version.as_str());
            let is_odd =
                version.contains(|c: char| c.is_ascii_uppercase()) && is_long_code(version);
            let mut parts = parts.iter().skip(1).flatten();
            !is_odd && parts.all(|part| !self.has_secret(part.as_str()))
        })
    }

    /// JSON that a text has in it, such as `CMD ["redis-cli", "-a", "x"]`.
    pub(super) fn scan_json_inside<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut clean = String::new();
        let (mut done, mut at) = (0, 0);
        while let Some(start) = text[at..].find(['[', '{']).map(|found| at + found) {
            at = start + 1;
            // Also a list of lists or objects, but not one that is deeper.
            let inner = text[at..].trim_start();
            let inner = if text[start..].starts_with('[') {
                inner.strip_prefix(['[', '{']).unwrap_or(inner).trim_start()
            } else {
                inner
            };
            if !inner.starts_with('"') {
                continue;
            }
            // Whatever follows it does not matter.
            let mut values =
                serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
            let (before, missing) = match values.next() {
                Some(Ok(before)) => {
                    at = start + values.byte_offset();
                    (before, String::new())
                }
                Some(Err(error)) if error.is_eof() => {
                    let missing = missing_end(&text[start..]);
                    let Some(before) = parse(&format!("{}{missing}", &text[start..])) else {
                        continue;
                    };
                    at = text.len();
                    (before, missing)
                }
                _ => continue,
            };
            let mut after = before.clone();
            self.hide_json(&mut after, Names::User);
            if after != before {
                clean.push_str(&text[done..start]);
                let after = after.to_string();
                clean.push_str(after.strip_suffix(&missing).unwrap_or(&after));
                done = at;
            }
        }
        if done == 0 {
            return Cow::Borrowed(text);
        }
        clean.push_str(&text[done..]);
        Cow::Owned(clean)
    }
}

/// Hides these texts, as a name and as a value.
fn hide_texts(value: &mut Value, secrets: &HashSet<String>) {
    match value {
        Value::String(text) if secrets.contains(text) => *value = HIDDEN.into(),
        Value::Array(list) => {
            for item in list {
                hide_texts(item, secrets);
            }
        }
        Value::Object(map) => {
            let names = map.keys().filter(|name| secrets.contains(*name));
            for name in names.cloned().collect::<Vec<_>>() {
                rename(map, &name, HIDDEN.to_owned());
            }
            for item in map.values_mut() {
                hide_texts(item, secrets);
            }
        }
        _ => {}
    }
}

/// Gives a value another name. If that is taken, a few `_` follow it.
fn rename(map: &mut Map<String, Value>, old: &str, mut new: String) {
    if let Some(value) = map.remove(old) {
        while map.contains_key(&new) {
            new.push('_');
        }
        map.insert(new, value);
    }
}

/// A JSON object or list. Nothing for any other text.
pub(super) fn parse(text: &str) -> Option<Value> {
    if !text.trim_start().starts_with(['{', '[']) {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// What a piece of JSON lacks if it was cut off inside a text or behind a value.
fn missing_end(text: &str) -> String {
    let mut open = Vec::new();
    let (mut is_quoted, mut is_escaped) = (false, false);
    for c in text.chars() {
        match c {
            _ if is_escaped => is_escaped = false,
            '\\' if is_quoted => is_escaped = true,
            '"' => is_quoted = !is_quoted,
            '[' if !is_quoted => open.push(']'),
            '{' if !is_quoted => open.push('}'),
            ']' | '}' if !is_quoted => drop(open.pop()),
            _ => {}
        }
    }
    let quote = if is_quoted { "\"" } else { "" };
    quote.chars().chain(open.into_iter().rev()).collect()
}
