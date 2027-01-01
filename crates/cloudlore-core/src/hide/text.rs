//! The steps that look for secrets in one text.

use std::borrow::Cow;
use std::ops::Range;

use super::by_name::Names;
use super::json::parse;
use super::replace::replace;
use super::{HIDDEN, Hider};

/// Up to this length, one search for all patterns at once is faster than one for each.
const SHORT: usize = 2000;

impl Hider {
    pub(super) fn scan<'a>(&self, text: &'a str) -> Cow<'a, str> {
        // Reading JSON as JSON, so that nothing depends on how it is written.
        let Some(before) = parse(text) else {
            return self.scan_plain(text);
        };
        let mut after = before.clone();
        self.hide_json(&mut after, Names::User);
        // The same name can be there twice, and reading it only keeps the last value. Writing it
        // again drops the others, which nothing has checked.
        if after == before && !self.has_secret(text) {
            Cow::Borrowed(text)
        } else {
            Cow::Owned(after.to_string())
        }
    }

    /// Only returns a new text if something in it was hidden.
    pub(super) fn scan_plain<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut clean = self.scan_known(text).into_owned();
        let runs: Vec<Range<usize>> = self.base64.find_iter(&clean).map(|m| m.range()).collect();
        for run in runs.into_iter().rev() {
            // The line behind the last one can look like one more, and then nothing can be read, or only
            // with a few odd signs at the end. Such a line is the next name.
            let is_whole = !clean[run.end..].starts_with([':', '=', '.', ',', '(']);
            let last = clean[run.clone()].rfind('\n').map(|end| run.start + end);
            let shorter = last.map(|end| run.start..end);
            let runs = if is_whole {
                [Some(run), shorter]
            } else {
                [shorter, Some(run)]
            };
            let mut runs = runs.into_iter().flatten();
            if let Some(run) = runs.find(|run| self.is_secret_code(&clean, run)) {
                clean.replace_range(run, HIDDEN);
            }
        }
        // From the end, so that the places of the others stay right.
        let runs: Vec<Range<usize>> = self.encoded.find_iter(&clean).map(|m| m.range()).collect();
        for run in runs.into_iter().rev() {
            if let Some(hidden) = self.scan_encoded(&clean[run.clone()]) {
                clean.replace_range(run, &hidden);
            }
        }
        if clean == text {
            Cow::Borrowed(text)
        } else {
            Cow::Owned(clean)
        }
    }

    /// Without what is encoded.
    pub(super) fn scan_known<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut clean = self.scan_json_inside(text);
        if let Some(hidden) = self.hide_yaml(&clean) {
            clean = Cow::Owned(hidden);
        }
        for secret in self.key_secrets(&clean).into_iter().rev() {
            clean.to_mut().replace_range(secret, HIDDEN);
        }
        if let Some(hidden) = self.logins.hide(&clean) {
            clean = Cow::Owned(hidden);
        }
        if let Some(hidden) = self.scan_patterns(&clean) {
            clean = Cow::Owned(hidden);
        }
        for key in self.mixed_keys(&clean).into_iter().rev() {
            clean.to_mut().replace_range(key, HIDDEN);
        }
        clean
    }

    /// Nothing if no pattern found something.
    pub(super) fn scan_patterns(&self, text: &str) -> Option<String> {
        if text.len() <= SHORT && !self.any.is_match(text) {
            return None;
        }
        let mut clean = Cow::Borrowed(text);
        // Whether the text has each of the names, as far as someone looked.
        let mut has_name = vec![None; self.names.len()];
        for pattern in &self.patterns {
            if let Some(name) = pattern.name
                && !*has_name[name].get_or_insert_with(|| self.names[name].is_match(&clean))
            {
                continue;
            }
            let changed = replace(&pattern.regex, pattern.replacement, &clean, self);
            if let Some(changed) = changed {
                clean = Cow::Owned(changed);
                has_name.fill(None);
            }
        }
        (clean != text).then(|| clean.into_owned())
    }

    pub(super) fn has_secret(&self, text: &str) -> bool {
        matches!(self.scan_plain(text), Cow::Owned(_))
    }
}
