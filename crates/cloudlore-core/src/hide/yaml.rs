//! Secrets on several lines of YAML.

use super::looks::is_made_up;
use super::{HIDDEN, Hider};

/// A line in YAML that has only a name, so its value is what is indented below it.
pub(super) const YAML_NAME: &str = r#"^([ \t]*(?:- +)*)["']?([A-Za-z0-9_./-]+)["']?[ \t]*:[ \t]*(?:[!&][^\s]+[ \t]*)*(?:[|>][0-9+-]*)?[ \t]*(?:#.*)?$"#;

/// A line in YAML that names what the value next to it is for.
pub(super) const YAML_PAIR: &str =
    r#"(?i)^[ \t]*(?:- +)*["']?(?:parameter)?(?:name|key)["']?[ \t]*:[ \t]*(.*?)[ \t]*$"#;

impl Hider {
    /// What is indented below the name of a secret in YAML, whatever is in it.
    pub(super) fn hide_yaml(&self, text: &str) -> Option<String> {
        if !text.contains('\n') {
            return None;
        }
        let mut clean = String::with_capacity(text.len());
        let mut lines = text.split_inclusive('\n').peekable();
        let mut is_changed = false;
        // How far to the right the names of an item start that has one such as `name: DB_PASSWORD`.
        // Then its value is a secret.
        let mut named = None;
        // The same for `stringData`, which is how Kubernetes calls the values of a secret.
        let mut data = None;
        while let Some(line) = lines.next() {
            clean.push_str(line);
            let line = line.trim_end_matches(['\r', '\n']);
            let depth = line.len() - line.trim_start_matches([' ', '\t', '-']).len();
            if let Some(rest) = string_data(line) {
                data = Some(depth);
                // All in one line, as in `stringData: {name: x}`
                let mut words = rest.split([' ', ',', '{', '}', '"', '\'']);
                if rest.starts_with('{') && words.any(is_made_up) {
                    let end = clean.trim_end_matches(['\r', '\n']).len();
                    clean.replace_range(end - rest.len()..end, HIDDEN);
                    is_changed = true;
                    continue;
                }
            } else if !line.trim().is_empty() && data.is_some_and(|data| depth <= data) {
                data = None;
            }
            if let Some(name) = self.yaml_pair.captures(line) {
                let name = name[1].trim_matches(['"', '\'']);
                let is_secret = self.secret_key.is_match(name) || self.is_key(name);
                named = (is_secret && !name.contains([' ', '\t'])).then_some(depth);
            } else if line.trim_start().starts_with("- ")
                || !line.trim().is_empty() && named.is_some_and(|named| depth < named)
            {
                named = None;
            }
            let Some(parts) = self.yaml_name.captures(line) else {
                if let Some((start, value)) = line.split_once(": ").filter(|_| {
                    data.is_some_and(|data| depth > data) && !line.trim_start().starts_with('#')
                }) && is_made_up(value.trim().trim_matches(['"', '\'']))
                {
                    let end = clean.trim_end_matches(['\r', '\n']).len();
                    let start = end - line.len() + start.len() + 2;
                    clean.replace_range(start..end, HIDDEN);
                    is_changed = true;
                }
                continue;
            };
            let (start, name) = (&parts[1], &parts[2]);
            let is_named = named.is_some_and(|named| depth >= named)
                && ["value", "val", "parametervalue"].contains(&name.to_ascii_lowercase().as_str());
            let is_value = (is_named || data.is_some()) && line.contains(['|', '>']);
            let is_secret = self.secret_key.is_match(name) || self.is_key(name);
            if !is_secret && !is_value && name != "chpasswd" {
                continue;
            }
            // Items of a list can be as far to the left as the name.
            let is_below = |line: &str| {
                let depth = line.len() - line.trim_start_matches([' ', '\t']).len();
                depth > start.len() || depth == start.len() && line[depth..].starts_with("- ")
            };
            let is_empty = |line: &str| line.trim().is_empty();
            let mut below = Vec::new();
            while let Some(line) = lines.next_if(|line| is_empty(line) || is_below(line)) {
                below.push(line);
            }
            // The other patterns do the same for one line, and know what is no secret after all.
            if !is_value && below.iter().filter(|line| !is_empty(line)).count() < 2 {
                clean.extend(below);
                continue;
            }
            is_changed = true;
            clean.push_str(start.replace('-', " ").as_str());
            clean.push_str("  ");
            clean.push_str(HIDDEN);
            if below.last().is_some_and(|line| line.ends_with('\n')) {
                clean.push('\n');
            }
        }
        is_changed.then_some(clean)
    }
}

/// What stands behind `stringData:` on its line, without a comment. Nothing for any other line.
fn string_data(line: &str) -> Option<&str> {
    let line = line.trim_start().trim_start_matches("- ").trim_start();
    let line = line.trim_start_matches(['"', '\'']);
    let rest = line.strip_prefix("stringData")?;
    let rest = rest.trim_start_matches(['"', '\'']).strip_prefix(':')?;
    let rest = rest.trim_start();
    (rest.is_empty() || rest.starts_with(['#', '{'])).then_some(rest)
}
