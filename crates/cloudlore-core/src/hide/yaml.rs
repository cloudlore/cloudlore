//! Secrets on several lines of YAML.

use std::ops::Range;

use super::looks::is_made_up;
use super::{HIDDEN, Hider};

/// A line in YAML that has only a name, so its value is what is indented below it.
pub(super) const YAML_NAME: &str = r#"^([ \t]*(?:- +)*)["']?([A-Za-z0-9_./-]+)["']?[ \t]*:[ \t]*(?:[!&][^\s]+[ \t]*)*(?:[|>][0-9+-]*)?[ \t]*(?:#.*)?$"#;

/// A line in YAML that names what the value next to it is for.
pub(super) const YAML_PAIR: &str =
    r#"(?i)^[ \t]*(?:- +)*["']?(?:parameter)?(?:name|key)["']?[ \t]*:[ \t]*(.*?)[ \t]*$"#;

/// The line in YAML with that value, if all of it is on the line. What starts with one of these signs
/// is a tag, a variable or a block.
pub(super) const YAML_VALUE: &str = r#"(?i)^[ \t]*(?:- +)*["']?(?:parameter)?val(?:ue)?["']?[ \t]*:[ \t]+([^\s!&*$|>{\[].*?)[ \t]*$"#;

/// One item of a list in YAML that can have a line such as `name: jwt` and one such as `value: x`.
#[derive(Default)]
struct Item {
    /// How far to the right its lines start.
    depth: usize,
    name: Option<String>,
    /// Where the value is in the new text.
    value: Option<Range<usize>>,
}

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
        let mut item = Item::default();
        // The same for `stringData`, which is how Kubernetes calls the values of a secret, and for
        // `data`, where they are in base64.
        let mut data = None;
        let mut is_code = false;
        let mut kinds = text.split("\n---").map(is_kubernetes_secret);
        let mut is_kubernetes = kinds.next().unwrap_or_default();
        while let Some(line) = lines.next() {
            clean.push_str(line);
            let line = line.trim_end_matches(['\r', '\n']);
            let depth = line.len() - line.trim_start_matches([' ', '\t', '-']).len();
            if let Some(value) = self.value_of_item(&mut item, line, depth, &clean) {
                clean.replace_range(value, HIDDEN);
                is_changed = true;
                continue;
            }
            if line.starts_with("---") && clean.len() > line.len() + 1 {
                is_kubernetes = kinds.next().unwrap_or_default();
            }
            let code = string_data(line, "data").filter(|_| is_kubernetes);
            if let Some(rest) = code.or_else(|| string_data(line, "stringData")) {
                is_code = code.is_some();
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
                }) && (is_code || is_made_up(value.trim().trim_matches(['"', '\''])))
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
            // The other patterns do the same for one line, and know what is no secret after all. Those
            // for `authorization` and `cookie` would take one more name for the value.
            let few = if self.is_secret_name(name) { 2 } else { 1 };
            if !is_value && below.iter().filter(|line| !is_empty(line)).count() < few {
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

    /// Where in `clean` the value of this item is, if its name says that it is a secret. `line` is the
    /// end of `clean`, and can have the name or the value. Either can come first.
    fn value_of_item(
        &self,
        item: &mut Item,
        line: &str,
        depth: usize,
        clean: &str,
    ) -> Option<Range<usize>> {
        if line.trim_start().starts_with("- ") || !line.trim().is_empty() && depth < item.depth {
            *item = Item::default();
        }
        if item.name.is_none() && item.value.is_none() {
            item.depth = depth;
        }
        if depth != item.depth {
            return None;
        }
        if let Some(found) = self.yaml_pair.captures(line) {
            item.name = Some(found[1].trim_matches(['"', '\'']).to_owned());
        } else {
            let found = self.yaml_value.captures(line)?.get(1)?;
            let start = clean.trim_end_matches(['\r', '\n']).len() - line.len();
            let quote = found.as_str().starts_with(['"', '\'']);
            let value = found.range();
            let value = start + value.start + usize::from(quote)..start + value.end;
            // The quote at the end stays too.
            let is_closed = clean[value.clone()].ends_with(['"', '\'']) && quote;
            item.value = Some(value.start..value.end - usize::from(is_closed));
        }
        let (name, value) = (item.name.as_ref()?, item.value.clone()?);
        let text = &clean[value.clone()];
        let is_secret = self.is_secret_key(name, text) && !self.is_known(name, &text.into());
        (is_secret && !text.is_empty() && text != HIDDEN).then(|| {
            *item = Item::default();
            value
        })
    }
}

/// Whether this is a secret of Kubernetes.
fn is_kubernetes_secret(text: &str) -> bool {
    let is_kind = |line: &str| {
        let line = line.trim_start_matches([' ', '\t', '-']);
        let value = line.strip_prefix("kind:").unwrap_or_default();
        let value = value.split_once(" #").map_or(value, |(value, _)| value);
        value.trim().trim_matches(['"', '\'']) == "Secret"
    };
    text.lines().any(is_kind)
}

/// What stands behind this name on its line, without a comment. Nothing for any other line.
fn string_data<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let line = line.trim_start().trim_start_matches("- ").trim_start();
    let line = line.trim_start_matches(['"', '\'']);
    let rest = line.strip_prefix(name)?;
    let rest = rest.trim_start_matches(['"', '\'']).strip_prefix(':')?;
    let rest = rest.trim_start();
    (rest.is_empty() || rest.starts_with(['#', '{'])).then_some(rest)
}
