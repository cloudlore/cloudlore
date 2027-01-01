//! Finds fields that AWS marks as sensitive, and that no rule hides or keeps on purpose.

use super::answer_of;
use super::files::Rules;
use crate::answer::{ANY_DEPTH, same_path};
use crate::model::Model;

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    for entry in rules.plan.entries() {
        let Some(answer) = answer_of(model, &rules.plan, entry) else {
            continue;
        };
        let mut marked: Vec<Vec<String>> = Vec::new();
        answer.walk(&mut |parent, child| {
            let is_marked = child
                .member
                .is_some_and(|member| answer.is_sensitive(member));
            if is_marked {
                marked.push([parent, std::slice::from_ref(&child.name)].concat());
            }
            // Everything below is sensitive too.
            !is_marked
        });
        // The model can also mark a field that is the whole body.
        let whole = answer
            .payload()
            .is_some_and(|(_, member)| answer.is_sensitive(member));
        if whole && entry.json_body.is_none() {
            marked = vec![Vec::new()];
        }
        for fields in entry.finds() {
            let items: Vec<&str> = match fields.items.as_deref() {
                None | Some(".") => Vec::new(),
                Some(items) => items.split('.').map(name).collect(),
            };
            for path in &marked {
                let path: Vec<&str> = path.iter().map(String::as_str).collect();
                let shared = path.len().min(items.len());
                if !same_path(&path[..shared], &items[..shared]) {
                    // Not stored for this type.
                    continue;
                }
                // Nothing is left if the items themselves are inside a sensitive field.
                let path = path_of(entry.stored_as(), &path[shared..]);
                let steps: Vec<&str> = path.split('.').collect();
                let hides = || {
                    let hides = rules.sensitive.hide.iter();
                    hides
                        .filter(|hide| hide.kind == fields.kind)
                        .map(|hide| hide.field.split('.').collect::<Vec<_>>())
                };
                let hidden = hides().any(|rule| starts_with(&steps, &rule));
                let kept = rules
                    .sensitive
                    .keep
                    .iter()
                    .any(|keep| same_path(&keep.field.split('.').collect::<Vec<_>>(), &steps));
                if hidden || kept {
                    continue;
                }
                let advice = if hides().any(|rule| starts_with(&rule, &steps)) {
                    "rules/sensitive only hides a part of it. The rest needs a [[keep]]"
                } else {
                    "rules/sensitive does not hide or keep it"
                };
                found.push(format!(
                    "AWS marks {path} as sensitive for type `{}`, but {advice}",
                    fields.kind
                ));
            }
        }
    }
    found
}

fn path_of(call: &str, rest: &[&str]) -> String {
    [&[call], rest].concat().join(".")
}

/// A step without its filter.
fn name(step: &str) -> &str {
    step.split_once('[').map_or(step, |(name, _)| name)
}

/// Whether `start` is the path itself or a field around it. Only a `*` in `start` counts, because
/// a rule for one key of a map does not cover the others.
fn starts_with(path: &[&str], start: &[&str]) -> bool {
    match (start.split_first(), path.split_first()) {
        (None, _) => true,
        (Some((&ANY_DEPTH, rest)), _) => {
            (0..=path.len()).any(|from| starts_with(&path[from..], rest))
        }
        (Some((rule, start)), Some((step, path))) => {
            (rule == step || *rule == "*") && starts_with(path, start)
        }
        (Some(_), None) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::starts_with;

    #[test]
    fn a_rule_covers_what_is_inside_the_field() {
        let covers = |rule: &str, path: &str| {
            let split = |path: &'static str| path.split('.').collect::<Vec<_>>();
            let (rule, path) = (rule.to_owned().leak(), path.to_owned().leak());
            starts_with(&split(path), &split(rule))
        };
        assert!(covers("A.B", "A.B.C"));
        assert!(!covers("A.B.C", "A.B"));
        assert!(covers("A.*", "A.B"));
        assert!(!covers("A.B", "A.*"));
        for path in ["A.X", "A.B.X", "A.B.C.X.D"] {
            assert!(covers("A.**.X", path), "{path}");
        }
        assert!(!covers("A.**.X", "A.B.C"));
        assert!(!covers("A.**.X", "B.X"));
    }
}
