//! Finds and changes values by their path, and matches texts with wildcards.

use serde_json::Value;

/// Finds every value at a dotted path such as `Attributes.Policy`.
///
/// Lists are entered without being named. `*` matches every key of an object.
/// `Statement[Effect=Allow]` only keeps items whose `Effect` is `Allow`.
///
/// # Examples
///
/// ```
/// use cloudlore_core::values_at;
/// use serde_json::json;
///
/// let policy = json!({"Statement": [
///     {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"]},
///     {"Effect": "Deny", "Action": "s3:Put*"},
/// ]});
/// let allowed = values_at(&policy, "Statement[Effect=Allow].Action");
/// assert_eq!(allowed, [&json!("s3:Get*"), &json!("s3:List*")]);
/// ```
pub fn values_at<'a>(root: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut found = vec![root];
    for step in path.split('.') {
        found = found
            .into_iter()
            .flat_map(items)
            .flat_map(|value| next(value, step))
            .collect();
    }
    found.into_iter().flat_map(items).collect()
}

fn next<'a>(value: &'a Value, step: &str) -> Vec<&'a Value> {
    let Value::Object(map) = value else {
        return Vec::new();
    };
    if step == "*" {
        return map.values().collect();
    }
    let filter = step
        .strip_suffix(']')
        .and_then(|step| step.split_once('['))
        .and_then(|(name, filter)| Some((name, filter.split_once('=')?)));
    match filter {
        None => map.get(step).into_iter().collect(),
        Some((name, (key, wanted))) => map
            .get(name)
            .into_iter()
            .flat_map(items)
            // JSON services say `true`, XML ones say `"true"`.
            .filter(|item| match item.get(key) {
                Some(Value::String(text)) => text == wanted,
                Some(Value::Bool(on)) => wanted == if *on { "true" } else { "false" },
                _ => false,
            })
            .collect(),
    }
}

fn items(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(list) => list.iter().flat_map(items).collect(),
        other => vec![other],
    }
}

/// Runs `change` on every value at `path`. Same path rules as [`values_at`], without filters.
///
/// # Examples
///
/// ```
/// use cloudlore_core::change_at;
/// use serde_json::json;
///
/// let mut answer = json!({"Users": [{"Key": "a"}, {"Key": ["b", "c"]}]});
/// change_at(&mut answer, "Users.Key", &mut |value| *value = json!("hidden"));
/// // It runs for each item of a list, not for the list.
/// let wanted = json!({"Users": [{"Key": "hidden"}, {"Key": ["hidden", "hidden"]}]});
/// assert_eq!(answer, wanted);
/// ```
pub fn change_at(value: &mut Value, path: &str, change: &mut dyn FnMut(&mut Value)) {
    let steps: Vec<&str> = path.split('.').collect();
    change_steps(value, &steps, change);
}

fn change_steps(value: &mut Value, path: &[&str], change: &mut dyn FnMut(&mut Value)) {
    if let Value::Array(list) = value {
        for item in list {
            change_steps(item, path, change);
        }
        return;
    }
    let Some((step, rest)) = path.split_first() else {
        change(value);
        return;
    };
    if let Value::Object(map) = value {
        for (key, child) in map.iter_mut() {
            if *step == "*" || key == step {
                change_steps(child, rest, change);
            }
        }
    }
}

/// `*` stands for any text and `?` for any one character.
///
/// # Examples
///
/// ```
/// use cloudlore_core::glob;
///
/// assert!(glob(b"arn:aws:s3:::jobs-*", b"arn:aws:s3:::jobs-1/a"));
/// // `*` can be nothing, `?` cannot.
/// assert!(glob(b"jobs*", b"jobs"));
/// assert!(!glob(b"jobs?", b"jobs"));
/// ```
pub fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where to go on if the current try fails: after the last `*`, one character further.
    let mut retry: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                retry = Some((p + 1, t));
                p += 1;
            }
            Some(c) if *c == b'?' || *c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match retry {
                Some((after, from)) => {
                    retry = Some((after, from + 1));
                    p = after;
                    t = from + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enters_lists_and_matches_any_key() {
        let value = json!({"a": [{"b": 1}, {"b": [2, 3]}], "c": {"x": 4, "y": 5}});
        assert_eq!(values_at(&value, "a.b"), [&json!(1), &json!(2), &json!(3)]);
        assert_eq!(values_at(&value, "c.*"), [&json!(4), &json!(5)]);
        assert!(values_at(&value, "a.missing").is_empty());
    }

    #[test]
    fn filters_items() {
        let value = json!({"V": [
            {"Default": "true", "S": {"Effect": "Allow", "R": 1}},
            {"Default": "false", "S": {"Effect": "Allow", "R": 2}},
            {"Default": true, "S": [{"Effect": "Deny", "R": 3}, {"Effect": "Allow", "R": 4}]},
        ]});
        let path = "V[Default=true].S[Effect=Allow].R";
        assert_eq!(values_at(&value, path), [&json!(1), &json!(4)]);
    }

    #[test]
    fn changes_the_same_values() {
        let mut value = json!({"a": [{"b": 1}, {"b": [2, 3]}], "c": 4});
        change_at(&mut value, "a.b", &mut |v| *v = json!("x"));
        assert_eq!(value, json!({"a": [{"b": "x"}, {"b": ["x", "x"]}], "c": 4}));
    }
}
