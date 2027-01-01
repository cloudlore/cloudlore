//! Finds the fields of one resource that are different.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde_json::Value;

use super::TAGS;
use super::items::{
    are_mostly_the_same, common_fields, has_list, identity, is_list_of, items, kept,
};
use super::texts::{MAX_VALUE, SHOWN, alone, both, plain};
use crate::hide::HIDDEN;
use crate::markdown::{cut, value};

/// How services call the tags in the item that lists a resource.
const TAG_FIELDS: [&str; 5] = [
    "tags",
    "tagset",
    "taglist",
    "userpooltags",
    "identitypooltags",
];

/// The path, and the value before and after.
type Field = (String, Option<String>, Option<String>);

/// Finds the fields of one resource that are different.
pub(super) struct Fields<'a> {
    pub(super) live: Vec<&'a HashSet<String>>,
    pub(super) ordered: &'a HashSet<String>,
    /// The tags before and after, if they were compared already. Those inside the settings would only
    /// say the same again.
    pub(super) tags: Option<(&'a Value, &'a Value)>,
    pub(super) found: Vec<Field>,
    pub(super) live_count: usize,
    pub(super) live_names: BTreeSet<String>,
    /// Another version of cloudlore hid the values before. What it left of a secret must not come
    /// back, and is no change.
    pub(super) skips_hidden: bool,
    /// The paths of what was left out because of that.
    pub(super) hidden: Vec<String>,
}

impl Fields<'_> {
    pub(super) fn add(&mut self, path: &str, before: Option<&Value>, after: Option<&Value>) {
        let has_hidden = |value: &Value| value.to_string().contains(HIDDEN);
        // A name can have a rest of a secret too.
        let is_name = !path.contains(HIDDEN);
        if self.skips_hidden && (!is_name || before.into_iter().chain(after).any(has_hidden)) {
            let path = if is_name {
                value(path)
            } else {
                "a field".to_owned()
            };
            self.hidden.push(path);
            return;
        }
        let short = |value: &Value| cut(&alone(value), MAX_VALUE).into_owned();
        let (old, new) = match (before, after) {
            (Some(old), Some(new)) => {
                let (old, new) = both(old, new);
                (Some(old), Some(new))
            }
            (old, new) => (old.map(short), new.map(short)),
        };
        self.found.push((path.to_owned(), old, new));
    }

    fn is_live(&self, name: &str) -> bool {
        let name = name.to_lowercase();
        self.live.iter().any(|live| live.contains(&name))
    }

    pub(super) fn walk(&mut self, path: &str, before: &Value, after: &Value) {
        match (before, after) {
            (old, new) if old == new => {}
            (Value::Object(old), Value::Object(new)) => {
                let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
                for name in names {
                    let (old, new) = (old.get(name), new.get(name));
                    if old == new {
                        continue;
                    }
                    let lower = name.to_lowercase();
                    // A tag can have any name.
                    let is_tag = path == TAGS;
                    if !is_tag && self.is_live(name) {
                        self.live_count += 1;
                        self.live_names.insert(name.clone());
                        continue;
                    }
                    let is_top = !path.contains('.');
                    let path = format!("{path}.{name}");
                    // Deeper down, they can be those of something else.
                    let is_same = || self.tags.is_some() && self.tags == old.zip(new);
                    if self.tags.is_some()
                        && TAG_FIELDS.contains(&lower.as_str())
                        && (is_top || is_same())
                    {
                        self.rest_of_tags(&path, old, new);
                        continue;
                    }
                    self.compare(&path, old, new);
                }
            }
            (Value::Array(old), Value::Array(new)) => self.lists(path, old, new),
            // XML does not say that one item is a list, and an empty list is an empty text.
            (old, Value::Array(new)) if is_list_of(old, new) => self.lists(path, items(old), new),
            (Value::Array(old), new) if is_list_of(new, old) => self.lists(path, old, items(new)),
            (old, new) => self.add(path, Some(old), Some(new)),
        }
    }

    pub(super) fn compare(&mut self, path: &str, old: Option<&Value>, new: Option<&Value>) {
        match (old, new) {
            (Some(old), Some(new)) => self.walk(path, old, new),
            (None, Some(new)) => self.one_side(path, new, true),
            (Some(old), None) => self.one_side(path, old, false),
            (None, None) => {}
        }
    }

    /// A setting that only one side has. Each item of a list in it gets a line, because one line for
    /// all would be cut after the first ones.
    fn one_side(&mut self, path: &str, value: &Value, is_new: bool) {
        let sides = |value| {
            if is_new {
                (None, Some(value))
            } else {
                (Some(value), None)
            }
        };
        match value {
            // An empty list is a change too.
            Value::Array(items) if items.len() < 2 => {
                let (old, new) = sides(value);
                self.add(path, old, new);
            }
            Value::Array(items) if is_new => self.lists(path, &[], items),
            Value::Array(items) => self.lists(path, items, &[]),
            Value::Object(fields)
                if self.tags.is_some() && !path.contains('.') && has_tags(fields) =>
            {
                let mut fields = fields.clone();
                fields.retain(|name, _| !is_one_of(name, TAG_FIELDS));
                if !fields.is_empty() {
                    self.one_side(path, &Value::Object(fields), is_new);
                }
            }
            Value::Object(fields) if has_list(value) => {
                let mut rest = fields.clone();
                rest.retain(|_, value| !has_list(value));
                if !rest.is_empty() {
                    let rest = Value::Object(rest);
                    let (old, new) = sides(&rest);
                    self.add(path, old, new);
                }
                for (name, value) in fields.iter().filter(|(_, value)| has_list(value)) {
                    self.one_side(&format!("{path}.{name}"), value, is_new);
                }
            }
            _ => {
                let (old, new) = sides(value);
                self.add(path, old, new);
            }
        }
    }

    fn lists(&mut self, path: &str, before: &[Value], after: &[Value]) {
        let key = identity(before, after);
        let name = path.rsplit('.').next().unwrap_or(path).to_lowercase();
        if self.ordered.contains(&name) && self.is_moved(before, after, key.as_deref()) {
            let list = |all: &[Value]| Value::Array(all.to_vec());
            self.add(path, Some(&list(before)), Some(&list(after)));
        }
        let (_, old, new) = self.same(before.iter().collect(), after.iter().collect(), false);
        // Only what changes by itself is different in these, so this only counts it.
        let (same, mut old, mut new) = self.same(old, new, true);
        for (old, new) in same {
            self.walk(&format!("{path}[]"), old, new);
        }
        let is_one = before.len() == 1 && after.len() == 1;
        let key = key.filter(|_| !is_one);
        let common = if is_one {
            HashMap::new()
        } else {
            common_fields(before.iter().chain(after))
        };
        if let ([old], [new], None) = (&old[..], &new[..], &key) {
            self.walk(&format!("{path}[{}]", kept(old, new, &common)), old, new);
            return;
        }
        let id = |item: &Value| -> String {
            let id = key.as_ref().and_then(|key| item.get(key)?.as_str());
            id.unwrap_or_default().to_owned()
        };
        if key.is_some() {
            let mut others: BTreeMap<String, &Value> =
                new.into_iter().map(|item| (id(item), item)).collect();
            old.retain(|item| match others.remove(&id(item)) {
                Some(new) => {
                    self.walk(&format!("{path}[{}]", id(item)), item, new);
                    false
                }
                None => true,
            });
            new = others.into_values().collect();
        }
        // Two long items can look the same up to where `diff` cuts them. Those that start the same
        // are also better compared than shown one after the other.
        let start = |item: &Value| value(&cut(&plain(item), SHOWN));
        let looks = |item: &Value| value(&cut(&alone(item), SHOWN));
        // Its ID can be what changed.
        if let ([old], [new]) = (&old[..], &new[..])
            && are_mostly_the_same(old, new)
        {
            let name = match id(old) {
                name if name.is_empty() => kept(old, new, &common),
                name => name,
            };
            self.walk(&format!("{path}[{name}]"), old, new);
            return;
        }
        // The first one that is left of those that look the same.
        let mut by_look: [HashMap<String, VecDeque<usize>>; 2] = Default::default();
        for (at, item) in new.iter().enumerate() {
            for (all, look) in by_look.iter_mut().zip([start(item), looks(item)]) {
                all.entry(look).or_default().push_back(at);
            }
        }
        let mut new: Vec<Option<&Value>> = new.into_iter().map(Some).collect();
        for item in old {
            let mut found = None;
            for (all, look) in by_look.iter_mut().zip([start(item), looks(item)]) {
                let Some(places) = all.get_mut(&look) else {
                    continue;
                };
                while let Some(at) = places.front()
                    && new.get(*at).is_none_or(Option::is_none)
                {
                    places.pop_front();
                }
                found = [found, places.front().copied()].into_iter().flatten().min();
            }
            match found.and_then(|at| new.get_mut(at)?.take()) {
                Some(new) => {
                    let name = match id(item) {
                        name if name.is_empty() => kept(item, new, &common),
                        name => name,
                    };
                    self.walk(&format!("{path}[{name}]"), item, new);
                }
                None => self.add(&format!("{path}[{}]", id(item)), Some(item), None),
            }
        }
        for item in new.into_iter().flatten() {
            self.add(&format!("{path}[{}]", id(item)), None, Some(item));
        }
    }

    /// What tags have besides a name and a value, such as `PropagateAtLaunch`.
    fn rest_of_tags(&mut self, path: &str, before: Option<&Value>, after: Option<&Value>) {
        let rest = |tags: Option<&Value>| -> BTreeMap<String, Value> {
            let tags = tags.and_then(Value::as_array).into_iter().flatten();
            let rest = tags.filter_map(|tag| {
                let mut tag = tag.as_object()?.clone();
                let mut keys = tag
                    .iter()
                    .filter(|(field, _)| is_one_of(field, ["key", "tagkey"]));
                let name = keys.next()?.1.as_str()?.to_owned();
                tag.retain(|field, _| !is_one_of(field, ["value", "tagvalue"]));
                Some((name, Value::Object(tag)))
            });
            rest.collect()
        };
        let mut new = rest(after);
        for (name, old) in rest(before) {
            if let Some(new) = new.remove(&name) {
                self.walk(&format!("{path}[{name}]"), &old, &new);
            }
        }
    }

    /// The pairs that are the same, then what only `before` has and what only `after` has.
    fn same<'a>(
        &self,
        before: Vec<&'a Value>,
        after: Vec<&'a Value>,
        without_live: bool,
    ) -> (Vec<(&'a Value, &'a Value)>, Vec<&'a Value>, Vec<&'a Value>) {
        let mut places: HashMap<String, Vec<usize>> = HashMap::new();
        for (at, item) in after.iter().enumerate().rev() {
            places
                .entry(self.sorted(item, "", without_live))
                .or_default()
                .push(at);
        }
        let mut new: Vec<Option<&Value>> = after.into_iter().map(Some).collect();
        let (mut same, mut old) = (Vec::new(), Vec::new());
        for item in before {
            let at = places
                .get_mut(&self.sorted(item, "", without_live))
                .and_then(Vec::pop);
            match at.and_then(|at| new.get_mut(at)?.take()) {
                Some(new) => same.push((item, new)),
                None => old.push(item),
            }
        }
        (same, old, new.into_iter().flatten().collect())
    }

    /// As text, with the lists inside in one fixed order, unless their order means something.
    fn sorted(&self, value: &Value, name: &str, without_live: bool) -> String {
        match value {
            Value::Array(items) => {
                let mut items: Vec<String> = items
                    .iter()
                    .map(|item| self.sorted(item, "", without_live))
                    .collect();
                if !self.ordered.contains(&name.to_lowercase()) {
                    items.sort_unstable();
                }
                format!("[{}]", items.join(","))
            }
            Value::Object(fields) => {
                let field = |(name, value): (&String, &Value)| {
                    format!("{name:?}:{}", self.sorted(value, name, without_live))
                };
                let is_shown =
                    |(name, _): &(&String, &Value)| !(without_live && self.is_live(name));
                let fields: Vec<String> = fields.iter().filter(is_shown).map(field).collect();
                format!("{{{}}}", fields.join(","))
            }
            other => other.to_string(),
        }
    }

    /// Whether the items that both lists have are in another order.
    fn is_moved(&self, before: &[Value], after: &[Value], key: Option<&str>) -> bool {
        let names = |all: &[Value]| -> Vec<String> {
            let name = |item: &Value| match key {
                Some(key) => item[key].to_string(),
                None => self.sorted(item, "", true),
            };
            all.iter().map(name).collect()
        };
        let common = |all: Vec<String>, other: &[String]| -> Vec<String> {
            let other: HashSet<&String> = other.iter().collect();
            all.into_iter()
                .filter(|name| other.contains(name))
                .collect()
        };
        let (old, new) = (names(before), names(after));
        common(old.clone(), &new) != common(new, &old)
    }
}

fn has_tags(fields: &serde_json::Map<String, Value>) -> bool {
    fields.keys().any(|name| is_one_of(name, TAG_FIELDS))
}

fn is_one_of<const N: usize>(field: &str, names: [&str; N]) -> bool {
    names.iter().any(|name| field.eq_ignore_ascii_case(name))
}
