//! What is a secret in some JSON because of the name it has.

use serde_json::{Map, Value};

use super::tags::names_kms_key;
use super::{HIDDEN, Hider};

/// Conditions of AWS with a name that only looks like the one of a secret.
const PUBLIC_CONDITIONS: &[&str] = &[
    "autoscaling:MetadataHttpTokens",
    "ec2:MetadataHttpTokens",
    "iam:RegisterSecurityKey",
    "rds:ManageMasterUserPassword",
];

/// The types of steps in a state machine.
const STEP_TYPES: &[&str] = &[
    "Task", "Pass", "Choice", "Wait", "Succeed", "Fail", "Parallel", "Map",
];

/// The name of a secret in JSON that users write themselves.
pub(super) const SECRET_KEY: &str = concat!(
    "(?i)(?:",
    word!(),
    "|",
    short!(),
    r"|masterauth|authorization|cookie|basic-?auth\.users)$"
);

/// Fields with JSON that users write themselves, outside of policies. AWS's own fields can have
/// names like `HttpTokens`, so [`SECRET_KEY`] is only for these and for JSON inside a text.
const FREE_FIELDS: &[&str] = &[
    "driveropts",
    "eventpattern",
    "filterpolicy",
    "options",
    "providerdetails",
    "requestparameters",
    "responseparameters",
];

/// How a name and a value can be written apart.
const PAIRS: &[(&str, &str)] = &[
    ("Key", "Value"),
    ("key", "value"),
    ("TagKey", "TagValue"),
    ("Name", "Value"),
    ("name", "value"),
    ("ParameterKey", "ParameterValue"),
    ("key", "val"),
    ("name", "val"),
    ("k", "v"),
    ("field", "value"),
    ("header", "value"),
];

/// Names of keys, see [`any_key`]. A name of a tag can have a space in it.
pub(super) const KEY_NAME: &str = concat!(
    r"(?i)(?:[a-z0-9][ _.:/-]+keys?|(?-i:[a-z0-9]Key))",
    key_end!(),
    "$"
);
pub(super) const PUBLIC_KEY_NAME: &str = concat!("(?i)", public_key!(), "$");

/// A tag whose name matches this has its whole value hidden.
pub(super) const SECRET_NAME: &str = concat!(
    "(?i)",
    word!(),
    r"|basic-?auth\.users|",
    short!(),
    "(?:[^a-z]|$)"
);

/// Fields that hold tags, in any answer and at any depth.
const TAG_FIELDS: &[&str] = &["tags", "tag", "tagset", "taglist", "labels", "dockerlabels"];

/// Fields that hold nothing but a secret, in any answer and at any depth.
const SECRET_FIELDS: &[&str] = &[
    "authtoken",
    "clientsecret",
    "masteruserpassword",
    "password",
    "presharedkey",
    "privatekey",
    "secretaccesskey",
    "secretstring",
    "sharedsecret",
];

/// Conditions in a policy whose value is often a secret: a header that only a CDN should know, or
/// the address of a subscriber.
const SECRET_CONDITIONS: &[&str] = &["aws:referer", "aws:useragent", "sns:endpoint"];

/// Characters of a value that are looked at together with its name.
const MAX_VALUE: usize = 300;

/// Who chose the names in a piece of JSON.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Names {
    /// AWS, as in its answers.
    Aws,
    /// The user.
    User,
    /// The user, for the steps of a state machine. A step can be called `GetToken`.
    Steps,
}

impl Hider {
    pub(super) fn hide_by_name(&self, value: &mut Value, names: Names) {
        match value {
            Value::Array(list) => {
                // Headers can be a list of lists, each with a name and a value.
                if list.iter().all(|item| two_texts(item).is_some()) {
                    for item in &mut *list {
                        let is_secret = two_texts(item).is_some_and(|(name, value)| {
                            let is_secret =
                                self.is_secret_name(name) || self.is_secret_key(name, value);
                            is_secret && !self.is_known(name, &value.into())
                        });
                        if is_secret && let Some(value) = item.get_mut(1) {
                            hide_inside(value);
                        }
                    }
                }
                for item in list {
                    self.hide_by_name(item, names);
                }
            }
            Value::Object(map) => {
                let is_statement = map.contains_key("Effect");
                for (name, value) in PAIRS {
                    let name = map.get(*name).and_then(Value::as_str);
                    let is_secret = name
                        .zip(map.get(*value))
                        .is_some_and(|(name, value)| self.is_secret_in(name, value));
                    if is_secret && let Some(value) = map.get_mut(*value) {
                        hide_inside(value);
                    }
                }
                hide_known_forms(map);
                for (name, item) in map {
                    let lower = name.to_lowercase();
                    let kind = item.get("Type").and_then(Value::as_str);
                    let known = match names {
                        Names::Aws => true,
                        Names::User => false,
                        Names::Steps => kind.is_some_and(|kind| STEP_TYPES.contains(&kind)),
                    };
                    if SECRET_FIELDS.contains(&lower.as_str()) {
                        hide_inside(item);
                    } else if !known && !PUBLIC_CONDITIONS.contains(&name.as_str()) {
                        self.hide_with_name(name, item);
                    }
                    if SECRET_CONDITIONS.contains(&lower.as_str()) {
                        *item = HIDDEN.into();
                    }
                    if TAG_FIELDS.contains(&lower.as_str()) {
                        if let Value::Array(tags) = item {
                            for tag in tags {
                                self.hide_named_tags(tag);
                            }
                        } else {
                            self.hide_named_tags(item);
                        }
                    }
                    let below = match names {
                        Names::User if name == "States" => Names::Steps,
                        // The user chooses the part after `aws:RequestTag/`.
                        Names::Aws if is_statement && name == "Condition" => Names::User,
                        Names::Aws if !FREE_FIELDS.contains(&lower.as_str()) => Names::Aws,
                        _ => Names::User,
                    };
                    self.hide_by_name(item, below);
                }
            }
            _ => {}
        }
    }

    /// Whether a name says that its value is a key, and not one that anyone may know.
    pub(super) fn is_key(&self, name: &str) -> bool {
        self.key_name.is_match(name) && !self.public_key_name.is_match(name)
    }

    pub(super) fn is_secret_name(&self, name: &str) -> bool {
        let name = self.other_word.replace_all(name, "x");
        self.secret_name.is_match(&name) || self.is_key(&name)
    }

    /// Whether a value is a secret because of its name, if the user chose both.
    pub(super) fn is_secret_in(&self, name: &str, value: &Value) -> bool {
        let text = value.as_str();
        text.is_some_and(|text| self.is_secret_in_text(name, text))
            || self.is_secret_name(name) && !self.is_known(name, value)
    }

    /// The same in JSON. A name in the middle of another one does not count there.
    pub(super) fn is_secret_key(&self, name: &str, value: &str) -> bool {
        self.secret_key.is_match(name) || self.is_key(name) || self.is_secret_in_text(name, value)
    }

    /// Whether the value is no secret, although it has the name of one.
    pub(super) fn is_known(&self, name: &str, value: &Value) -> bool {
        match value {
            Value::String(text) => self.plain.is_setting(name, text) || names_kms_key(name, text),
            Value::Number(number) => self.plain.is_setting(name, &number.to_string()),
            _ => false,
        }
    }

    /// Whether `name: value` in a text loses more than the two lose by themselves. So a name that
    /// counts in a text also counts where the two stand apart.
    pub(super) fn is_secret_in_text(&self, name: &str, value: &str) -> bool {
        // What comes later does not depend on the name.
        let value = match value.char_indices().nth(MAX_VALUE) {
            Some((end, _)) => &value[..end],
            None => value,
        };
        let name = format!("{name}: ");
        let left = |text: &str| {
            let clean = self.scan_patterns(text);
            clean.map_or(text.len(), |clean| clean.replace(HIDDEN, "").len())
        };
        let both = self.scan_patterns(&format!("{name}{value}"));
        both.is_some_and(|both| both.replace(HIDDEN, "").len() < left(&name) + left(value))
    }

    /// Hides a value in JSON if its name says that it is a secret.
    fn hide_with_name(&self, name: &str, value: &mut Value) {
        match value {
            Value::Array(list) => {
                for item in list {
                    self.hide_with_name(name, item);
                }
            }
            Value::Object(_) if self.secret_key.is_match(name) || self.is_key(name) => {
                hide_inside(value);
            }
            Value::String(text) if !self.is_secret_key(name, text) => {}
            Value::Number(_) if !self.is_secret_key(name, "") => {}
            Value::String(_) | Value::Number(_) if !self.is_known(name, value) => {
                hide_inside(value);
            }
            _ => {}
        }
    }
}

/// What is a secret because of another field, which says what all of it is.
fn hide_known_forms(map: &mut Map<String, Value>) {
    // A key as JSON (RFC 7517) says with `kty` what it is, and its secret parts have one or two
    // letters. In a secret of Kubernetes, the names can be any.
    let secrets: &[&str] = if map.contains_key("kty") {
        &["d", "p", "q", "dp", "dq", "qi", "k"]
    } else if map.get("kind").and_then(Value::as_str) == Some("Secret") {
        &["data", "stringData"]
    } else {
        &[]
    };
    for name in secrets {
        if let Some(part) = map.get_mut(*name) {
            hide_inside(part);
        }
    }
}

/// Hides everything below a name that says it is a secret. An ARN stays, because it only says
/// where the secret is.
fn hide_inside(value: &mut Value) {
    match value {
        Value::Array(list) => list.iter_mut().for_each(hide_inside),
        Value::Object(map) => map.values_mut().for_each(hide_inside),
        Value::String(text) if text.starts_with("arn:") => {}
        Value::String(_) | Value::Number(_) => *value = HIDDEN.into(),
        Value::Null | Value::Bool(_) => {}
    }
}

/// The two items of a list that has two texts.
fn two_texts(value: &Value) -> Option<(&str, &str)> {
    match value.as_array()?.as_slice() {
        [first, second] => Some((first.as_str()?, second.as_str()?)),
        _ => None,
    }
}
