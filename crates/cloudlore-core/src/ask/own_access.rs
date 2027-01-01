//! Whom a resource itself lets in, by its policy, grants, access list or public access settings.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::{AskError, Copy, Resource};
use crate::glob;

/// The settings that block public access to buckets.
const PUBLIC_BLOCKS: [&str; 4] = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
];

/// The instance profiles in the answers of IAM. Each has its role with the trust policy, which says who
/// may take on the role and nothing about the profile.
const PROFILES: [&str; 2] = ["ListInstanceProfiles", "InstanceProfileList"];

/// The answer about public access to one bucket, or to all of an account.
enum PublicBlock {
    NotRead,
    NotSet,
    /// The names of those that are on.
    Set(Vec<&'static str>),
}

impl PublicBlock {
    /// From the settings of a resource, if it is in the copy.
    fn of(config: Option<&Value>) -> Self {
        let answer = match config.and_then(|config| config.get("GetPublicAccessBlock")) {
            // A text is there if the call did not work, see `Copy::config`.
            None | Some(Value::String(_)) => return Self::NotRead,
            Some(answer) if answer.is_object() => answer,
            Some(_) => return Self::NotSet,
        };
        let is_on = |name: &&str| {
            let value = answer.get(name);
            value.is_some_and(|value| *value == Value::Bool(true) || *value == "true")
        };
        Self::Set(PUBLIC_BLOCKS.into_iter().filter(is_on).collect())
    }

    fn has(&self, name: &str) -> bool {
        matches!(self, Self::Set(on) if on.contains(&name))
    }

    fn text(&self) -> String {
        match self {
            Self::NotRead => "not read".to_owned(),
            Self::NotSet => "not set".to_owned(),
            Self::Set(on) => match on.len() {
                0 => "all off".to_owned(),
                4 => "all on".to_owned(),
                _ => format!("only {} on", on.join(" and ")),
            },
        }
    }
}

impl Copy {
    /// Whether a bucket or its account blocks what a policy or an access list gives to everyone.
    pub(super) fn public_block(
        &self,
        bucket: &Resource,
        config: &Value,
    ) -> Result<String, AskError> {
        let of_account = "service = 's3control' AND type = 'public-access-block'
            AND account = (SELECT account FROM resources WHERE id = ?1)";
        let of_account = self.resources(of_account, &bucket.id)?;
        let account = match of_account.first() {
            Some(one) => self.config(one)?.1,
            None => Value::Null,
        };
        let is_read = !of_account.is_empty();
        let all = [
            PublicBlock::of(is_read.then_some(&account)),
            PublicBlock::of(Some(config)),
        ];
        let [account, own] = &all;
        let has = |name: &str| all.iter().any(|block| block.has(name));
        let text = format!(
            "Block Public Access: of the account {}, of the bucket {}. ",
            account.text(),
            own.text()
        );
        let mut effects = Vec::new();
        if has("RestrictPublicBuckets") {
            effects.push("a public policy only works inside this account and for AWS services");
        }
        if has("IgnorePublicAcls") {
            effects.push("public access lists do not work");
        }
        let effect = match effects.as_slice() {
            [] if all
                .iter()
                .any(|block| matches!(block, PublicBlock::NotRead)) =>
            {
                "So a public policy or access list may not work.".to_owned()
            }
            [] => "So it does not stop a public policy or access list.".to_owned(),
            effects => format!("So {}.", effects.join(", and ")),
        };
        Ok(text + &effect + "\n")
    }

    /// Whom each resource lets use it itself, by ID, if that is anyone but its own account.
    pub(super) fn shared(&self) -> rusqlite::Result<HashMap<String, BTreeSet<String>>> {
        let account = self.meta("account")?.unwrap_or_default();
        // The rest has nothing that `own_access` could find.
        let mut query = self.db.prepare(
            "SELECT id, service || '/' || type, config FROM resources
             -- The policy of an endpoint limits what goes through it, and shares nothing.
             WHERE service || '/' || type != 'ec2/vpc-endpoint'
             AND (instr(config, 'Principal') OR instr(config, 'AccessControlList'))",
        )?;
        let mut rows = query.query([])?;
        let mut all = HashMap::new();
        while let Some(row) = rows.next()? {
            let kind: String = row.get(1)?;
            let config = serde_json::from_str(&row.get::<_, String>(2)?).unwrap_or(Value::Null);
            let mut own = Vec::new();
            own_access(&config, &mut String::new(), &mut own);
            let who = shared_with(&own, &account, kind == "iam/role");
            if !who.is_empty() {
                all.insert(row.get(0)?, who);
            }
        }
        Ok(all)
    }
}

/// What inside `config` says who may use the resource: policies with a principal, the grants of a
/// key and the access list of a bucket.
pub(super) fn own_access(config: &Value, path: &mut String, found: &mut Vec<(String, Value)>) {
    match config {
        Value::Object(map) => {
            if let Some(statements) = map.get("Statement") {
                // One statement can stand without a list.
                let list = match statements {
                    Value::Array(list) => list.as_slice(),
                    one => std::slice::from_ref(one),
                };
                let is_about_who = |statement: &Value| {
                    statement.get("Principal").is_some() || statement.get("NotPrincipal").is_some()
                };
                if list.iter().any(is_about_who) {
                    found.push((path.clone(), Value::Array(list.to_vec())));
                }
                return;
            }
            if let Some(Value::Array(grants)) = map.get("Grants")
                && !grants.is_empty()
            {
                found.push((format!("{path}.Grants"), Value::Array(grants.clone())));
            }
            if let Some(Value::Array(list)) = map.get("AccessControlList") {
                // Every bucket has an entry for its owner.
                let owner = map.get("Owner").and_then(|owner| owner.get("ID"));
                let is_other =
                    |grant: &&Value| owner.is_none() || grant.pointer("/Grantee/ID") != owner;
                let others: Vec<Value> = list.iter().filter(is_other).cloned().collect();
                if !others.is_empty() {
                    found.push((format!("{path}.AccessControlList"), others.into()));
                }
            }
            let is_profile = PROFILES.iter().any(|one| path.ends_with(one));
            for (name, inner) in map {
                if is_profile && name == "Roles" {
                    continue;
                }
                let length = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(name);
                own_access(inner, path, found);
                path.truncate(length);
            }
        }
        Value::Array(list) => {
            for inner in list {
                own_access(inner, path, found);
            }
        }
        _ => {}
    }
}

/// The statements in the policy of a whole that also let someone use this part of it: start a rule of
/// an event bus or change it, or call a stage of an API. Nothing if there are none. `takes_events` is
/// for a rule that events start.
pub(super) fn about_part(access: Value, part: &Resource, takes_events: bool) -> Option<Value> {
    let action: &[u8] = match part.kind.as_str() {
        "rule" => b"events:putevents",
        "stage" => b"execute-api:invoke",
        _ => return None,
    };
    let texts = |value: &Value| -> Vec<String> {
        let one = |value: &Value| value.as_str().map(str::to_lowercase);
        match value {
            Value::Array(all) => all.iter().filter_map(one).collect(),
            other => one(other).into_iter().collect(),
        }
    };
    let has_action = |value: &Value| {
        let all = texts(value);
        all.iter().any(|name| glob(name.as_bytes(), action))
    };
    // `arn:aws:execute-api:region:account:api/stage/GET/path`, or `execute-api:/stage/GET/path`. A
    // wildcard crosses slashes, so after one everything can come.
    let is_on_stage = |arn: &String| {
        let path = arn.rsplit_once("execute-api:").map(|(_, rest)| rest);
        let stage = path.and_then(|path| path.split('/').nth(1));
        let start = path.and_then(|path| path.split('/').next()).unwrap_or("*");
        let name = part.name.to_lowercase();
        start.contains('*')
            || stage.is_none_or(|stage| {
                let stage = stage.find('*').map_or(stage, |end| &stage[..=end]);
                glob(stage.as_bytes(), name.as_bytes())
            })
    };
    let fits = |statement: &Value| {
        let is_action = match (statement.get("Action"), statement.get("NotAction")) {
            (Some(actions), _) => has_action(actions),
            (None, Some(but)) => !has_action(but),
            (None, None) => true,
        };
        let arns = statement.get("Resource").map(texts).unwrap_or_default();
        if part.kind == "stage" {
            return is_action && (arns.is_empty() || arns.iter().any(is_on_stage));
        }
        // The right to change or delete a rule names the rule.
        let own = part.arn.as_deref().unwrap_or(&part.id).to_lowercase();
        let is_on_rule = statement.get("NotResource").is_some()
            || arns.iter().any(|arn| glob(arn.as_bytes(), own.as_bytes()));
        is_action && takes_events || is_on_rule
    };
    let Value::Array(all) = access else {
        return None;
    };
    let kept: Vec<Value> = all.into_iter().filter(fits).collect();
    (!kept.is_empty()).then(|| kept.into())
}

/// Whom the settings in `access` let use a resource, apart from its own account. That one still needs
/// a policy, and those are looked at elsewhere. Only `*` lets all of an account in without one.
fn shared_with(access: &[(String, Value)], account: &str, is_role: bool) -> BTreeSet<String> {
    let mut who = BTreeSet::new();
    let entries = access.iter().filter_map(|(_, access)| access.as_array());
    let is_own = |name: &str| {
        let parts: Vec<&str> = name.split(':').collect();
        name == account || matches!(parts[..], ["arn", _, "iam", _, of, "root"] if of == account)
    };
    for entry in entries.flatten() {
        let text = |path: &str| entry.pointer(path).and_then(Value::as_str);
        if entry.get("Effect").is_none() {
            // A grant of a key, or an entry of an access list
            let names = ["/GranteePrincipal", "/Grantee/URI", "/Grantee/ID"];
            let name = names.into_iter().find_map(text);
            let name = name.unwrap_or("someone");
            who.extend((!is_own(name)).then(|| name.to_owned()));
            continue;
        }
        if text("/Effect") != Some("Allow") {
            continue;
        }
        let mut add = |name: &str, kind: &str| {
            // Every role for a service names it. What has the role has a link to it.
            let is_service = is_role && kind == "Service";
            if name == "*" && is_only_for(entry, account, &CALLER_KEYS) {
                who.insert("anyone in this account".to_owned());
            } else if name == "*" && !is_only_for(entry, account, &SOURCE_KEYS) {
                let condition = entry.get("Condition").and_then(Value::as_object);
                let has_condition = condition.is_some_and(|keys| !keys.is_empty());
                let note = if has_condition {
                    " (with a condition)"
                } else {
                    ""
                };
                who.insert(format!("anyone{note}"));
            } else if name != "*" && !is_own(name) && !is_service {
                who.insert(name.to_owned());
            }
        };
        match entry.get("Principal") {
            Some(Value::String(name)) => add(name, ""),
            Some(Value::Object(kinds)) => {
                for (kind, names) in kinds {
                    match names {
                        Value::Array(names) => {
                            let names = names.iter().filter_map(Value::as_str);
                            names.for_each(|name| add(name, kind));
                        }
                        name => add(name.as_str().unwrap_or("someone"), kind),
                    }
                }
            }
            // `NotPrincipal`
            _ => add("*", ""),
        }
    }
    who
}

/// The account of who asks.
const CALLER_KEYS: [&str; 2] = ["aws:principalaccount", "kms:calleraccount"];
/// The account of the resource that an AWS service asks for. Every topic starts with such a policy.
const SOURCE_KEYS: [&str; 2] = ["aws:sourceaccount", "aws:sourceowner"];

/// Whether a statement for everyone has a condition on one of `names` that only fits this account.
fn is_only_for(statement: &Value, account: &str, names: &[&str]) -> bool {
    let Some(Value::Object(conditions)) = statement.get("Condition") else {
        return false;
    };
    let is_ours = |value: &Value| match value {
        Value::Array(all) => !all.is_empty() && all.iter().all(|one| one == account),
        one => one == account,
    };
    // With `IfExists` it also fits if nobody knows the account.
    conditions
        .iter()
        .filter(|(operator, _)| {
            ["StringEquals", "StringLike", "StringEqualsIgnoreCase"].contains(&operator.as_str())
        })
        .filter_map(|(_, keys)| keys.as_object())
        .flatten()
        .any(|(key, value)| names.contains(&key.to_lowercase().as_str()) && is_ours(value))
}
