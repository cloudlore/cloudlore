//! Compares what the login may do with the read-only policy that cloudlore ships.
//!
//! It knows the policies of the role or user itself, and which roles trust it by name. Anything
//! there that it cannot read or does not understand counts as "more". It does not know policies
//! of other resources, such as a bucket or a key, which can also give the login rights.

use cloudlore_core::values_at;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::rules::{ALLOW, DENY};

/// What the login may do, compared with the read-only policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// Nothing more than the policy allows
    ReadOnly,
    /// More than the policy allows. The text says what kind of thing, and can name an action of
    /// AWS. It has no other names, because those come from the account.
    More(String),
    /// Cannot be told
    Unknown(&'static str),
}

/// What `GetAccountAuthorizationDetails` says, one list for each type.
#[derive(Default)]
pub(crate) struct Details<'a> {
    pub(crate) users: Vec<&'a Value>,
    pub(crate) groups: Vec<&'a Value>,
    pub(crate) roles: Vec<&'a Value>,
    pub(crate) policies: Vec<&'a Value>,
}

impl<'a> Details<'a> {
    pub(crate) fn of(answer: &'a Value) -> Self {
        Self {
            users: values_at(answer, "UserDetailList"),
            groups: values_at(answer, "GroupDetailList"),
            roles: values_at(answer, "RoleDetailList"),
            policies: values_at(answer, "Policies"),
        }
    }

    /// Every policy document of the login with this ARN, or why they are not known.
    fn documents(&self, login: &str) -> Result<Vec<&'a Value>, &'static str> {
        const NOT_FOUND: &str = "its own policies could not be found";
        // IAM leaves out the inline policies of a user who has none. Its own example shows that. It
        // writes all other lists, also the empty ones.
        const ROLE: &[&str] = &["RolePolicyList", "AttachedManagedPolicies"];
        const USER: &[&str] = &["GroupList", "AttachedManagedPolicies"];
        const GROUP: &[&str] = &["GroupPolicyList", "AttachedManagedPolicies"];
        let mut found = Vec::new();
        let name = login.splitn(6, ':').nth(5).unwrap_or_default();
        if let Some(name) = name.strip_prefix("assumed-role/") {
            let name = name.split('/').next().unwrap_or_default();
            let role = one(&self.roles, "RoleName", name).ok_or(NOT_FOUND)?;
            has_all(role, ROLE)?;
            self.add(role, "RolePolicyList", &mut found)?;
        } else if name.starts_with("user/") {
            let user = one(&self.users, "Arn", login).ok_or(NOT_FOUND)?;
            has_all(user, USER)?;
            self.add(user, "UserPolicyList", &mut found)?;
            for group in texts(user, "GroupList") {
                let group = one(&self.groups, "GroupName", group).ok_or(NOT_FOUND)?;
                has_all(group, GROUP)?;
                self.add(group, "GroupPolicyList", &mut found)?;
            }
        } else {
            return Err("it is not a role or a user");
        }
        Ok(found)
    }

    fn add(
        &self,
        owner: &'a Value,
        inline: &str,
        found: &mut Vec<&'a Value>,
    ) -> Result<(), &'static str> {
        const UNREADABLE: &str = "one of its policies could not be read";
        for policy in items(owner, inline) {
            found.push(policy.get("PolicyDocument").ok_or(UNREADABLE)?);
        }
        for attached in items(owner, "AttachedManagedPolicies") {
            let arn = attached.get("PolicyArn").and_then(Value::as_str);
            let policy = arn.and_then(|arn| one(&self.policies, "Arn", arn));
            let versions = policy.map(|policy| items(policy, "PolicyVersionList"));
            let current = versions
                .unwrap_or_default()
                .into_iter()
                .find(|version| is_true(version.get("IsDefaultVersion")));
            found.push(
                current
                    .and_then(|version| version.get("Document"))
                    .ok_or(UNREADABLE)?,
            );
        }
        Ok(())
    }
}

/// A list that is not there is not an empty one. It may hold anything.
fn has_all(owner: &Value, lists: &[&str]) -> Result<(), &'static str> {
    let is_missing = |list: &&str| owner.get(list).is_none_or(Value::is_null);
    if lists.iter().any(is_missing) {
        return Err("the answer does not say which policies it has");
    }
    Ok(())
}

fn one<'a>(all: &[&'a Value], field: &str, wanted: &str) -> Option<&'a Value> {
    all.iter()
        .find(|item| item.get(field).and_then(Value::as_str) == Some(wanted))
        .copied()
}

/// XML writes an empty list as an empty text.
fn items<'a>(value: &'a Value, field: &str) -> Vec<&'a Value> {
    let mut items = values_at(value, field);
    items.retain(|item| item.as_str() != Some(""));
    items
}

fn texts<'a>(value: &'a Value, field: &str) -> Vec<&'a str> {
    let items = values_at(value, field).into_iter();
    items
        .filter_map(Value::as_str)
        .filter(|text| !text.is_empty())
        .collect()
}

fn is_true(value: Option<&Value>) -> bool {
    value.is_some_and(|value| *value == true || *value == "true")
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Policy {
    statement: Vec<Rule>,
}

/// A statement of our own policy.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Rule {
    effect: String,
    action: Vec<String>,
    resource: Resources,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Resources {
    One(String),
    Many(Vec<String>),
}

impl Resources {
    fn all(&self) -> &[String] {
        match self {
            Self::One(one) => std::slice::from_ref(one),
            Self::Many(many) => many,
        }
    }
}

/// AWS allows it to every login, also without a policy, and cloudlore uses it. In small letters.
const FOR_EVERYONE: &str = "sts:getcalleridentity";

pub(crate) fn judge(login: &str, details: &Details<'_>) -> Access {
    if login.ends_with(":root") {
        return more("it is the root user, who can do anything");
    }
    let (Ok(mut ours), Ok(deny)) = (
        serde_json::from_str::<Policy>(ALLOW),
        serde_json::from_str::<Policy>(DENY),
    ) else {
        return Access::Unknown("the built-in policy is broken");
    };
    ours.statement.extend(deny.statement);
    let documents = match details.documents(login) {
        Ok(documents) => documents,
        Err(why) => return Access::Unknown(why),
    };
    let mut allows = Vec::new();
    let mut denies = Vec::new();
    for document in documents {
        let statements = items(document, "Statement");
        // Also a document that is still text, because it could not be read.
        if statements.is_empty() {
            return Access::Unknown("one of its policies could not be read");
        }
        for statement in statements {
            let Value::Object(statement) = statement else {
                return Access::Unknown("one of its policies could not be read");
            };
            match statement.get("Effect").and_then(Value::as_str) {
                Some("Allow") => allows.push(statement),
                Some("Deny") => denies.push(statement),
                _ => return Access::Unknown("one of its policies could not be read"),
            }
        }
    }
    let mut allowed = Vec::new();
    for statement in allows {
        let actions = patterns(statement, "Action");
        let resources = patterns(statement, "Resource");
        // `NotAction` and `NotResource` allow everything else.
        if actions.is_empty() || resources.is_empty() {
            return more("it has a policy that allows everything except a few things");
        }
        for action in actions {
            let known = ours
                .statement
                .iter()
                .any(|rule| rule.effect == "Allow" && includes(rule, &action, &resources));
            if !known && action != FOR_EVERYONE {
                return Access::More(match shown(statement, &action) {
                    Some(name) => format!(
                        "it may use {name}, which the read-only policy does not allow, or not on \
                         so many resources"
                    ),
                    None => "it can do things that the read-only policy does not allow".to_owned(),
                });
            }
            allowed.push(action);
        }
    }
    // Nobody knows whom such a role trusts. Every account has roles, if only those of AWS.
    let trust = "AssumeRolePolicyDocument";
    let others = details.roles.iter().filter(|role| !is_own(role, login));
    if details.roles.is_empty() || others.clone().any(|role| has_all(role, &[trust]).is_err()) {
        return Access::Unknown("the answer does not say whom each role trusts");
    }
    if details.roles.iter().any(|role| trusts(role, login)) {
        return more(
            "another role lets it take over that role's rights. Look for a role whose trust policy \
             names this login or everyone",
        );
    }
    let ours = ours.statement.iter().filter(|rule| rule.effect == "Deny");
    for (rule, name) in ours.flat_map(|rule| rule.action.iter().map(move |a| (rule, a))) {
        let action = name.to_lowercase();
        if !allowed.iter().any(|allowed| overlap(allowed, &action)) {
            continue;
        }
        let blocked = |resource: &String| {
            denies.iter().any(|statement| {
                !statement.contains_key("Condition")
                    && covered(&patterns(statement, "Action"), &action)
                    && covered(&patterns(statement, "Resource"), resource)
            })
        };
        if !rule.resource.all().iter().all(blocked) {
            return Access::More(format!(
                "it can read secrets or stored data, because none of its policies denies {name} in \
                 the way that policy/deny.json does"
            ));
        }
    }
    Access::ReadOnly
}

fn more(why: &str) -> Access {
    Access::More(why.to_owned())
}

/// The action as the statement writes it. Only if it looks like one of AWS's names, because a
/// policy can have any text there.
fn shown(statement: &Map<String, Value>, action: &str) -> Option<String> {
    let names = statement.get("Action").into_iter();
    let mut names = names.flat_map(|all| match all {
        Value::Array(list) => list.iter().collect(),
        one => vec![one],
    });
    let name =
        names.find_map(|name| name.as_str().filter(|name| name.to_lowercase() == *action))?;
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '*' | '?');
    (name.len() <= 100 && name.chars().all(is_plain)).then(|| name.to_owned())
}

/// The role that this login is a session of, as in
/// `arn:aws:sts::1:assumed-role/reader/someone`.
fn own_role(login: &str) -> Option<&str> {
    let name = login.splitn(6, ':').nth(5)?;
    name.strip_prefix("assumed-role/")?.split('/').next()
}

fn is_own(role: &Value, login: &str) -> bool {
    own_role(login).is_some_and(|own| role.get("RoleName").and_then(Value::as_str) == Some(own))
}

/// Whether the login can switch to this role without a policy of its own that allows it. Inside
/// an account, it is enough if the role's trust policy names the login.
fn trusts(role: &Value, login: &str) -> bool {
    let account = login.split(':').nth(4).unwrap_or_default();
    if is_own(role, login) {
        return false;
    }
    let own_role = own_role(login);
    let is_login = |principal: &str| {
        if principal == "*" || principal == login {
            return true;
        }
        let same_account = principal.split(':').nth(4) == Some(account);
        let kind_and_name = principal.splitn(6, ':').nth(5).unwrap_or_default();
        same_account
            && own_role.is_some_and(|own| match kind_and_name.split_once('/') {
                // A role can have a path, as in `role/team/reader`.
                Some(("role", name)) => name.rsplit('/').next() == Some(own),
                // Another session has the same rights, and whoever logs in chooses its name.
                Some(("assumed-role", name)) => name.split('/').next() == Some(own),
                _ => false,
            })
    };
    items(role, "AssumeRolePolicyDocument")
        .into_iter()
        .any(|document| {
            let statements = items(document, "Statement");
            // A document that could not be read may say anything.
            statements.is_empty()
                || statements.into_iter().any(|statement| {
                    let effect = statement.get("Effect").and_then(Value::as_str);
                    let principals = values_at(statement, "Principal")
                        .into_iter()
                        .chain(values_at(statement, "Principal.AWS"));
                    let mut named = principals.filter_map(Value::as_str);
                    effect != Some("Deny")
                        && (statement.get("NotPrincipal").is_some() || named.any(is_login))
                })
        })
}

/// One text or a list of them. IAM does not look at case in actions, so those become lower case.
fn patterns(statement: &Map<String, Value>, field: &str) -> Vec<String> {
    let texts = match statement.get(field) {
        Some(Value::String(text)) => vec![text.as_str()],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    texts
        .into_iter()
        .map(|text| match field {
            "Action" => text.to_lowercase(),
            _ => text.to_owned(),
        })
        .collect()
}

fn includes(rule: &Rule, action: &str, resources: &[String]) -> bool {
    let actions: Vec<String> = rule.action.iter().map(|text| text.to_lowercase()).collect();
    covered(&actions, action)
        && resources
            .iter()
            .all(|resource| covered(rule.resource.all(), resource))
}

/// Whether one of the patterns matches everything that `wanted` matches. Only `*` at the end is
/// understood. Others only count if both write them in the same way.
fn covered(patterns: &[String], wanted: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(start) => wanted.starts_with(start) && !start.contains('?'),
            None => pattern == wanted,
        })
}

/// Whether two patterns could match the same action. It only looks at what comes before the
/// first wildcard, so it can say yes too often.
fn overlap(a: &str, b: &str) -> bool {
    let start = |text: &str| text.split(['*', '?']).next().unwrap_or_default().to_owned();
    let (start_a, start_b) = (start(a), start(b));
    match (start_a.len() < a.len(), start_b.len() < b.len()) {
        (false, false) => a == b,
        (true, false) => b.starts_with(&start_a),
        (false, true) => a.starts_with(&start_b),
        (true, true) => start_a.starts_with(&start_b) || start_b.starts_with(&start_a),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROLE: &str = "arn:aws:sts::111122223333:assumed-role/reader/someone";
    const USER: &str = "arn:aws:iam::111122223333:user/team/ann";

    /// Our two policies as one.
    fn both(allow: &str, deny: &str) -> Value {
        let [mut all, deny] =
            [allow, deny].map(|text| serde_json::from_str::<Value>(text).unwrap());
        let more = deny["Statement"].as_array().unwrap().clone();
        all["Statement"].as_array_mut().unwrap().extend(more);
        all
    }

    fn ours() -> Value {
        both(ALLOW, DENY)
    }

    /// Access of a role with this policy, attached and as an inline one.
    fn role(document: &Value) -> Access {
        let attached = json!({
            "RoleDetailList": [
                {"RoleName": "other", "RolePolicyList": [{"PolicyDocument": {}}],
                 "AssumeRolePolicyDocument": trusts_lambda()},
                {"RoleName": "reader", "RolePolicyList": "",
                 "AttachedManagedPolicies": [{"PolicyArn": "arn:p"}]},
            ],
            "Policies": [{"Arn": "arn:p", "PolicyVersionList": [
                {"IsDefaultVersion": "false", "Document": allow("*")},
                {"IsDefaultVersion": "true", "Document": document},
            ]}],
        });
        let inline = json!({"RoleDetailList": [{
            "RoleName": "reader", "AttachedManagedPolicies": "",
            "RolePolicyList": [{"PolicyName": "x", "PolicyDocument": document}],
        }]});
        let access = judge(ROLE, &Details::of(&attached));
        assert_eq!(access, judge(ROLE, &Details::of(&inline)));
        access
    }

    fn trusts_lambda() -> Value {
        json!({"Statement": {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}}})
    }

    fn allow(action: &str) -> Value {
        json!({"Statement": {"Effect": "Allow", "Action": action, "Resource": "*"}})
    }

    fn is_more(access: &Access) -> bool {
        matches!(access, Access::More(_))
    }

    #[test]
    fn our_own_policy_is_read_only() {
        assert_eq!(role(&ours()), Access::ReadOnly);
        for action in [
            "sqs:ListQueues",
            "SQS:listqueues",
            "ec2:DescribeVpcs",
            // Every login may do this, and cloudlore does.
            "sts:GetCallerIdentity",
        ] {
            assert_eq!(role(&allow(action)), Access::ReadOnly, "{action}");
        }
        for action in ["sts:GetCallerIdentity*", "sts:Get*", "sts:AssumeRole"] {
            assert!(is_more(&role(&allow(action))), "{action}");
        }
    }

    /// Otherwise the user has to search the whole account for it.
    #[test]
    fn the_action_that_is_too_much_is_named() {
        let why = |policy: &Value| match role(policy) {
            Access::More(why) => why,
            other => panic!("{other:?}"),
        };
        for name in ["sqs:SendMessage", "ec2:D*", "*"] {
            let why = why(&allow(name));
            assert!(
                why.starts_with(&format!("it may use {name}, which")),
                "{why}"
            );
        }
        // Not a name of AWS, so it can be anything.
        let odd = why(&allow("sqs:canary key"));
        assert!(!odd.contains("canary"), "{odd}");
        let mut policy = ours();
        let statements = policy["Statement"].as_array_mut().unwrap();
        statements.retain(|statement| statement["Effect"] == "Allow");
        let why = why(&policy);
        assert!(why.contains("none of its policies denies "), "{why}");
    }

    #[test]
    fn anything_more_is_noticed() {
        for action in [
            "*",
            "sqs:*",
            "sqs:SendMessage",
            "ec2:D*",
            "ec2:Descri?e*",
            "ec2:RunInstances",
            "iam:PassRole",
        ] {
            assert!(is_more(&role(&allow(action))), "{action}");
            // Also next to our policy.
            let mut both = ours();
            let more = allow(action)["Statement"].take();
            both["Statement"].as_array_mut().unwrap().push(more);
            assert!(is_more(&role(&both)), "{action}");
        }
        for statement in [
            json!({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}),
            json!({"Effect": "Allow", "Action": "sqs:ListQueues", "NotResource": "x"}),
        ] {
            assert!(is_more(&role(&json!({ "Statement": [statement] }))));
        }
    }

    #[test]
    fn our_policy_without_a_deny_is_more() {
        let without = |change: &dyn Fn(&mut Value)| {
            let mut policy = ours();
            for statement in policy["Statement"].as_array_mut().unwrap() {
                if statement["Effect"] == "Deny" {
                    change(statement);
                }
            }
            role(&policy)
        };
        assert_eq!(without(&|_| {}), Access::ReadOnly);
        assert!(is_more(&without(&|s| s["Action"] = json!(["x:Y"]))));
        assert!(is_more(&without(&|s| s["Resource"] = json!("arn:x"))));
        assert!(is_more(&without(&|s| s["Condition"] = json!({}))));
        // These read the code of a function, and the variables of its old versions.
        assert!(is_more(&role(&allow("lambda:Get*"))));
        assert!(is_more(&role(&allow("lambda:ListVersionsByFunction"))));
        // A newer call that returns variables. The policy names every call, so it stays out.
        assert!(is_more(&role(&allow("lambda:GetWebFunctionRevision"))));
        let one = role(&allow("lambda:ListFunctions"));
        assert_eq!(one, Access::ReadOnly);
    }

    #[test]
    fn reading_every_part_of_api_gateway_is_more() {
        let read = |resource: &str| {
            let statement =
                json!({"Effect": "Allow", "Action": "apigateway:GET", "Resource": resource});
            role(&json!({"Statement": [statement, {
                "Effect": "Deny", "Action": "apigateway:GET", "Resource": [
                    "arn:aws:apigateway:*::/apikeys*",
                    "arn:aws:apigateway:*::/usageplans/*/keys*",
                    "arn:aws:apigateway:*::/restapis/*",
                    "arn:aws:apigateway:*::/apis/*",
                ],
            }]}))
        };
        assert!(is_more(&read("*")));
        assert!(is_more(&read("arn:aws:apigateway:*::/apikeys")));
        assert_eq!(read("arn:aws:apigateway:*::/restapis"), Access::ReadOnly);
    }

    /// One resource that our policy knows must not make up for another one in the same statement.
    #[test]
    fn every_resource_of_a_statement_has_to_be_one_of_ours() {
        let read = |resources: &[&str]| {
            let mut policy = ours();
            let statement =
                json!({"Effect": "Allow", "Action": "apigateway:GET", "Resource": resources});
            policy["Statement"].as_array_mut().unwrap().push(statement);
            role(&policy)
        };
        let (known, other) = (
            "arn:aws:apigateway:*::/restapis",
            "arn:aws:apigateway:*::/usageplans",
        );
        assert_eq!(read(&[known]), Access::ReadOnly);
        assert!(is_more(&read(&[other])));
        assert!(is_more(&read(&[known, other])) && is_more(&read(&[other, known])));
    }

    #[test]
    fn a_role_that_keeps_the_login_out_does_not_trust_it() {
        for principal in [json!("*"), json!({"AWS": USER})] {
            let deny =
                json!({"Effect": "Deny", "Principal": principal, "Action": "sts:AssumeRole"});
            let details = |statements: Value| {
                json!({
                    "RoleDetailList": [{"RoleName": "admin",
                        "AssumeRolePolicyDocument": {"Statement": statements}}],
                    "UserDetailList": [{"Arn": USER, "UserName": "ann", "GroupList": "",
                        "AttachedManagedPolicies": "", "UserPolicyList": [{"PolicyDocument": ours()}]}],
                })
            };
            let found = judge(USER, &Details::of(&details(json!([deny]))));
            assert_eq!(found, Access::ReadOnly);
            let mut allow = deny.clone();
            allow["Effect"] = json!("Allow");
            let found = judge(USER, &Details::of(&details(json!([deny, allow]))));
            assert!(is_more(&found));
        }
    }

    #[test]
    fn a_role_that_trusts_the_login_is_more() {
        let access = |login: &str, trust: Value| {
            let policies = json!([{"PolicyDocument": ours()}]);
            let details = json!({
                "RoleDetailList": [
                    {"RoleName": "reader", "RolePolicyList": policies,
                     "AttachedManagedPolicies": "", "AssumeRolePolicyDocument": {"Statement": {"Effect": "Allow",
                        "Principal": {"AWS": "*"}}}},
                    {"RoleName": "admin", "AssumeRolePolicyDocument": trust},
                ],
                "UserDetailList": [{"Arn": USER, "UserName": "ann", "UserPolicyList": policies,
                    "GroupList": "", "AttachedManagedPolicies": ""}],
            });
            judge(login, &Details::of(&details))
        };
        let trust =
            |principal: Value| json!({"Statement": [{"Effect": "Allow", "Principal": principal}]});
        let arn = |name: &str| format!("arn:aws:iam::111122223333:{name}");
        for principal in [
            json!("*"),
            json!({"AWS": "*"}),
            json!({"AWS": ["arn:aws:iam::1:root", arn("role/reader")]}),
            json!({"AWS": arn("role/team/reader")}),
            json!({"AWS": ROLE}),
            // Whoever may log in with this role chooses the name of the session.
            json!({"AWS": "arn:aws:sts::111122223333:assumed-role/reader/you"}),
        ] {
            assert!(
                is_more(&access(ROLE, trust(principal.clone()))),
                "{principal}"
            );
        }
        assert!(is_more(&access(USER, trust(json!({"AWS": USER})))));
        assert!(is_more(&access(ROLE, json!("%7B not decoded"))));
        let everyone_else = json!({"Statement": {"Effect": "Allow", "NotPrincipal": {"AWS": "x"}}});
        assert!(is_more(&access(ROLE, everyone_else)));
        for principal in [
            // This only works together with a policy of the login, which must not allow it.
            json!({"AWS": arn("root")}),
            json!({"AWS": arn("role/other")}),
            json!({"AWS": "arn:aws:iam::999999999999:role/reader"}),
            json!({"AWS": "arn:aws:sts::111122223333:assumed-role/other/reader"}),
            json!({"AWS": "arn:aws:sts::999999999999:assumed-role/reader/someone"}),
            json!({"Service": "lambda.amazonaws.com"}),
        ] {
            let found = access(ROLE, trust(principal.clone()));
            assert_eq!(found, Access::ReadOnly, "{principal}");
        }
    }

    #[test]
    fn patterns_that_could_match_the_same_action_overlap() {
        for (a, b, wanted) in [
            ("sqs:list", "sqs:list", true),
            ("sqs:list", "sqs:listqueues", false),
            ("sqs:*", "sqs:listqueues", true),
            ("sqs:l?st", "sqs:list", true),
            ("sqs:*", "sns:list", false),
            ("sqs:list*", "sqs:*", true),
            ("sqs:list*", "sqs:get*", false),
        ] {
            assert_eq!(overlap(a, b), wanted, "{a} {b}");
            assert_eq!(overlap(b, a), wanted, "{b} {a}");
        }
    }

    #[test]
    fn a_deny_only_counts_with_the_same_case() {
        let deny = DENY.replace("::/apikeys*", "::/APIKEYS*");
        assert!(is_more(&role(&both(ALLOW, &deny))));
        // Without the second policy, the first one allows more than we need.
        let allow = serde_json::from_str(ALLOW).unwrap();
        assert!(is_more(&role(&allow)));
        // Actions are different.
        let [allow, deny] =
            [ALLOW, DENY].map(|text| text.replace("apigateway:GET", "APIGateway:get"));
        assert_eq!(role(&both(&allow, &deny)), Access::ReadOnly);
    }

    #[test]
    fn users_have_the_rights_of_their_groups() {
        let details = |group: &str| {
            json!({
                "RoleDetailList": [{"RoleName": "x", "AssumeRolePolicyDocument": trusts_lambda()}],
                "UserDetailList": [{"Arn": USER, "UserName": "ann", "GroupList": ["dev"],
                    "AttachedManagedPolicies": "", "UserPolicyList": [{"PolicyDocument": allow("sqs:ListQueues")}]}],
                "GroupDetailList": [{"GroupName": "dev", "AttachedManagedPolicies": "",
                    "GroupPolicyList": [{"PolicyDocument": allow(group)}]}],
            })
        };
        let read = details("iam:ListRoles");
        assert_eq!(judge(USER, &Details::of(&read)), Access::ReadOnly);
        let write = details("iam:CreateRole");
        assert!(is_more(&judge(USER, &Details::of(&write))));
    }

    /// Empty lists are written, so one that is missing can hold anything.
    #[test]
    fn an_answer_without_a_list_is_not_read_only() {
        let policies = json!([{"PolicyDocument": allow("sqs:ListQueues")}]);
        let whole = json!({
            "RoleDetailList": [
                {"RoleName": "reader", "RolePolicyList": policies, "AttachedManagedPolicies": "",
                 "AssumeRolePolicyDocument": trusts_lambda()},
                {"RoleName": "other", "AssumeRolePolicyDocument": trusts_lambda()},
            ],
            "UserDetailList": [{"Arn": USER, "UserName": "ann", "GroupList": ["dev"],
                "AttachedManagedPolicies": ""}],
            "GroupDetailList": [{"GroupName": "dev", "GroupPolicyList": policies,
                "AttachedManagedPolicies": ""}],
        });
        for login in [ROLE, USER] {
            // IAM leaves out the inline policies of a user without any.
            let access = judge(login, &Details::of(&whole));
            assert_eq!(access, Access::ReadOnly, "{login}");
        }
        for (login, path) in [
            (ROLE, "/RoleDetailList/0/RolePolicyList"),
            (ROLE, "/RoleDetailList/0/AttachedManagedPolicies"),
            (ROLE, "/RoleDetailList/1/AssumeRolePolicyDocument"),
            (USER, "/RoleDetailList/1/AssumeRolePolicyDocument"),
            (USER, "/RoleDetailList"),
            (USER, "/UserDetailList/0/GroupList"),
            (USER, "/UserDetailList/0/AttachedManagedPolicies"),
            (USER, "/GroupDetailList/0/GroupPolicyList"),
            (USER, "/GroupDetailList/0/AttachedManagedPolicies"),
        ] {
            let mut answer = whole.clone();
            let (owner, field) = path.rsplit_once('/').unwrap();
            let owner = answer.pointer_mut(owner).unwrap().as_object_mut().unwrap();
            assert!(owner.remove(field).is_some(), "{path}");
            let access = judge(login, &Details::of(&answer));
            assert!(matches!(access, Access::Unknown(_)), "{path}: {access:?}");
        }
    }

    #[test]
    fn what_cannot_be_told_is_not_read_only() {
        let nothing = json!({});
        assert!(is_more(&judge(
            "arn:aws:iam::111122223333:root",
            &Details::of(&nothing)
        )));
        let missing_policy = json!({"RoleDetailList": [{"RoleName": "reader", "RolePolicyList": "",
            "AttachedManagedPolicies": [{"PolicyArn": "arn:p"}]}]});
        let missing_group = json!({"UserDetailList": [{"Arn": USER, "UserName": "ann",
            "GroupList": ["dev"], "AttachedManagedPolicies": "",
            "UserPolicyList": [{"PolicyDocument": ours()}]}]});
        for (login, details) in [
            (ROLE, &nothing),
            (USER, &nothing),
            (USER, &missing_group),
            (ROLE, &missing_policy),
            ("arn:aws:sts::111122223333:federated-user/x", &nothing),
            ("", &nothing),
        ] {
            let access = judge(login, &Details::of(details));
            assert!(matches!(access, Access::Unknown(_)), "{login}: {access:?}");
        }
        for document in [json!("not json"), json!({}), json!({"Statement": ["x"]})] {
            assert!(matches!(role(&document), Access::Unknown(_)), "{document}");
        }
    }
}
