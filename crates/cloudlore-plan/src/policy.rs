//! Which calls `policy/deny.json` blocks.
//!
//! The policy names IAM actions, and those are not always the names of API calls. Where the
//! two may differ, the call is reported for a person to check.

use serde_json::Value;

use crate::Error;
use crate::model::Call;

const ALLOW: &str = include_str!("../../../policy/allow.json");
const DENY: &str = include_str!("../../../policy/deny.json");

pub struct Policy {
    /// Such as `s3:GetObject*`
    denied: Vec<String>,
    /// Such as `ec2:Describe*`
    allowed: Vec<String>,
    /// API Gateway has one read action for all calls. Its policies name paths instead, such as
    /// `/restapis*`. First the ones that are denied, then the allowed ones.
    api_paths: [Vec<String>; 2],
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    pub blocked: bool,
    /// Something a person must check
    pub doubt: Option<String>,
}

impl Policy {
    pub fn built_in() -> Result<Self, Error> {
        Self::parse(&[ALLOW, DENY])
    }

    /// Several policies count as one.
    pub(crate) fn parse(texts: &[&str]) -> Result<Self, Error> {
        let mut statements = Vec::new();
        for text in texts {
            let mut policy: Value =
                serde_json::from_str(text).map_err(|error| Error::Policy(error.to_string()))?;
            match policy.get_mut("Statement").map(Value::take) {
                Some(Value::Array(all)) => statements.extend(all),
                _ => return Err(Error::Policy("it has no list of statements".into())),
            }
        }
        let (mut denied, mut allowed) = (Vec::new(), Vec::new());
        let mut api_paths = [Vec::new(), Vec::new()];
        for statement in &statements {
            let (list, paths) = match statement.get("Effect").and_then(Value::as_str) {
                Some("Deny") => (&mut denied, &mut api_paths[0]),
                Some("Allow") => (&mut allowed, &mut api_paths[1]),
                _ => return Err(Error::Policy("a statement has no effect".into())),
            };
            let actions = statement
                .get("Action")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::Policy("a statement has no list of actions".into()))?;
            for action in actions {
                let action = action
                    .as_str()
                    .ok_or_else(|| Error::Policy("an action is not text".into()))?;
                list.push(action.to_string());
            }
            let resources = statement.get("Resource").and_then(Value::as_array);
            for resource in resources.into_iter().flatten() {
                let path = resource
                    .as_str()
                    .and_then(|arn| arn.strip_prefix("arn:aws:apigateway:*::"))
                    .ok_or_else(|| {
                        Error::Policy("a resource is not a path of API Gateway".into())
                    })?;
                paths.push(path.to_string());
            }
        }
        // An empty list would quietly block nothing.
        if denied.is_empty() {
            return Err(Error::Policy("it denies nothing".into()));
        }
        Ok(Self {
            denied,
            allowed,
            api_paths,
        })
    }

    fn rule_for(&self, prefix: &str, action: &str) -> Option<&str> {
        Self::rule_in(&self.denied, prefix, action)
    }

    /// Whether a role with this policy can make the call.
    pub fn allows(&self, prefix: &str, call: &Call) -> bool {
        if prefix == "apigateway" {
            let Some((method, path)) = &call.http else {
                return true;
            };
            let path = path.split('?').next().unwrap_or_default();
            let path = path.strip_prefix("/v2").unwrap_or(path);
            let [denied, allowed] = &self.api_paths;
            let fits = |rules: &[String]| rules.iter().any(|rule| glob(rule, path));
            return method == "GET" && fits(allowed) && !fits(denied);
        }
        let action = call.iam_action.as_ref().unwrap_or(&call.name);
        Self::rule_in(&self.allowed, prefix, action).is_some()
            && self.rule_for(prefix, action).is_none()
    }

    fn rule_in<'a>(rules: &'a [String], prefix: &str, action: &str) -> Option<&'a str> {
        let full = format!("{prefix}:{action}");
        rules
            .iter()
            .find(|rule| match rule.strip_suffix('*') {
                Some(start) => full.starts_with(start),
                None => **rule == full,
            })
            .map(String::as_str)
    }

    /// When the API name and the IAM action disagree, the call counts as blocked.
    pub fn judge(&self, prefix: &str, call: &Call) -> Verdict {
        let by_name = self.rule_for(prefix, &call.name);
        if let Some(action) = &call.iam_action {
            let by_action = self.rule_for(prefix, action);
            let doubt = match (by_name, by_action) {
                (None, Some(rule)) => Some(format!(
                    "the policy denies it through `{rule}`, because the model says its IAM action is `{action}`"
                )),
                (Some(rule), None) => Some(format!(
                    "its name matches `{rule}`, but the model says its IAM action is `{action}`, which the policy does not deny"
                )),
                _ => None,
            };
            return Verdict {
                blocked: by_name.is_some() || by_action.is_some(),
                doubt,
            };
        }
        match by_name {
            Some(rule) => Verdict {
                blocked: true,
                doubt: rule.ends_with('*').then(|| {
                    format!("its name matches the wildcard `{rule}`, but the model does not name its IAM action")
                }),
            },
            None => Verdict {
                blocked: false,
                doubt: self.denied_in_text(prefix, &call.documentation).map(|action| {
                    format!("its documentation mentions `{action}`, which the policy denies")
                }),
            },
        }
    }

    /// Finds a denied action such as `s3:GetObject` in a description.
    fn denied_in_text(&self, prefix: &str, text: &str) -> Option<String> {
        let start = format!("{prefix}:");
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == ':' || c == '-'))
            .filter_map(|word| word.strip_prefix(&start))
            .find(|action| self.rule_for(prefix, action).is_some())
            .map(|action| format!("{prefix}:{action}"))
    }
}

/// `*` stands for any text.
fn glob(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((start, rest)) => text.strip_prefix(start).is_some_and(|text| {
            text.char_indices()
                .map(|(at, _)| at)
                .chain([text.len()])
                .any(|at| glob(rest, &text[at..]))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Paging;

    fn call(name: &str, iam_action: Option<&str>, documentation: &str) -> Call {
        Call {
            name: name.into(),
            inputs: vec![],
            outputs: vec![],
            sensitive: vec![],
            paging: Paging::None,
            http: None,
            iam_action: iam_action.map(str::to_string),
            output: None,
            unwrapped: false,
            errors: Vec::new(),
            documentation: documentation.into(),
        }
    }

    fn policy() -> Policy {
        Policy::parse(&[r#"{"Statement": [
                {"Effect": "Allow", "Action": ["s3:GetBucket*"]},
                {"Effect": "Deny", "Action": ["s3:GetObject*", "lambda:GetLayerVersion"]}
            ]}"#])
        .unwrap()
    }

    #[test]
    fn exact_names_and_wildcards_block() {
        let policy = policy();
        let exact = policy.judge("lambda", &call("GetLayerVersion", None, ""));
        assert_eq!((exact.blocked, exact.doubt), (true, None));
        let wild = policy.judge("s3", &call("GetObjectLockConfiguration", None, ""));
        assert!(wild.blocked && wild.doubt.is_some());
        assert_eq!(
            policy.judge("lambda", &call("GetLayerVersionPolicy", None, "")),
            Verdict::default()
        );
        assert_eq!(
            policy.judge("s3", &call("GetBucketAcl", None, "")),
            Verdict::default()
        );
    }

    #[test]
    fn api_gateway_goes_by_path() {
        let policy = Policy::built_in().unwrap();
        for (path, allowed) in [
            ("/restapis/{id}/stages", true),
            ("/v2/apis/{id}/integrations", true),
            ("/apikeys", false),
            ("/apikeys/{key}", false),
            ("/usageplans/{id}/keys", false),
            ("/restapis/{id}/stages/{stage}/exports/{type}", false),
            ("/v2/apis/{id}/exports/{type}", false),
            ("/clientcertificates", false),
        ] {
            let mut call = call("GetIt", None, "");
            call.http = Some(("GET".into(), path.into()));
            assert_eq!(policy.allows("apigateway", &call), allowed, "{path}");
            call.http = Some(("PUT".into(), path.into()));
            assert!(!policy.allows("apigateway", &call), "{path}");
        }
    }

    #[test]
    fn a_deny_wins_over_an_allow() {
        let policy = Policy::parse(&[r#"{"Statement": [
                {"Effect": "Allow", "Action": ["ec2:Get*"]},
                {"Effect": "Deny", "Action": ["ec2:GetPassword"]}
            ]}"#])
        .unwrap();
        assert!(policy.allows("ec2", &call("GetSubnets", None, "")));
        assert!(!policy.allows("ec2", &call("GetPassword", None, "")));
        assert!(!policy.allows("ec2", &call("GetOther", Some("GetPassword"), "")));
        assert!(!policy.allows("rds", &call("GetSubnets", None, "")));
    }

    #[test]
    fn the_iam_action_in_the_model_blocks_too() {
        let verdict = policy().judge(
            "lambda",
            &call("GetLayerVersionByArn", Some("GetLayerVersion"), ""),
        );
        assert!(verdict.blocked && verdict.doubt.is_some());
    }

    #[test]
    fn a_denied_action_in_the_documentation_is_only_reported() {
        let verdict = policy().judge(
            "s3",
            &call("GetPart", None, "needs <code>s3:GetObject</code>."),
        );
        assert!(!verdict.blocked && verdict.doubt.is_some());
    }

    #[test]
    fn a_policy_that_denies_nothing_is_an_error() {
        assert!(Policy::parse(&[r#"{"Statement": []}"#]).is_err());
        assert!(Policy::parse(&["{}"]).is_err());
    }

    #[test]
    fn the_real_policy_can_be_read() {
        assert!(Policy::built_in().is_ok());
    }
}
