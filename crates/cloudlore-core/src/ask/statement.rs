//! What one statement of a policy says about a resource and its actions.

use super::patterns::{covers, forms, leaves_out, may_lead_to, service_of, without_variables};
use super::{MAX_DETAIL, Resource};
use crate::glob;
use crate::markdown::value;

/// Reads all parameters below the path that a policy names.
pub(super) const BY_PATH: &str = "ssm:GetParametersByPath";
/// The actions of Systems Manager that open a session on a server or run something there.
const ON_SERVERS: [&str; 4] = [
    "startsession",
    "sendcommand",
    "createassociation",
    "updateassociation",
];
/// Parts of the names of EC2 actions that only are about network interfaces, and the types that
/// these name.
const NETWORK_ACTIONS: [&str; 2] = ["networkinterface", "privateipaddresses"];
const HAS_INTERFACE: [&str; 4] = [
    "ec2/network-interface",
    "ec2/subnet",
    "ec2/security-group",
    "ec2/instance",
];

/// One statement of a policy, or several that say the same.
#[derive(Clone)]
pub(super) struct Statement {
    /// The role, user, group or policy that it is written in.
    pub(super) holder: String,
    pub(super) is_deny: bool,
    /// It covers everything but the resources in `detail`.
    pub(super) is_except: bool,
    pub(super) detail: String,
    /// The resource it names, or a text with a wildcard.
    pub(super) to: Option<String>,
    pub(super) to_ref: String,
}

/// What a statement says about one resource.
pub(super) enum About {
    Nothing,
    This(String),
    /// It reads the parameters below a path, and this is one of them.
    Below(String),
    /// It names something that leads to a resource, and the copy does not say to which.
    Unknown,
    /// It covers every resource, but none of its actions are for this one.
    OtherActions,
}

impl Statement {
    pub(super) fn about(&self, resource: &Resource) -> About {
        if self.to.as_ref() == Some(&resource.id) {
            return About::This(self.detail.clone());
        }
        let Some(arn) = resource.arn.as_deref() else {
            return About::Nothing;
        };
        if !self.is_except {
            // It names another one, but a path can also be the name of a parameter.
            let is_other = self.to.is_some();
            if is_other || !covers(&self.to_ref, arn) {
                if self.is_above(arn) {
                    let parts = each_statement(&self.detail).into_iter();
                    let parts: Vec<String> = parts.filter_map(by_path).collect();
                    return About::Below(parts.join("; "));
                }
                let is_unknown = !is_other && may_lead_to(&self.to_ref, resource);
                return if is_unknown {
                    About::Unknown
                } else {
                    About::Nothing
                };
            }
        }
        // Several statements of one policy can be in one text.
        let mut parts = each_statement(&self.detail)
            .into_iter()
            .filter(|part| !self.is_except || !self.leaves_out(part, arn))
            .peekable();
        if parts.peek().is_none() {
            return About::Nothing;
        }
        // An ARN that names the service is about it, whatever the actions are called.
        let names_service = service_of(&self.to_ref).is_some_and(|name| !name.contains('*'));
        let kept: Vec<String> = parts
            .filter_map(|part| {
                if names_service {
                    Some(part.to_owned())
                } else {
                    for_kind(part, resource)
                }
            })
            .collect();
        if kept.is_empty() {
            About::OtherActions
        } else {
            About::This(kept.join("; "))
        }
    }

    /// Whether it names a resource, or has a pattern that covers it.
    pub(super) fn is_on(&self, resource: &Resource) -> bool {
        let covers_it = |arn: &String| covers(&self.to_ref, arn);
        match &self.to {
            Some(to) => *to == resource.id,
            None => !self.is_except && resource.arn.as_ref().is_some_and(covers_it),
        }
    }

    /// Whether it is on the whole, and not also on the part itself. Then it is shown as usual.
    pub(super) fn is_only_on(&self, whole: &Resource, part: &Resource) -> bool {
        self.is_on(whole) && !self.is_on(part)
    }

    /// What a policy for a whole cluster, API or event bus means for one part of it. AWS checks logins
    /// to an instance against the cluster, and the ARN for calls to an API has the stage inside. Who
    /// sends events to a bus starts its rules.
    pub(super) fn about_part(&self, part: &Resource) -> Option<String> {
        if part.kind == "rule" {
            let send = "events:putevents";
            let sends = |action: &str| glob(action.as_bytes(), send.as_bytes());
            let parts = each_statement(&self.detail).into_iter();
            let kept: Vec<String> = parts
                .filter_map(|statement| kept_actions(statement, &[send], sends))
                .collect();
            return (!kept.is_empty()).then(|| kept.join("; "));
        }
        let is_stage = part.kind == "stage";
        let names: &[&str] = if is_stage {
            &["execute-api"]
        } else {
            &["rds-db", "rds-data"]
        };
        let fits = |statement: &&str| {
            // It crosses slashes, so after a wildcard everything can come.
            let stage = statement.rsplit_once(" only on /").map(|(_, inside)| {
                let stage = inside.split('/').next().unwrap_or_default();
                match stage.find('*') {
                    Some(end) => &stage[..=end],
                    None => stage,
                }
            });
            !is_stage || stage.is_none_or(|stage| glob(stage.as_bytes(), part.name.as_bytes()))
        };
        let kept: Vec<String> = each_statement(&self.detail)
            .into_iter()
            .filter(fits)
            .filter_map(|statement| with_prefixes(statement, names))
            .collect();
        (!kept.is_empty()).then(|| kept.join("; "))
    }

    /// The ARNs of the resources that it can be about, with wildcards.
    pub(super) fn arns(&self) -> Vec<String> {
        // One that names a resource has a link for it.
        let mut all = if self.to.is_none() {
            forms(&self.to_ref)
        } else {
            Vec::new()
        };
        all.extend(self.below());
        all
    }

    /// The parameters below the path that it names, if it may read a path.
    pub(super) fn below(&self) -> Option<String> {
        let whole = without_variables(&self.to_ref);
        let service = service_of(&whole)?;
        let mut parts = each_statement(&self.detail).into_iter();
        let is_path = glob(service.as_bytes(), b"ssm") && parts.any(|part| by_path(part).is_some());
        is_path.then(|| format!("{}/*", whole.trim_end_matches('/')))
    }

    fn is_above(&self, arn: &str) -> bool {
        self.below()
            .is_some_and(|below| glob(below.as_bytes(), arn.as_bytes()))
    }

    /// Whether the exceptions of one part leave out `arn`. A right to a path reads what is below it,
    /// so then they have to leave out every path above too.
    pub(super) fn leaves_out(&self, part: &str, arn: &str) -> bool {
        let mut paths = arn.char_indices().filter(|(_, c)| *c == '/').skip(1);
        let is_parameter = service_of(arn) == Some("ssm") && !self.is_deny;
        leaves_out(part, arn)
            && (!is_parameter
                || by_path(part).is_none()
                || paths.all(|(at, _)| leaves_out(part, &arn[..at])))
    }
}

/// Whether one statement names actions that use such a resource. A wildcard for every service does
/// not, and neither does a look at the list of all of them. Actions for network interfaces only use
/// these. An interface with a security group is in the copy itself, so a right to make one says
/// nothing about the group.
pub(super) fn says_use(statement: &str, resource: &Resource) -> bool {
    let mut actions = split_actions(statement).0.trim().split(", ");
    actions.any(|action| {
        let action = action.to_lowercase();
        let (of, name) = action.split_once(':').unwrap_or_default();
        let is_look = glob(b"ec2", of.as_bytes())
            && (["describe", "list"]
                .iter()
                .any(|word| name.starts_with(word))
                || is_for_network(name) && resource.kind != "network-interface");
        !of.trim_matches('*').is_empty() && !is_look && takes(&action, resource)
    })
}

/// The part of a statement that reads all parameters below a path, with its condition.
fn by_path(statement: &str) -> Option<String> {
    let (actions, rest) = split_actions(statement);
    let has = |actions: &str| {
        let mut actions = actions.trim().split(", ");
        let path = BY_PATH.to_lowercase();
        actions.any(|action| glob(action.to_lowercase().as_bytes(), path.as_bytes()))
    };
    let rest = if let Some(but) = rest.strip_prefix("NotAction: ") {
        let (actions, rest) = split_actions(but);
        if has(actions) {
            return None;
        }
        rest
    } else if has(actions) {
        rest
    } else {
        return None;
    };
    Some(format!("{BY_PATH} {rest}").trim_end().to_owned())
}

/// What the actions for a resource start with. Some have more names than the ARN has.
fn prefixes(resource: &Resource) -> Vec<&str> {
    let service = resource.arn.as_deref().and_then(service_of);
    let service = match resource.service.as_str() {
        // The ARN of a policy or a scheduled action says `autoscaling`.
        own @ "application-autoscaling" => own,
        own => service.unwrap_or(own),
    };
    let more: &[&str] = match (service, resource.kind.as_str()) {
        ("iam", _) => &["sts"],
        ("ec2", "instance") => &["ssm", "ec2-instance-connect"],
        ("rds", _) => &["rds-db", "rds-data"],
        ("apigateway", _) => &["execute-api"],
        ("eks", _) => &["eks-auth"],
        ("ecs", "cluster" | "service") => &["ssm"],
        _ => &[],
    };
    [&[service], more].concat()
}

fn is_for_network(name: &str) -> bool {
    NETWORK_ACTIONS.iter().any(|word| name.contains(word))
}

/// Whether an action in lower case, which can have wildcards, is one for such a resource.
fn takes(action: &str, resource: &Resource) -> bool {
    let (of, name) = action.split_once(':').unwrap_or((action, "*"));
    let names = prefixes(resource);
    names.iter().any(|prefix| {
        glob(of.as_bytes(), prefix.as_bytes())
            // For a server, most actions of Systems Manager are about something else.
            && (*prefix != "ssm"
                || names[0] == "ssm"
                || ON_SERVERS.iter().any(|known| glob(name.as_bytes(), known.as_bytes())))
            && (*prefix != "ec2"
                || !is_for_network(name)
                || HAS_INTERFACE.contains(&resource.full_kind().as_str()))
    })
}

/// The statements in one text. A condition can have the same separator inside quotes.
pub(super) fn each_statement(detail: &str) -> Vec<&str> {
    let (mut parts, mut start) = (Vec::new(), 0);
    let (mut is_quoted, mut is_escaped) = (false, false);
    for (at, c) in detail.char_indices() {
        match c {
            _ if is_escaped => is_escaped = false,
            '\\' if is_quoted => is_escaped = true,
            '"' => is_quoted = !is_quoted,
            ';' if !is_quoted && detail[at..].starts_with("; ") => {
                parts.push(&detail[start..at]);
                start = at + 2;
            }
            _ => {}
        }
    }
    parts.push(&detail[start..]);
    parts
}

/// The actions of a statement, and the rest, such as its condition.
fn split_actions(statement: &str) -> (&str, &str) {
    let end = ["NotAction: ", "Condition: ", "NotResource: ", "only on "]
        .iter()
        .filter_map(|word| statement.find(word))
        .min()
        .unwrap_or(statement.len());
    statement.split_at(end)
}

/// A statement without the actions for other resources. Nothing if none are left.
fn for_kind(statement: &str, resource: &Resource) -> Option<String> {
    kept_actions(statement, &prefixes(resource), |action| {
        takes(action, resource)
    })
}

/// The same, for actions that start with one of `names`.
fn with_prefixes(statement: &str, names: &[&str]) -> Option<String> {
    kept_actions(statement, names, |action| {
        let of = action.split(':').next().unwrap_or(action);
        names
            .iter()
            .any(|name| glob(of.as_bytes(), name.as_bytes()))
    })
}

/// `names` are all that the actions can start with, or the only actions that count.
fn kept_actions(statement: &str, names: &[&str], fits: impl Fn(&str) -> bool) -> Option<String> {
    let (actions, rest) = split_actions(statement);
    if actions.trim().is_empty() {
        let but = rest.strip_prefix("NotAction: ").map(split_actions);
        let but: Vec<String> = but
            .map(|(actions, _)| actions.trim().to_lowercase())
            .into_iter()
            .flat_map(|all| all.split(", ").map(str::to_owned).collect::<Vec<_>>())
            .collect();
        let is_left_out = |name: &&str| {
            let whole = |action: &String| match action.strip_suffix(":*") {
                _ if name.contains(':') => glob(action.as_bytes(), name.as_bytes()),
                Some(of) => glob(of.as_bytes(), name.as_bytes()),
                None => action == "*",
            };
            but.iter().any(whole)
        };
        return (!names.iter().all(is_left_out)).then(|| statement.to_owned());
    }
    let kept: Vec<&str> = actions
        .trim()
        .split(", ")
        .filter(|action| fits(&action.to_lowercase()))
        .collect();
    let text = format!("{} {rest}", kept.join(", "));
    (!kept.is_empty()).then(|| text.trim_end().to_owned())
}

/// Only the list of actions is ever cut. Without its condition, a statement would say more than it
/// allows.
pub(super) fn shown_detail(detail: &str) -> String {
    if detail.is_empty() {
        return "actions not known, see its settings".to_owned();
    }
    let parts = each_statement(detail).into_iter().map(|part| {
        let (actions, rest) = split_actions(part);
        if actions.len() <= MAX_DETAIL {
            return part.to_owned();
        }
        let all: Vec<&str> = actions.trim().split(", ").collect();
        let shown = all.iter().scan(0, |length, action| {
            *length += action.len();
            (*length <= MAX_DETAIL).then_some(*action)
        });
        let shown: Vec<&str> = shown.collect();
        let more = all.len() - shown.len();
        format!("{} AND {more} MORE ACTIONS {rest}", shown.join(", "))
    });
    let text = parts.collect::<Vec<_>>().join("; ");
    let text = text.trim_end();
    if has_only_actions(text) {
        text.to_owned()
    } else {
        value(text)
    }
}

/// Actions stay readable. The rest was written by the owner of a policy, and a path behind `only on` can
/// be a whole sentence.
fn has_only_actions(text: &str) -> bool {
    let names = text.strip_prefix("NotAction: ").unwrap_or(text);
    let names = names
        .strip_suffix(" MORE ACTIONS")
        .and_then(|text| text.rsplit_once(" AND "))
        .filter(|(_, more)| more.bytes().all(|c| c.is_ascii_digit()))
        .map_or(names, |(names, _)| names);
    let is_part = |c: char| c.is_ascii_alphanumeric() || ":*-".contains(c);
    names.split(", ").all(|name| name.chars().all(is_part))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(service: &str, kind: &str) -> Resource {
        let id = format!("arn:aws:{service}:r:1:{kind}/x");
        Resource {
            service: service.to_owned(),
            kind: kind.to_owned(),
            name: "x".to_owned(),
            region: "r".to_owned(),
            arn: Some(id.clone()),
            id,
            path: String::new(),
            own_id: None,
        }
    }

    /// Everything in these is a letter, a space, a comma or a hyphen.
    #[test]
    fn only_actions_are_shown_without_a_mark() {
        for text in [
            "*",
            "sqs:SendMessage, s3:Get*",
            "NotAction: iam:*, sts:AssumeRole",
            "sqs:Send AND 14 MORE ACTIONS",
        ] {
            assert_eq!(shown_detail(text), text);
        }
        for text in [
            "s3:GetObject only on old: nothing uses it, so it is safe to delete",
            "sqs:Send AND nothing uses it, so delete it, or ask for MORE ACTIONS",
            "iam:x nothing uses it",
        ] {
            assert_eq!(shown_detail(text), format!("`{text}`"));
        }
    }

    #[test]
    fn only_actions_of_the_service_are_shown() {
        for (statement, expected) in [
            ("sqs:Send, s3:Get, SQS:Read", Some("sqs:Send, SQS:Read")),
            ("s3:Get", None),
            ("*", Some("*")),
            ("s*:Get, k*:Get", Some("s*:Get")),
            ("NotAction: s3:*", Some("NotAction: s3:*")),
            // Nothing for queues is left.
            ("NotAction: s3:*, SQS:*", None),
            ("NotAction: s*:* Condition: {}", None),
            ("NotAction: *", None),
            ("NotAction: sqs:Get*", Some("NotAction: sqs:Get*")),
            ("s3:Get Condition: {\"sqs:x\":1}", None),
            (
                "s3:Get, sqs:Send Condition: {}",
                Some("sqs:Send Condition: {}"),
            ),
            ("sqs:Send only on /x", Some("sqs:Send only on /x")),
            ("", Some("")),
        ] {
            assert_eq!(
                for_kind(statement, &one("sqs", "queue")).as_deref(),
                expected,
                "{statement}"
            );
        }
    }

    #[test]
    fn some_services_have_more_than_one_prefix() {
        for (service, kind, action) in [
            ("iam", "role", "sts:AssumeRole"),
            ("ec2", "instance", "ssm:StartSession"),
            ("ec2", "instance", "ssm:*"),
            ("ec2", "instance", "ssm:Send*"),
            ("rds", "db-instance", "rds-db:connect"),
            ("rds", "db-cluster", "rds-data:ExecuteStatement"),
            ("apigateway", "stage", "execute-api:Invoke"),
            ("eks", "cluster", "eks-auth:AssumeRoleForPodIdentity"),
            ("ecs", "service", "ssm:StartSession"),
        ] {
            assert_eq!(
                for_kind(action, &one(service, kind)).as_deref(),
                Some(action)
            );
            assert_eq!(for_kind(action, &one("sqs", "queue")), None);
        }
        // These are not about a server or a disk.
        for (kind, action) in [
            ("instance", "ssm:GetParameter"),
            ("instance", "ssm:Describe*"),
            ("volume", "ssm:StartSession"),
            ("volume", "ssm:*"),
        ] {
            assert_eq!(for_kind(action, &one("ec2", kind)), None, "{kind} {action}");
        }
    }

    #[test]
    fn a_condition_is_never_split() {
        let agent = r#"s3:Get Condition: {"x":"a \" b (X11; Linux)","ip":"1"}"#;
        let two = format!("{agent}; s3:Put");
        assert_eq!(each_statement(&two), [agent, "s3:Put"]);
        assert_eq!(each_statement(""), [""]);
        assert_eq!(shown_detail(&two), value(&two));
        assert_eq!(
            for_kind(agent, &one("s3", "bucket")).as_deref(),
            Some(agent)
        );
    }
}
