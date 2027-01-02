//! Who may connect to a resource over the network, by its security groups.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use serde_json::Value;

use super::links::Doubts;
use super::text::{Groups, json};
use super::{AskError, Copy, MAX_VALUE, MAX_WHO, Resource};
use crate::markdown::{cut, value};

/// They have security groups, but nothing can connect to them. The first two only send. The others
/// only say how to start something, which then has those groups.
const NOBODY_CONNECTS: [&str; 7] = [
    "lambda/function",
    "apigatewayv2/vpc-link",
    "ec2/launch-template",
    "autoscaling/launch-configuration",
    "events/rule",
    "firehose/delivery-stream",
    "scheduler/schedule",
];
const STARTS_OTHERS: [&str; 4] = [
    "ec2/launch-template",
    "autoscaling/launch-configuration",
    "events/rule",
    "scheduler/schedule",
];
/// They normally have security groups, so without any, something was not read.
const BEHIND_GROUPS: [&str; 9] = [
    "ec2/instance",
    "ec2/network-interface",
    "ecs/service",
    "efs/mount-target",
    "eks/cluster",
    "elasticache/cluster",
    "elasticache/replication-group",
    "elasticache/serverless-cache",
    "rds/db-instance",
];

/// Who may connect to a resource over the network.
#[derive(Default)]
pub(super) struct Network {
    pub(super) text: String,
    /// Whether someone else may, or that is not known.
    pub(super) has_others: bool,
}

impl Network {
    /// What to say if nothing links to the resource. The doubts say why that is not everything.
    pub(super) fn hint(&self, Doubts { own, missing }: &Doubts, more: &str) -> String {
        let mut text = if self.has_others {
            "nothing links to it, but others may connect over the network".to_owned()
        } else {
            "nothing found".to_owned()
        };
        let doubts: Vec<&str> = own.iter().chain(missing).map(String::as_str).collect();
        if !doubts.is_empty() {
            let word = if self.has_others { ", and" } else { ", but" };
            let _ = write!(text, "{word} {}", doubts.join(" and "));
        }
        if self.has_others {
            let _ = write!(text, ", {more}");
        } else if !missing.is_empty() {
            text.push_str(", see below");
        }
        text
    }
}

/// Whom the rules of security groups let in, as far as they were read.
#[derive(Default)]
struct Allowed {
    who: Groups,
    unknown: Groups,
    has_others: bool,
    has_ranges: bool,
    /// What [`Copy::source`] found, by group.
    sources: HashMap<String, (String, Vec<String>, bool)>,
}

impl Allowed {
    /// `public` says who may connect to its public address, if it has one.
    fn network(&self, public: String) -> Network {
        if self.who.is_empty() && self.unknown.is_empty() {
            return Network {
                has_others: !public.is_empty(),
                text: public + "Its security groups let nobody connect.\n",
            };
        }
        let mut has_others = self.has_others || !public.is_empty();
        let mut text =
            public + "Its security groups let these connect (only who may, not who does):\n";
        self.unknown.write(&mut text);
        self.who.write(&mut text);
        text.push_str(
            "Not considered: routes, network ACLs, whether it has a public address, and the \
             outgoing rules of the source.",
        );
        if self.has_ranges {
            text.push_str(" What is inside an address range is not worked out.");
        }
        text.push('\n');
        has_others |= !self.unknown.is_empty();
        Network { text, has_others }
    }
}

impl Copy {
    /// Whom the security groups of a resource let in. More than one group allows what any of them
    /// allows.
    pub(super) fn network(&self, resource: &Resource) -> Result<Network, AskError> {
        let kind = format!("{}/{}", resource.service, resource.kind);
        if NOBODY_CONNECTS.contains(&kind.as_str()) {
            return Ok(Network::default());
        }
        if kind == "eks/node-group" {
            // The servers can also have the group of the cluster or of a launch template.
            return Ok(Network {
                text: "Who may connect over the network is UNKNOWN. Its servers can have more \
                       security groups than it names, so ask for those servers.\n"
                    .to_owned(),
                has_others: true,
            });
        }
        let public = if kind == "eks/cluster" {
            public_address(&self.config(resource)?.1)
        } else {
            String::new()
        };
        let own = self.own_groups(resource, &kind)?;
        if own.is_empty() {
            return Ok(without_groups(&kind, public));
        }
        let mut allowed = Allowed::default();
        for (id, to_ref) in own {
            let Some(group) = id.map_or(Ok(None), |id| self.by_id(&id))? else {
                let why = "UNKNOWN, because the group is not in this copy";
                allowed
                    .unknown
                    .add(why.to_owned(), value(&cut(&to_ref, 300)));
                continue;
            };
            let (_, config) = self.config(&group)?;
            let answer = &config["DescribeSecurityGroups"];
            let Some(rules) = answer.get("ipPermissions") else {
                let why = "UNKNOWN, because the rules of the group were not read";
                allowed.unknown.add(why.to_owned(), group.label());
                continue;
            };
            for rule in items(rules) {
                self.add_rule(&mut allowed, resource, rule, &answer["ownerId"])?;
            }
        }
        Ok(allowed.network(public))
    }

    /// The security groups of a resource, by ID, and as the link names them.
    fn own_groups(
        &self,
        resource: &Resource,
        kind: &str,
    ) -> rusqlite::Result<Vec<(Option<String>, String)>> {
        // The nodes of a cache have the groups, and not the replication group that they are in.
        let nodes = if kind == "elasticache/replication-group" {
            "OR from_id IN (SELECT from_id FROM links WHERE to_id = ?1 AND kind = 'member_of')"
        } else {
            ""
        };
        // A server can have more network interfaces, each with its own groups.
        let mut query = self.db.prepare(&format!(
            "SELECT DISTINCT to_id, to_ref FROM links WHERE kind = 'protected_by' AND (from_id = ?1
             OR from_id IN (SELECT from_id FROM links WHERE to_id = ?1 AND kind = 'attached_to')
             {nodes}) ORDER BY to_ref"
        ))?;
        let rows = query.query_map([&resource.id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    }

    /// Adds whom one rule of a security group lets in. `owner` is the account of that group.
    fn add_rule(
        &self,
        allowed: &mut Allowed,
        resource: &Resource,
        rule: &Value,
        owner: &Value,
    ) -> Result<(), AskError> {
        if !rule.is_object() {
            let why = "UNKNOWN, a rule that cloudlore does not understand";
            allowed
                .unknown
                .add(why.to_owned(), value(&cut(&json(rule), 300)));
            return Ok(());
        }
        let ports = ports(rule);
        for from in items(&rule["groups"]) {
            let (from, names, is_other) =
                self.source(resource, from, owner, &mut allowed.sources)?;
            allowed.has_others |= is_other;
            for name in names {
                allowed.who.add(format!("{ports} from {from}"), name);
            }
        }
        for (field, key) in [("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6")] {
            for range in items(&rule[field]) {
                (allowed.has_others, allowed.has_ranges) = (true, true);
                let range = match text_in(range, key).as_str() {
                    "0.0.0.0/0" => "any IPv4 address (0.0.0.0/0)".to_owned(),
                    "::/0" => "any IPv6 address (::/0)".to_owned(),
                    other => value(&cut(other, 300)),
                };
                allowed.who.add(format!("{ports} from addresses"), range);
            }
        }
        for prefix_list in items(&rule["prefixListIds"]) {
            allowed.has_others = true;
            let id = value(&cut(&text_in(prefix_list, "prefixListId"), 300));
            let from = format!("{ports} from prefix list {id}");
            allowed.who.add(from, "addresses not read".to_owned());
        }
        Ok(())
    }

    /// The group that a rule lets in, what has that group, and whether that is more than `resource`
    /// itself. `known` keeps the answers, because many rules can name the same group.
    fn source(
        &self,
        resource: &Resource,
        from: &Value,
        owner: &Value,
        known: &mut HashMap<String, (String, Vec<String>, bool)>,
    ) -> Result<(String, Vec<String>, bool), AskError> {
        let id = text_in(from, "groupId");
        let account = from.get("userId").filter(|account| *account != owner);
        let key = format!("{id} {account:?}");
        if let Some(found) = known.get(&key) {
            return Ok(found.clone());
        }
        let is_group = "service = 'ec2' AND type = 'security-group' \
                        AND substr(id, -length(?1) - 1) = '/' || ?1";
        let found = if let Some(group) = self.resources(is_group, &id)?.first() {
            let (names, is_other) = self.members(resource, group)?;
            (group.label(), names, is_other)
        } else {
            let mut label = format!("security group {}", value(&cut(&id, 300)));
            if let Some(account) = account {
                let account = account
                    .as_str()
                    .map_or_else(|| json(account), str::to_owned);
                let _ = write!(label, " of account {}", value(&cut(&account, 300)));
            }
            (label, vec!["not in this copy".to_owned()], true)
        };
        known.insert(key, found.clone());
        Ok(found)
    }

    /// What has a security group, and whether that is more than `resource` itself.
    fn members(
        &self,
        resource: &Resource,
        group: &Resource,
    ) -> Result<(Vec<String>, bool), AskError> {
        // A network interface of a server stands for the server.
        let mut query = self.db.prepare_cached(
            "SELECT DISTINCT coalesce((SELECT a.to_id FROM links a WHERE a.from_id = l.from_id
                 AND a.kind = 'attached_to' AND a.to_id IS NOT NULL), l.from_id)
             FROM links l WHERE l.to_id = ?1 AND l.kind = 'protected_by'",
        )?;
        let rows = query.query_map([&group.id], |row| row.get::<_, String>(0))?;
        let mut all = BTreeSet::new();
        for id in rows {
            all.extend(self.by_id(&id?)?);
        }
        let is_itself = all.remove(resource);
        let is_other = !all.is_empty();
        let (interfaces, owners): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|one| one.kind == "network-interface");
        let mut names = Vec::new();
        if is_itself {
            names.push("itself".to_owned());
        }
        names.extend(owners.iter().map(|one| {
            let kind = format!("{}/{}", one.service, one.kind);
            if STARTS_OTHERS.contains(&kind.as_str()) {
                format!("what {} starts", one.label())
            } else {
                one.label()
            }
        }));
        if owners.is_empty() {
            // Only their descriptions can say what they are for.
            for one in interfaces.iter().take(MAX_WHO) {
                let (_, config) = self.config(one)?;
                let about = config.pointer("/DescribeNetworkInterfaces/description");
                let about = about.and_then(Value::as_str).unwrap_or_default();
                let mut name = one.label();
                if !about.is_empty() {
                    let _ = write!(name, " ({})", value(&cut(about, MAX_VALUE)));
                }
                names.push(name);
            }
            if interfaces.len() > MAX_WHO {
                let more = interfaces.len() - MAX_WHO;
                names.push(format!("{more} more network interfaces"));
            }
        } else if !interfaces.is_empty() {
            let count = interfaces.len();
            let word = if count == 1 {
                "interface"
            } else {
                "interfaces"
            };
            names.push(format!(
                "{count} network {word} that may belong to one of these"
            ));
        }
        if names.is_empty() {
            names.push("nothing in this copy has this group".to_owned());
        }
        Ok((names, is_other))
    }
}

/// For a resource without security groups in the copy.
fn without_groups(kind: &str, public: String) -> Network {
    let text = if kind == "elbv2/load-balancer" {
        "It has no security groups, so none limit who may connect.\n"
    } else if BEHIND_GROUPS.contains(&kind) {
        "Who may connect over the network is UNKNOWN, because this copy has no security \
         groups for it.\n"
    } else {
        return Network::default();
    };
    Network {
        text: public + text,
        has_others: true,
    }
}

/// A list from an answer in XML. An empty one is an empty text there.
fn items(list: &Value) -> &[Value] {
    match list {
        Value::Array(list) => list,
        Value::Null => &[],
        Value::String(text) if text.is_empty() => &[],
        one => std::slice::from_ref(one),
    }
}

/// The text or number in a field. Without it, all there is.
fn text_in(item: &Value, field: &str) -> String {
    match item.get(field) {
        Some(Value::String(text)) => text.clone(),
        Some(other) => json(other),
        None => json(item),
    }
}

/// What to say about the public address of a Kubernetes cluster. Its security groups are only for
/// the private one.
fn public_address(config: &Value) -> String {
    let access = &config["DescribeCluster"]["cluster"]["resourcesVpcConfig"];
    match access.get("endpointPublicAccess") {
        Some(Value::Bool(false)) => String::new(),
        Some(Value::Bool(true)) => format!(
            "It has a public address, which its security groups do not limit. These address \
             ranges may connect to it: {}\n",
            cut(&json(&access["publicAccessCidrs"]), 300)
        ),
        _ => "Who may connect to its public address is UNKNOWN.\n".to_owned(),
    }
}

/// The protocol and ports of a rule. ICMP has types and codes in their place.
fn ports(rule: &Value) -> String {
    let part = |field| match rule.get(field) {
        Some(Value::String(text)) if !text.is_empty() => Some(value(&cut(text, MAX_VALUE))),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    };
    let Some(protocol) = part("ipProtocol") else {
        return "unknown protocol".to_owned();
    };
    let (first, last) = (part("fromPort"), part("toPort"));
    match (protocol.as_str(), first.as_deref(), last.as_deref()) {
        ("-1", ..) => "all protocols and ports".to_owned(),
        ("tcp" | "udp", Some("0"), Some("65535")) => format!("{protocol}, all ports"),
        ("tcp" | "udp", Some(first), Some(last)) if first == last => format!("{protocol} {first}"),
        ("tcp" | "udp", Some(first), Some(last)) => format!("{protocol} {first}-{last}"),
        ("tcp" | "udp", ..) => format!("{protocol}, ports not known"),
        ("icmp" | "icmpv6", None | Some("-1"), _) => protocol,
        ("icmp" | "icmpv6", Some(kind), None | Some("-1")) => format!("{protocol} type {kind}"),
        ("icmp" | "icmpv6", Some(kind), Some(code)) => {
            format!("{protocol} type {kind} code {code}")
        }
        _ => format!("protocol {protocol}"),
    }
}
