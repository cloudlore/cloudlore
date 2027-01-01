//! Finds the resource that a name, an ID, an address or an ARN stands for.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use cloudlore_core::{glob, values_at};
use serde_json::Value;

use super::arn::{
    behind_api_gateway, innermost, named_by_id, only_host, plain_host, plain_registry,
};
use super::{Found, GLOBAL, each_text};
use crate::collect::fill;
use crate::rules::NamedBy;

/// A wildcard that matches more resources than this stays one link. Otherwise a policy for
/// `role/*` on every role would give a link for every pair.
const MAX_MATCHES: usize = 50;

/// Resources that settings often give by their bare name. In a hidden value, such as a variable
/// or a step of a state machine, a text that is exactly such a name counts as a mention. So does the
/// ID of any resource.
const NAMED_IN_SETTINGS: &[(&str, &str)] = &[
    ("dynamodb", "table"),
    ("ecs", "task-definition"),
    ("firehose", "delivery-stream"),
    ("kinesis", "stream"),
    ("lambda", "function"),
    ("logs", "log-group"),
    ("s3", "bucket"),
    ("secretsmanager", "secret"),
    ("sns", "topic"),
    ("sqs", "queue"),
    ("ssm", "parameter"),
];

/// These often have the name of a stage or a team, such as `prod`. So the name of the setting has to
/// say what it is, as in `CLUSTER=prod`. A schedule that stops a database says `DbInstanceIdentifier`.
const NAMED_WITH_HINT: &[(&str, &str, &str)] = &[
    ("dbinstance", "rds", "db-instance"),
    ("db_instance", "rds", "db-instance"),
    ("dbcluster", "rds", "db-cluster"),
    ("db_cluster", "rds", "db-cluster"),
    ("cluster", "ecs", "cluster"),
    ("bus", "events", "event-bus"),
];

/// A resource, and the region that it is in.
#[derive(Clone, PartialEq, Eq)]
struct Target {
    id: String,
    region: String,
}

/// Finds a resource by anything that points to it.
pub(super) struct Index {
    by_ref: HashMap<String, Vec<Target>>,
    /// Service, type and name.
    by_name: HashMap<(String, String, String), Vec<Target>>,
    /// Whether each ID has parts. Sorted, so that ARNs with a common start are next to each
    /// other.
    ids: BTreeMap<String, bool>,
    /// What is in front of the name in these ARNs, such as `arn:aws:sqs:us-east-1:111122223333:`.
    heads: BTreeSet<String>,
    /// By the type with its service and where the setting is, then by what it says.
    by_setting: HashMap<(String, NamedBy), HashMap<String, Vec<Target>>>,
}

impl Index {
    pub(super) fn new(all: &[Found]) -> Self {
        let mut by_ref: HashMap<String, Vec<Target>> = HashMap::new();
        let mut by_name: HashMap<_, Vec<Target>> = HashMap::new();
        for Found { resource, refs, .. } in all {
            let target = Target {
                id: resource.id(),
                region: resource.region.clone(),
            };
            for other in refs {
                let others = [plain_host(other), only_host(other)].into_iter().flatten();
                for other in std::iter::once(other.clone()).chain(others) {
                    let known = by_ref.entry(other).or_default();
                    if !known.contains(&target) {
                        known.push(target.clone());
                    }
                }
            }
            // A field for names can also have the whole ARN.
            let names = BTreeSet::from([resource.name.clone(), target.id.clone()]);
            for name in names {
                let key = (resource.service.clone(), resource.kind.clone(), name);
                by_name.entry(key).or_default().push(target.clone());
            }
        }
        for Found { resource, .. } in all {
            let target = Target {
                id: resource.id(),
                region: resource.region.clone(),
            };
            by_ref.insert(target.id.clone(), vec![target]);
        }
        let ids: BTreeMap<String, bool> = all
            .iter()
            .map(|found| (found.resource.id(), found.has_parts))
            .collect();
        let heads = ids.keys().filter_map(|id| head(id));
        let heads = heads.map(str::to_owned).collect();
        Self {
            by_ref,
            by_name,
            ids,
            heads,
            by_setting: HashMap::new(),
        }
    }

    /// Adds what the settings in `named_by` say. Each is there with the service of its rule and the
    /// type that it is about.
    pub(super) fn add_settings<'r>(
        &mut self,
        all: &[Found],
        named_by: impl Iterator<Item = (&'r str, &'r str, &'r NamedBy)>,
    ) {
        for (service, kind, by) in named_by {
            let (service, kind) = kind.split_once('/').unwrap_or((service, kind));
            let key = (format!("{service}/{kind}"), by.clone());
            if self.by_setting.contains_key(&key) {
                continue;
            }
            let mut known: HashMap<String, Vec<Target>> = HashMap::new();
            let own = all.iter().map(|found| &found.resource);
            for resource in own.filter(|r| r.service == service && r.kind == kind) {
                let config = Value::Object(resource.config.clone());
                let target = Target {
                    id: resource.id(),
                    region: resource.region.clone(),
                };
                for place in values_at(&config, &by.at) {
                    let text = fill(&by.key, |wanted| match wanted {
                        "region" => Some(resource.region.as_str()),
                        field => place.get(field)?.as_str(),
                    });
                    let Some(text) = text else { continue };
                    let targets = known.entry(text).or_default();
                    if !targets.contains(&target) {
                        targets.push(target.clone());
                    }
                }
            }
            self.by_setting.insert(key, known);
        }
    }
}

/// The index, seen from a resource in one region. The same stack often runs in several, and then a
/// name means the one next to it.
#[derive(Clone, Copy)]
pub(super) struct Lookup<'a, 'r> {
    pub(super) index: &'a Index,
    pub(super) region: &'r str,
}

impl<'a> Lookup<'a, '_> {
    /// What points to two resources says nothing, such as two services with one name in different
    /// clusters. A guess would be a wrong link.
    fn only(self, targets: &'a [Target]) -> Option<&'a Target> {
        if let [target] = targets {
            return Some(target);
        }
        let mut near = targets.iter().filter(|t| t.region == self.region);
        near.next().filter(|_| near.next().is_none())
    }

    /// A name only counts in its own region, except for what all regions share.
    fn is_near(self, target: &Target) -> bool {
        [self.region, GLOBAL].contains(&target.region.as_str()) || self.region == GLOBAL
    }

    /// AWS gives an ID or an address only once, so those count from any region.
    fn by_ref(self, text: &str) -> Option<&'a str> {
        let target = self.only(self.index.by_ref.get(text)?)?;
        // The alias of a key is a name. Each region has its own `alias/aws/sqs`.
        let is_name = text.starts_with("alias/");
        (!is_name || self.is_near(target)).then_some(target.id.as_str())
    }

    pub(super) fn exact(self, text: &str) -> Option<&'a str> {
        if self.index.by_ref.contains_key(text) {
            return self.by_ref(text);
        }
        self.by_ref(&plain_host(text)?)
    }

    /// The last ARN in a text that starts with one, such as the function in an ARN of API Gateway. A
    /// policy that scales a Kafka cluster has the ARN of that in its own, and is not the cluster.
    pub(super) fn innermost(self, arn: &str) -> &str {
        if self.index.ids.contains_key(arn) {
            arn
        } else {
            innermost(arn)
        }
    }

    /// The resource whose ARN goes on where the pattern for ARNs ended, such as an alarm with a space
    /// in its name. The longest one wins.
    pub(super) fn with_longer_name(self, text: &str, start: usize, end: usize) -> Option<&'a str> {
        let rest = text.get(start..)?;
        let next = text.get(end..)?.chars().next()?;
        let from = text.get(start..end + next.len_utf8())?;
        let ids = self.index.ids.range(from.to_owned()..);
        let ids = ids.map(|(id, _)| id.as_str());
        ids.take_while(|id| id.starts_with(from))
            .filter(|id| {
                let after = rest.strip_prefix(id).map(|rest| rest.chars().next());
                let goes_on = |c: char| c.is_alphanumeric() || ['_', '-'].contains(&c);
                after.is_some_and(|next| !next.is_some_and(goes_on))
            })
            .last()
    }

    /// What an ARN in `text` points to if it goes on after a comma. Elsewhere, a comma ends an
    /// ARN, so this only counts if we collected a resource with a comma in its ARN.
    pub(super) fn with_comma(self, text: &str, start: usize, end: usize) -> Vec<&'a str> {
        let Some(rest) = text.get(end..).filter(|rest| rest.starts_with(',')) else {
            return Vec::new();
        };
        let stop = rest
            .find(|c: char| c.is_whitespace() || "\"'\\<>;|".contains(c))
            .unwrap_or(rest.len());
        let ends = rest[..stop].match_indices(',').skip(1).map(|(at, _)| at);
        // The longest one wins.
        let ends = ends.chain([stop]).collect::<Vec<_>>().into_iter().rev();
        ends.filter_map(|at| text.get(start..end + at))
            .map(|arn| self.resolve(arn.trim_end_matches(['.', ':']), false))
            .find(|ids| ids.iter().any(|id| id.contains(',')))
            .unwrap_or_default()
    }

    /// What a hidden text names. If it is JSON, that can be any value inside.
    pub(super) fn named_in_settings(self, text: &str, setting: &str) -> Vec<&'a str> {
        if text.trim_start().starts_with(['{', '['])
            && let Ok(json) = serde_json::from_str::<Value>(text)
        {
            let mut found = Vec::new();
            self.services_in(&json, &mut found);
            each_text(&json, None, &mut Vec::new(), &mut |text, path, _| {
                found.extend(self.named_in_settings(text, path.last().unwrap_or(&setting)));
            });
            return found;
        }
        let mut found = Vec::new();
        let lower = setting.to_lowercase();
        // `DbClusterIdentifier` is about a database, and not about a cluster of ECS.
        let is_longer = |hint: &str| {
            let mut others = NAMED_WITH_HINT.iter().map(|(other, ..)| *other);
            others.any(|other| other != hint && other.contains(hint) && lower.contains(other))
        };
        // A list of security groups is often one text. A name can have a comma too.
        let parts = text.split(',').filter(|part| part.len() < text.len());
        for name in std::iter::once(text).chain(parts).map(str::trim) {
            // The ID or alias of a resource, such as `sg-123`.
            found.extend(self.by_ref(name));
            // A service often has the name of its task definition.
            let is_service = lower.ends_with("service");
            let types = NAMED_IN_SETTINGS.iter();
            let types = types.filter(|one| !is_service || **one != ("ecs", "task-definition"));
            found.extend(types.flat_map(|(service, kind)| self.named(service, kind, name)));
            let hinted = NAMED_WITH_HINT
                .iter()
                .filter(|(hint, ..)| lower.contains(hint) && !is_longer(hint));
            found.extend(hinted.flat_map(|(_, service, kind)| self.named(service, kind, name)));
        }
        found
    }

    /// The services of ECS that a call in `json` is about, such as one that stops them at night. Only
    /// the cluster next to the name says which one it is.
    fn services_in(self, json: &Value, found: &mut Vec<&'a str>) {
        match json {
            Value::Array(list) => list.iter().for_each(|one| self.services_in(one, found)),
            Value::Object(map) => {
                let text = |wanted: &str| {
                    let mut fields = map.iter();
                    let field = fields.find(|(name, _)| name.eq_ignore_ascii_case(wanted))?;
                    field.1.as_str()
                };
                if let (Some(cluster), Some(name)) = (text("cluster"), text("service")) {
                    let cluster = cluster.rsplit('/').next().unwrap_or(cluster);
                    let key = ("ecs".to_owned(), "service".to_owned(), name.to_owned());
                    let all = self.index.by_name.get(&key).map_or(&[][..], Vec::as_slice);
                    let end = format!(":service/{cluster}/{name}");
                    let own = all.iter().filter(|target| self.is_near(target));
                    let own = own.filter(|target| target.id.ends_with(&end));
                    found.extend(own.map(|target| target.id.as_str()));
                }
                map.values().for_each(|one| self.services_in(one, found));
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }

    /// `kind` can name another service, such as `sqs/queue`.
    pub(super) fn named(self, service: &str, kind: &str, name: &str) -> Vec<&'a str> {
        let (service, kind) = kind.split_once('/').unwrap_or((service, kind));
        let id = |name: &str| {
            let key = (service.to_owned(), kind.to_owned(), name.to_owned());
            let target = self.only(self.index.by_name.get(&key)?)?;
            (service == "s3" || self.is_near(target)).then_some(target.id.as_str())
        };
        // Some settings take another way to write it. An ID says by itself which region it is in.
        let by_ref = || {
            let id = self.by_ref(name)?;
            let key = (service.to_owned(), kind.to_owned(), id.to_owned());
            self.index.by_name.contains_key(&key).then_some(id)
        };
        // DNS names can have a dot at the end, and ARNs of log groups an `:*`.
        id(name)
            .or_else(|| id(name.strip_suffix('.').or_else(|| name.strip_suffix(":*"))?))
            .or_else(by_ref)
            .into_iter()
            .collect()
    }

    /// The resources of this type that call themselves `text` in a setting. Here that can be several,
    /// such as all log groups that count into one metric.
    pub(super) fn by_setting(
        self,
        service: &str,
        kind: &str,
        by: &NamedBy,
        text: &str,
    ) -> Vec<&'a str> {
        let (service, kind) = kind.split_once('/').unwrap_or((service, kind));
        let known = self
            .index
            .by_setting
            .get(&(format!("{service}/{kind}"), by.clone()));
        let found = known.and_then(|known| known.get(text));
        let found = found.map_or(&[][..], Vec::as_slice).iter();
        found
            .filter(|target| self.is_near(target))
            .map(|target| target.id.as_str())
            .collect()
    }

    /// What has the longest start of `text` up to a `/` as one of its refs, such as the rule for all
    /// images below `<registry>/docker-hub/`.
    pub(super) fn above(self, text: &str) -> Option<&'a str> {
        let text = &*plain_registry(text);
        let mut ends = text.rmatch_indices('/');
        ends.find_map(|(at, _)| self.by_ref(text.get(..=at)?))
    }

    /// Whether several have this name here, so that [`Self::named`] finds none of them.
    pub(super) fn is_shared(self, service: &str, kind: &str, name: &str) -> bool {
        let (service, kind) = kind.split_once('/').unwrap_or((service, kind));
        let key = (service.to_owned(), kind.to_owned(), name.to_owned());
        let all = self.index.by_name.get(&key).map_or(&[][..], Vec::as_slice);
        all.iter().filter(|target| self.is_near(target)).count() > 1
    }

    /// The IDs that `text` points to. A policy can use wildcards, and can name something inside
    /// a resource, such as the objects in a bucket. Returns nothing if a wildcard matches too
    /// many.
    pub(super) fn resolve(self, text: &str, arns_only: bool) -> Vec<&'a str> {
        // API Gateway puts the ARN of a function inside a longer one.
        let text = self.innermost(text);
        let exact = self
            .exact(text)
            .filter(|_| !arns_only || self.index.ids.contains_key(text));
        if let Some(id) = exact {
            return vec![id];
        }
        if !text.starts_with("arn:") {
            return self.image(text).into_iter().collect();
        }
        if let Some(behind) = behind_api_gateway(text) {
            return self.resolve(&behind, arns_only);
        }
        let mut matches = self.matching(text, false);
        if matches.is_empty() && !arns_only && text.split(':').nth(2) == Some("secretsmanager") {
            // AWS adds six characters to the name. Calls accept an ARN without them, but a policy with
            // one is about nothing, because IAM compares the whole text.
            matches = self.matching(&format!("{text}-??????"), false);
        }
        if let Some((id, _)) = named_by_id(text).filter(|_| matches.is_empty()) {
            // The ARN says in which region the name counts.
            let region = text.split(':').nth(3).filter(|region| !region.is_empty());
            let there = Lookup {
                index: self.index,
                region: region.unwrap_or(self.region),
            };
            matches.extend(there.exact(id));
        }
        // `arn:aws:s3:::bucket/*` is inside `arn:aws:s3:::bucket`.
        let mut rest = text;
        // The name of a log group is often a path, and what is below it is another group.
        let ends: &[char] = if text.split(':').nth(2) == Some("logs") {
            &[':']
        } else {
            &[':', '/']
        };
        while matches.is_empty()
            && let Some(end) = rest.rfind(ends)
        {
            rest = &rest[..end];
            // An ARN has five colons before the name. With fewer, no name is left.
            if rest.matches(':').count() < 5 {
                break;
            }
            matches = self.matching(rest, true);
        }
        // What is below an API is about it, also if the pattern fits its stages, which are in the copy.
        if !matches.is_empty()
            && let Some(api) = api_above(text)
        {
            // The plan gives no parts to an API. A wildcard for it also fits all its stages.
            for id in self.matching(&api, false) {
                if !matches.contains(&id) && !id.contains("/stages/") {
                    matches.push(id);
                }
            }
        }
        if matches.len() > MAX_MATCHES {
            matches.clear();
        }
        matches
    }

    /// What an address of S3, SQS or Cognito means that has the name in its path, from its host and the
    /// first two parts of the path: `s3.us-east-1.amazonaws.com/<bucket>`,
    /// `queue.amazonaws.com/<account>/<queue>` and `cognito-idp.us-east-1.amazonaws.com/<pool>`.
    pub(super) fn by_path(self, [host, first, second]: [&str; 3]) -> Vec<&'a str> {
        let host = host.to_ascii_lowercase();
        let Some(host) = host.strip_suffix(".amazonaws.com") else {
            return Vec::new();
        };
        let labels: Vec<&str> = host.split('.').collect();
        let region = match labels[..] {
            ["s3", ..] if labels.len() <= 3 => return self.named("s3", "bucket", first),
            [one] if one.starts_with("s3-") => return self.named("s3", "bucket", first),
            // Below this, there is more about the pool, such as its keys.
            ["cognito-idp" | "issuer-cognito-idp", _] => {
                let pool = self.exact(&format!("https://{host}.amazonaws.com/{first}"));
                return pool.into_iter().collect();
            }
            // The oldest ones have no region.
            ["queue"] => "us-east-1",
            ["sqs", region] | [region, "queue"] => region,
            _ => return Vec::new(),
        };
        let arn = format!("arn:aws:sqs:{region}:{first}:{second}");
        self.exact(&arn).into_iter().collect()
    }

    /// The repository of an image, such as `host/name:tag` or `host/name@sha256:...`.
    fn image(self, text: &str) -> Option<&'a str> {
        let text = plain_registry(text.split('@').next()?);
        let (host, name) = text.split_once('/')?;
        let name = name.split(':').next()?;
        self.exact(&format!("{host}/{name}"))
    }

    /// The IDs that fit `pattern`, or one more than the limit if there are too many.
    pub(super) fn matching(self, pattern: &str, only_with_parts: bool) -> Vec<&'a str> {
        let plain = |text: &str| text.find(['*', '?']).unwrap_or(text.len());
        // With `*` as the region, everything of the service starts like the pattern. So this looks in
        // each region that has something.
        let starts = match head(pattern).filter(|head| is_any_region(head)) {
            Some(any) => {
                let start = &any[..plain(any)];
                let heads = self.index.heads.range(start.to_owned()..);
                let heads = heads.take_while(|one| one.starts_with(start));
                let heads = heads.filter(|one| glob(any.as_bytes(), one.as_bytes()));
                let name = &pattern[any.len()..];
                let name = &name[..plain(name)];
                heads.map(|one| format!("{one}{name}")).collect()
            }
            None => vec![pattern[..plain(pattern)].to_owned()],
        };
        let ids = starts.into_iter().flat_map(|start| {
            let ids = self.index.ids.range(start.clone()..);
            ids.take_while(move |(id, _)| id.starts_with(&start))
        });
        ids.filter(|(_, has_parts)| **has_parts || !only_with_parts)
            .map(|(id, _)| id.as_str())
            .filter(|id| glob(pattern.as_bytes(), id.as_bytes()))
            .take(MAX_MATCHES + 1)
            .collect()
    }
}

/// The ARN of the API that `text` is below, unless it only names stages.
fn api_above(text: &str) -> Option<String> {
    let (start, path) = text.split_once("::/")?;
    let mut names = path.split('/');
    let (kind, id, part) = (names.next()?, names.next()?, names.next()?);
    let is_api = start.split(':').nth(2) == Some("apigateway")
        && ["restapis", "apis"].contains(&kind)
        && part != "stages";
    is_api.then(|| format!("{start}::/{kind}/{id}"))
}

/// An ARN up to its name. Nothing if it has fewer parts.
fn head(arn: &str) -> Option<&str> {
    let (end, _) = arn.match_indices(':').nth(4)?;
    arn.get(..=end)
}

/// Whether only the region is `*`, and the other parts are as in a real ARN. A `*` also fits a `:`, so with
/// one as the account too, the parts of a pattern need not be those of the ARN.
fn is_any_region(head: &str) -> bool {
    let parts: Vec<&str> = head.split(':').collect();
    let [start, partition, service, "*", account, ""] = parts[..] else {
        return false;
    };
    let others = [start, partition, service];
    let is_plain = others.iter().all(|part| !part.contains(['*', '?']));
    is_plain && account.bytes().all(|b| b.is_ascii_digit())
}
