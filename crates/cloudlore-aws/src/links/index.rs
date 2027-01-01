//! Finds the resource that a name, an ID, an address or an ARN stands for.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use cloudlore_core::glob;
use serde_json::Value;

use super::arn::{behind_api_gateway, innermost, named_by_id, plain_host};
use super::{Found, GLOBAL, each_text};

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
                for other in std::iter::once(other.clone()).chain(plain_host(other)) {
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
        let ids = all
            .iter()
            .map(|found| (found.resource.id(), found.has_parts))
            .collect();
        Self {
            by_ref,
            by_name,
            ids,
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
            let named = |(service, kind): &(&str, &str)| self.named(service, kind, name);
            found.extend(NAMED_IN_SETTINGS.iter().flat_map(named));
            let hinted = NAMED_WITH_HINT
                .iter()
                .filter(|(hint, ..)| lower.contains(hint) && !is_longer(hint));
            found.extend(hinted.flat_map(|(_, service, kind)| self.named(service, kind, name)));
        }
        found
    }

    /// `kind` can name another service, such as `sqs/queue`.
    pub(super) fn named(self, service: &str, kind: &str, name: &str) -> Vec<&'a str> {
        let (service, kind) = kind.split_once('/').unwrap_or((service, kind));
        let id = |name: &str| {
            let key = (service.to_owned(), kind.to_owned(), name.to_owned());
            let target = self.only(self.index.by_name.get(&key)?)?;
            (service == "s3" || self.is_near(target)).then_some(target.id.as_str())
        };
        // DNS names can have a dot at the end.
        id(name)
            .or_else(|| id(name.strip_suffix('.')?))
            .into_iter()
            .collect()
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
        let text = innermost(text);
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
            for id in self.matching(&api, true) {
                if !matches.contains(&id) {
                    matches.push(id);
                }
            }
        }
        if matches.len() > MAX_MATCHES {
            matches.clear();
        }
        matches
    }

    /// What an address of S3 or SQS means that has the name in its path, from its host and the first
    /// two parts of the path: `s3.us-east-1.amazonaws.com/<bucket>` and
    /// `queue.amazonaws.com/<account>/<queue>`.
    pub(super) fn by_path(self, [host, first, second]: [&str; 3]) -> Vec<&'a str> {
        let host = host.to_ascii_lowercase();
        let Some(host) = host.strip_suffix(".amazonaws.com") else {
            return Vec::new();
        };
        let labels: Vec<&str> = host.split('.').collect();
        let region = match labels[..] {
            ["s3", ..] if labels.len() <= 3 => return self.named("s3", "bucket", first),
            [one] if one.starts_with("s3-") => return self.named("s3", "bucket", first),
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
        let text = text.split('@').next()?;
        let (host, name) = text.split_once('/')?;
        let name = name.split(':').next()?;
        self.exact(&format!("{host}/{name}"))
    }

    /// The IDs that fit `pattern`, or one more than the limit if there are too many.
    fn matching(self, pattern: &str, only_with_parts: bool) -> Vec<&'a str> {
        let start = pattern.split(['*', '?']).next().unwrap_or_default();
        self.index
            .ids
            .range(start.to_owned()..)
            .take_while(|(id, _)| id.starts_with(start))
            .filter(|(_, has_parts)| **has_parts || !only_with_parts)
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
