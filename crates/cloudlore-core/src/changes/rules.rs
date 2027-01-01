//! Which fields and types need care when two copies are compared.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::SafeResource;

/// Fields that need care.
#[derive(Clone, Debug, Default)]
pub struct FieldRules {
    /// By service, in lower case. They change without anybody changing a setting.
    pub live: HashMap<String, HashSet<String>>,
    /// The same, but only for resources with such a name.
    pub live_if_named: Vec<LiveIfNamed>,
    /// Lists where the order means something, in lower case. Elsewhere AWS can return any order.
    pub ordered: HashSet<String>,
    /// Service and type, where the ARN ends in a version and not every version is read.
    pub versions: HashSet<String>,
    /// How ARNs start of things that exist all the time, but are only read while something uses them.
    pub only_in_use: Vec<String>,
    /// Services that are read in one region for the whole account. Which one can change.
    pub once: HashSet<String>,
    /// By service and type.
    pub kinds: HashMap<String, KindRules>,
}

/// Fields that change by themselves if AWS made the resource, which only its name tells. AWS ends such
/// a name in a UUID, and people who take the same start do not.
#[derive(Clone, Debug, Default)]
pub struct LiveIfNamed {
    /// Of the resource.
    pub service: String,
    /// How the name starts.
    pub start: String,
    /// In lower case.
    pub fields: HashSet<String>,
}

/// Which calls say what about one type of resource. All names are as in COVERAGE.md.
#[derive(Clone, Debug, Default)]
pub struct KindRules {
    /// Service and call that find it.
    pub found_by: BTreeSet<(String, String)>,
    /// Service and type of the resources that those calls ask about.
    pub found_in: BTreeSet<(String, String)>,
    /// Without these, its ARN is only a guess.
    pub arn_calls: BTreeSet<String>,
    /// The calls that can return its tags.
    pub tag_calls: BTreeSet<String>,
    /// The calls, apart from those that find it, that can return its name.
    pub name_calls: BTreeSet<String>,
}

impl FieldRules {
    pub(super) fn kind(&self, resource: &SafeResource) -> Option<&KindRules> {
        self.kinds.get(&kind_of(resource))
    }

    /// The fields of this one that change without anybody changing a setting, in lower case.
    pub(super) fn live_in(&self, resource: &SafeResource) -> Vec<&HashSet<String>> {
        let by_name = self.live_if_named.iter().filter(|rule| {
            rule.service == resource.service()
                && resource.name().starts_with(rule.start.as_str())
                && ends_in_uuid(resource.name())
        });
        let always = self.live.get(resource.service()).into_iter();
        always.chain(by_name.map(|rule| &rule.fields)).collect()
    }

    /// Every call that must work to find this type, also those that find its parents.
    pub fn finders(&self, kind: &str) -> BTreeSet<&(String, String)> {
        let (mut calls, mut seen) = (BTreeSet::new(), HashSet::new());
        let mut next = vec![kind.to_owned()];
        while let Some(kind) = next.pop() {
            if let Some(rules) = self.kinds.get(&kind) {
                calls.extend(&rules.found_by);
                let parents = rules.found_in.iter();
                next.extend(parents.map(|(service, kind)| format!("{service}/{kind}")));
            }
            seen.insert(kind);
            next.retain(|kind| !seen.contains(kind));
        }
        calls
    }
}

/// Whether a name ends in a hyphen and a UUID, such as `-0f3c...`.
fn ends_in_uuid(name: &str) -> bool {
    let parts: Vec<&str> = name.rsplitn(6, '-').collect();
    let lengths = [12, 4, 4, 4, 8];
    parts.len() > lengths.len()
        && parts.iter().zip(lengths).all(|(part, length)| {
            part.len() == length && part.bytes().all(|c| c.is_ascii_hexdigit())
        })
}

pub(super) fn kind_of(resource: &SafeResource) -> String {
    format!("{}/{}", resource.service(), resource.kind())
}
