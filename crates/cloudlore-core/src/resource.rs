//! What was read from AWS, before anything is hidden.

use serde_json::{Map, Value};

/// A resource as AWS returned it. It may contain secrets, so it has no `Debug` on purpose.
pub struct RawResource {
    /// The number of the account.
    pub account: String,
    /// `global` if it belongs to no region.
    pub region: String,
    /// The name that cloudlore has for the service, such as `sqs`.
    pub service: String,
    /// The type within the service, such as `queue`.
    pub kind: String,
    /// The ID if it has no name.
    pub name: String,
    /// None if AWS gives it no ARN, or the ARN is not known.
    pub arn: Option<String>,
    /// Instead of the ARN, if AWS can give another resource the same one.
    pub unique_id: Option<String>,
    /// One entry per call, under the name of the call.
    pub config: Map<String, Value>,
    /// Where the tags are inside `config`.
    pub tags_path: Option<String>,
    /// What its settings refer to.
    pub links: Vec<FoundLink>,
    /// Paths inside `config` of the settings that matter most. Most important first.
    pub summary: Vec<String>,
}

/// A reference from one resource to another, before we know whether the other was collected.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FoundLink {
    /// What the reference means, such as `assumes_role`.
    pub kind: String,
    /// The ID of the other resource, as [`RawResource::id`] gives it, or a pattern for several.
    pub to_ref: String,
    /// The path of the setting that has the reference, for the reader.
    pub source_field: String,
    /// What the link allows or says, such as the actions of a policy. Can be empty.
    pub detail: String,
    /// The setting only names this resource through a wildcard, as in `jobs-*`. That says what is
    /// allowed, but not that anything uses it.
    pub by_wildcard: bool,
}

impl FoundLink {
    /// Whether the reference has a wildcard or a variable, so it can mean many resources.
    pub(crate) fn is_pattern(&self) -> bool {
        self.to_ref.contains(['*', '?']) || self.to_ref.contains("${")
    }
}

impl RawResource {
    /// The ARN when AWS gave us one of its own, otherwise a stable ID of ours.
    pub fn id(&self) -> String {
        let known = self.unique_id.as_ref().or(self.arn.as_ref());
        known.cloned().unwrap_or_else(|| self.own_id(&self.name))
    }

    /// An ID for something without an ARN. `name` has to tell it apart from others of its type.
    pub fn own_id(&self, name: &str) -> String {
        format!(
            "aws/{}/{}/{}/{}/{name}",
            self.account, self.region, self.service, self.kind
        )
    }
}
