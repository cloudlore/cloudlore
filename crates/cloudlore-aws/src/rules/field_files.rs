//! What the files in `rules/links`, `rules/sensitive` and `rules/summary` say about fields.

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkRule {
    #[serde(rename = "type")]
    pub(crate) resource: String,
    pub(crate) field: String,
    pub(crate) kind: String,
    /// For policies: other ways to write the resource, such as an alias, do not count.
    #[serde(default)]
    pub(crate) arns_only: bool,
    /// The field holds names of resources of this type, such as `queue`, or `sqs/queue` if it is
    /// in another service.
    pub(crate) names: Option<String>,
    /// The field holds only a part of the ARN. This is the whole one, with `{}` for the part, and
    /// with `{region}` and `{account}` of the resource that has the field.
    pub(crate) arn: Option<String>,
    /// The link goes from the resource in the field to the one that has the field.
    #[serde(default)]
    pub(crate) reverse: bool,
    /// Values that do not name a resource.
    #[serde(default)]
    pub(crate) ignore: Vec<String>,
    /// Fields next to this one that say what the link means, such as the actions of a statement.
    /// The first is shown as it is, the others with their name.
    #[serde(default)]
    pub(crate) detail: Vec<String>,
    /// What the link is for, if there is no `detail`.
    #[serde(default)]
    pub(crate) note: String,
    /// The field holds several IDs in one text, separated by commas.
    #[serde(default)]
    pub(crate) split: bool,
    /// Text in front of the ID, such as `subnet:`.
    #[serde(default)]
    pub(crate) strip: String,
    /// No link if the other resource was not collected, because the field may mean nothing.
    #[serde(default)]
    pub(crate) if_found: bool,
    /// Only counts if this path has a value too.
    pub(crate) when: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LinkFile {
    pub(super) link: Vec<LinkRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SensitiveFile {
    /// Says who checked what. Required, so an empty file is an error and not "nothing to hide".
    #[serde(rename = "note")]
    _note: String,
    pub(super) hide: Vec<HideRule>,
    /// Fields that AWS marks as sensitive and we keep. `cloudlore-plan check` reads the reasons.
    #[serde(default, rename = "keep")]
    _keep: Vec<KeepRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HideRule {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) field: String,
    /// See [`SensitiveField`](cloudlore_core::SensitiveField).
    #[serde(default)]
    pub(super) keep_host: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepRule {
    #[serde(rename = "field")]
    _field: String,
    #[serde(rename = "reason")]
    _reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SummaryFile {
    pub(super) summary: Vec<SummaryRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SummaryRule {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) fields: Vec<String>,
}
