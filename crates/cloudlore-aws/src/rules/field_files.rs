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
    /// with `{region}`, `{account}` and `{name}` of the resource that has the field. `{parent}` is the
    /// last part of the ID of the resource that it was listed for, such as the ID of an API.
    ///
    /// With `named_by`, this is the text to look for and not an ARN.
    pub(crate) arn: Option<String>,
    /// Finds the resources of the type in `names` by one of their settings, and not by their name.
    pub(crate) named_by: Option<NamedBy>,
    /// The other resource has a ref that ends in `/`, and the field holds something below that, such
    /// as an image in a registry. The longest one wins.
    #[serde(default)]
    pub(crate) below: bool,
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
    /// Only counts if this path has a value too. `{arn}` is the ARN of the resource itself.
    pub(crate) when: Option<String>,
    /// Other types that the name can be of, if none of the first has it.
    #[serde(default)]
    pub(crate) or_names: Vec<String>,
    /// Another part of `arn`, which is there as `{with}`.
    pub(crate) with: Option<With>,
}

/// A part of an ARN that is near the field, such as the cluster of a service.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct With {
    /// The start of the path in `field`. Both parts are inside one of these.
    pub(crate) at: String,
    /// Where the other part is, from there
    pub(crate) field: String,
    /// The ARN if there is no other part. Without this, there is no link then.
    pub(crate) or_arn: Option<String>,
}

/// What a resource is called in a setting of its own, such as the metrics that it makes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NamedBy {
    /// Where it is, in the other resource
    pub(crate) at: String,
    /// The text to compare with. In braces, fields at that place, or `{region}` of that resource.
    pub(crate) key: String,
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
