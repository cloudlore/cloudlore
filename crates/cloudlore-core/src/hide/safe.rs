//! What is left after hiding. The fields are private to this file, so nothing outside of it can build
//! these types or change them.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::Hider;
use super::tags::tag_map;
use crate::markdown::{code_span, cut};
use crate::path::values_at;
use crate::{FoundLink, RawResource};

/// Items of a list, and characters of one item, that a summary shows.
const MAX_ITEMS: usize = 5;
const MAX_ITEM_TEXT: usize = 80;

/// Text that has been scanned for secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeText(String);

impl SafeText {
    /// The text, with `[hidden]` in the place of each secret.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&'static str> for SafeText {
    /// Text from our own source code cannot hold a user's secret.
    fn from(text: &'static str) -> Self {
        Self(text.to_owned())
    }
}

/// A resource with its secrets removed.
#[derive(Debug)]
pub struct SafeResource {
    id: String,
    account: String,
    region: String,
    service: String,
    kind: String,
    name: String,
    arn: Option<String>,
    config: Map<String, Value>,
    tags: Value,
    links: Vec<FoundLink>,
    summary: Vec<(String, String)>,
}

impl SafeResource {
    /// The ARN when AWS gave the resource one of its own, otherwise a stable ID of ours. Links use it.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The 12 digits of the AWS account.
    pub fn account(&self) -> &str {
        &self.account
    }
    /// The region it was found in, by its code, such as `us-east-1`.
    pub fn region(&self) -> &str {
        &self.region
    }
    /// The AWS service by its short name, such as `sqs`.
    pub fn service(&self) -> &str {
        &self.service
    }
    /// What it is within its service, such as `queue`.
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// The name as AWS returned it. It is not scanned for secrets.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The ARN as AWS returned it, not scanned. `None` if the resource has none.
    pub fn arn(&self) -> Option<&str> {
        self.arn.as_deref()
    }
    /// One entry per call, under the name of the call.
    pub fn config(&self) -> &Map<String, Value> {
        &self.config
    }
    /// Always one map of names and values, however the service writes its tags.
    pub fn tags(&self) -> &Value {
        &self.tags
    }
    /// What it refers to, sorted and without doubles. The targets may not be in the copy.
    pub fn links(&self) -> &[FoundLink] {
        &self.links
    }
    /// The main settings, as short labels and values.
    pub fn summary(&self) -> &[(String, String)] {
        &self.summary
    }
}

impl Hider {
    /// Hides the secrets in one text. JSON is read as JSON.
    pub fn text(&self, text: &str) -> SafeText {
        SafeText(self.scan(text).into_owned())
    }

    /// The same for a sentence of ours, where each text from AWS is in a code span of its own.
    ///
    /// A secret can begin in one of them and end in the next, and then the mark between them goes with
    /// it. If that happens twice, a text in the middle would stand there as our own words.
    pub fn sentence(&self, text: &str) -> SafeText {
        let safe = self.scan(text);
        let marks = |text: &str| text.matches('`').count();
        if marks(&safe) == marks(text) {
            SafeText(safe.into_owned())
        } else {
            SafeText(code_span(&safe))
        }
    }

    /// Hides all resources together. A link to one of them is kept as it is, because its name
    /// is in the output anyway, and hiding part of it would break the link.
    pub fn resources(&self, raw: Vec<RawResource>) -> Vec<SafeResource> {
        let ids: HashSet<String> = raw.iter().map(RawResource::id).collect();
        raw.into_iter()
            .map(|resource| self.resource(resource, &ids))
            .collect()
    }

    fn resource(&self, raw: RawResource, ids: &HashSet<String>) -> SafeResource {
        let id = raw.id();
        let config = self.config(&raw);
        let tags = raw
            .tags_path
            .map(|path| tag_map(&config, &path))
            .unwrap_or_default();
        // Everything in `config` is hidden by now, so this cannot show a secret.
        let summary = raw
            .summary
            .iter()
            .filter_map(|path| setting(&config, path))
            .collect();
        let config = match config {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let mut links: Vec<FoundLink> = raw
            .links
            .into_iter()
            .map(|link| FoundLink {
                to_ref: if ids.contains(&link.to_ref) {
                    link.to_ref
                } else {
                    self.scan(&link.to_ref).into_owned()
                },
                source_field: self.scan(&link.source_field).into_owned(),
                detail: self.scan(&link.detail).into_owned(),
                kind: link.kind,
                by_wildcard: link.by_wildcard,
            })
            .collect();
        links.sort();
        links.dedup();

        SafeResource {
            id,
            account: raw.account,
            region: raw.region,
            service: raw.service,
            kind: raw.kind,
            name: raw.name,
            arn: raw.arn,
            config,
            tags: Value::Object(tags),
            links,
            summary,
        }
    }
}

/// The label and short value of one setting. Nothing if it is missing or empty.
fn setting(config: &Value, path: &str) -> Option<(String, String)> {
    let label = path.rsplit('.').find(|step| *step != "*")?;
    let label = label.split('[').next().unwrap_or(label);
    let values: Vec<&Value> = values_at(config, path)
        .into_iter()
        .filter(|value| !value.is_null() && value.as_str() != Some(""))
        .collect();
    if values.is_empty() {
        return None;
    }
    let mut shown: Vec<String> = values
        .iter()
        .take(MAX_ITEMS)
        .map(|value| match value {
            Value::String(text) => cut(text, MAX_ITEM_TEXT).into_owned(),
            other => cut(&other.to_string(), MAX_ITEM_TEXT).into_owned(),
        })
        .collect();
    if values.len() > MAX_ITEMS {
        shown.push(format!("{} more", values.len() - MAX_ITEMS));
    }
    Some((label.to_owned(), shown.join(", ")))
}
