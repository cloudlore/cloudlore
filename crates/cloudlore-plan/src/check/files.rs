//! The rule files, as far as the checks need them. The real reader is in `cloudlore-aws`, and its
//! tests refuse unknown fields.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use toml::{Table, Value};

/// Everything in `rules/` about one service.
#[derive(Debug, Default)]
pub struct Rules {
    pub plan: Plan,
    pub links: Links,
    pub sensitive: Sensitive,
    pub summary: Summaries,
    /// Nothing if there is no file, which is reported by itself
    pub allowlist: Option<Allowlist>,
    pub fixes: Fixes,
}

/// `rules/fixes/inputs.toml`, which is about all services.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixes {
    #[serde(default)]
    pub input: Vec<InputFix>,
    #[serde(default)]
    pub arn: Vec<TypeFix>,
    #[serde(default)]
    pub not_set: Vec<CodeFix>,
    #[serde(default)]
    pub no_tags: Vec<TypeFix>,
}

/// An error that means "nothing is set".
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeFix {
    pub code: String,
    /// With the service, such as `s3:GetBucketPolicy`
    pub call: String,
    /// Which of two entries for the same call
    pub save_as: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeFix {
    /// With the service, such as `ecs/cluster`
    #[serde(rename = "type")]
    pub kind: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputFix {
    /// With the service, such as `ecs:ListClusters`
    pub call: String,
    pub input: String,
    /// Every value that the plan has to send. It can send no other.
    #[serde(default)]
    pub sends: Vec<Value>,
    /// The path in `bind` or `batch` that the value comes from, if AWS does not need the input and
    /// it names no parent
    pub binds: Option<String>,
    /// The plan makes the call twice, and once without this input.
    #[serde(default)]
    pub also_without: bool,
    /// The choices that `sends` does not ask for
    #[serde(default)]
    pub skips: BTreeSet<String>,
    /// A word that the plan has to use where it says what is left out
    pub leaves_out: Option<String>,
    pub reason: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct Plan {
    /// The service. A file with another name is a second plan for it, see [`Plan::with_part`].
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub signing_name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub global: bool,
    #[serde(default)]
    pub limit: Vec<Reason>,
    #[serde(default)]
    pub skip: Vec<Reason>,
    #[serde(default)]
    pub no_detail: Vec<Reason>,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub rate: Vec<Rate>,
    #[serde(default)]
    pub list: Vec<Entry>,
    #[serde(default)]
    pub join: Vec<Entry>,
    #[serde(default)]
    pub detail: Vec<Entry>,
    #[serde(default)]
    pub also: Vec<Also>,
    #[serde(default)]
    pub version: Vec<VersionUse>,
}

/// How often some calls may be made.
#[derive(Debug, Deserialize)]
pub struct Rate {
    pub calls: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Protocol {
    #[serde(default)]
    pub format: String,
    pub version: Option<String>,
    pub target: Option<String>,
    #[serde(default)]
    pub lists: BTreeMap<String, String>,
    #[serde(default)]
    pub repeated: Vec<String>,
    #[serde(default)]
    pub maps: Vec<String>,
}

/// Something that is left out, and why.
#[derive(Debug, Deserialize)]
pub struct Reason {
    /// Of a type, if there is no call
    #[serde(default)]
    pub call: String,
    #[serde(default)]
    pub reason: String,
    /// The types that something left out can use, such as `iam/role`
    pub hides_use: Option<Vec<String>>,
    /// The types of what is left out, or that it is a part of
    #[serde(default)]
    pub about: Vec<String>,
    /// Whether many accounts have it
    #[serde(default)]
    pub often: bool,
}

/// A `[[list]]`, `[[join]]` or `[[detail]]`.
#[derive(Debug, Deserialize)]
pub struct Entry {
    pub call: String,
    pub http: Option<String>,
    #[serde(default)]
    pub input: Table,
    #[serde(default)]
    pub bind: BTreeMap<String, String>,
    /// Of a detail call, the earlier one whose answer `bind` starts at
    pub after: Option<String>,
    #[serde(default)]
    pub same: Vec<String>,
    pub batch: Option<Batch>,
    pub for_each: Option<String>,
    pub parent_link: Option<String>,
    pub off: Option<SwitchedOff>,
    pub paging: Option<Paging>,
    /// The path of a field that says that the answer is not everything
    pub has_more: Option<String>,
    #[serde(default)]
    pub json: Vec<String>,
    pub json_body: Option<String>,
    /// The name to store the answer under, if the call is made twice for a type
    pub save_as: Option<String>,
    #[serde(default)]
    pub not_set: Vec<String>,
    /// What can be next to the lists in the answer
    #[serde(default)]
    pub other_fields: Vec<String>,
    /// Of a detail call, the field with the list
    pub list: Option<String>,
    /// Of a list, one for each type
    #[serde(default)]
    find: Vec<Fields>,
    /// Of the others
    #[serde(flatten)]
    own: Fields,
}

/// A setting of the parent with which AWS refuses a list call.
#[derive(Debug, Deserialize)]
pub struct SwitchedOff {
    pub call: String,
    pub field: String,
    pub reason: String,
}

/// Where things are in an answer. `items` starts at the answer, and the others at one item.
#[derive(Debug, Default, Deserialize)]
pub struct Fields {
    #[serde(rename = "type", default)]
    pub kind: String,
    pub items: Option<String>,
    pub key: Option<String>,
    pub no_key: Option<String>,
    pub name: Option<String>,
    pub arn: Option<String>,
    pub arn_like: Option<String>,
    pub leaves_out: Option<String>,
    pub owner: Option<String>,
    pub title: Option<String>,
    pub region: Option<String>,
    pub tags: Option<String>,
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub gaps: Vec<String>,
    #[serde(default)]
    pub left_behind: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Batch {
    pub input: String,
    pub path: String,
    #[serde(default)]
    pub size: i64,
}

#[derive(Debug, Deserialize)]
pub struct Paging {
    pub input: String,
    pub output: String,
    pub more: Option<String>,
    #[serde(default)]
    pub also: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct Also {
    #[serde(rename = "type")]
    pub kind: String,
    pub from: String,
    pub field: String,
}

/// Says where to find the number of a version, and where others name one.
#[derive(Debug, Deserialize)]
pub struct VersionUse {
    #[serde(rename = "type")]
    pub kind: String,
    pub call: String,
    pub number: String,
    pub from: String,
    pub field: String,
    pub id: String,
    pub version: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct Links {
    #[serde(default)]
    pub link: Vec<TypedField>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Sensitive {
    #[serde(default)]
    pub hide: Vec<TypedField>,
    #[serde(default)]
    pub keep: Vec<Keep>,
}

/// A field of resources of one type. Starts with the name of a call.
#[derive(Debug, Deserialize)]
pub struct TypedField {
    #[serde(rename = "type")]
    pub kind: String,
    pub field: String,
    /// Only links have this.
    #[serde(default)]
    pub detail: Vec<String>,
    /// Only links have this.
    pub when: Option<String>,
    /// Only links have this.
    pub names: Option<String>,
    /// Only links have this.
    #[serde(default)]
    pub or_names: Vec<String>,
    /// Only links have this.
    pub arn: Option<String>,
    /// Only links have this.
    pub with: Option<With>,
    /// Only links have this.
    pub named_by: Option<NamedBy>,
    /// Only links have this.
    #[serde(default)]
    pub below: bool,
}

/// The setting of the other resource that a link finds it by.
#[derive(Debug, Deserialize)]
pub struct NamedBy {
    pub at: String,
    pub key: String,
}

impl NamedBy {
    /// The fields that `key` needs, from the start of the settings.
    pub fn fields(&self) -> impl Iterator<Item = String> {
        let parts = self.key.split('{').skip(1);
        let names = parts.map(|part| part.split('}').next().unwrap_or_default());
        names
            .filter(|name| *name != "region")
            .map(|name| format!("{}.{name}", self.at))
    }
}

/// Another part of the ARN, near the field.
#[derive(Debug, Deserialize)]
pub struct With {
    pub at: String,
    pub field: String,
    pub or_arn: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Keep {
    pub field: String,
    /// Nothing if it is missing, which the real reader refuses
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Summaries {
    #[serde(default)]
    pub summary: Vec<Summary>,
}

#[derive(Debug, Deserialize)]
pub struct Summary {
    #[serde(rename = "type")]
    pub kind: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Allowlist {
    #[serde(default)]
    pub call: Vec<Allowed>,
}

#[derive(Debug, Deserialize)]
pub struct Allowed {
    pub name: String,
    /// What the owner reads before approving the call. Nothing if it is missing, which the real
    /// reader refuses
    pub returns: Option<String>,
    pub http: Option<String>,
}

impl Plan {
    /// Adds the calls of a second plan for the same service, which asks for the same types in another
    /// way. The other rule files are about both.
    pub fn with_part(mut self, part: Self) -> Self {
        self.limit.extend(part.limit);
        self.list.extend(part.list);
        self.join.extend(part.join);
        self.detail.extend(part.detail);
        self
    }

    /// Every call that is made. A call can be in here more than once.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.list.iter().chain(&self.join).chain(&self.detail)
    }

    /// The types of resources that it finds.
    pub fn kinds(&self) -> impl Iterator<Item = &String> {
        let finds = self.list.iter().flat_map(Entry::finds);
        finds
            .map(|find| &find.kind)
            .chain(self.also.iter().map(|also| &also.kind))
    }

    /// Whether some call finds resources of this type.
    pub fn finds(&self, kind: &str) -> bool {
        self.list
            .iter()
            .flat_map(Entry::finds)
            .any(|find| find.kind == kind)
            || self.also.iter().any(|also| also.kind == kind)
    }

    /// Whether the list call for this type gives it an ARN.
    pub fn has_arn(&self, kind: &str) -> bool {
        self.list
            .iter()
            .flat_map(Entry::finds)
            .any(|find| find.kind == kind && find.arn.is_some())
    }
}

impl Entry {
    /// The name that the answer has in a copy, which the other rule files use.
    pub fn stored_as(&self) -> &String {
        self.save_as.as_ref().unwrap_or(&self.call)
    }

    /// What a call stores: a part of the answer for each type.
    pub fn finds(&self) -> &[Fields] {
        if self.find.is_empty() {
            std::slice::from_ref(&self.own)
        } else {
            &self.find
        }
    }
}

impl Fields {
    /// The path from the start of the answer. `.` is the item itself.
    pub fn whole_path(&self, path: &str) -> String {
        match self.items.as_deref().filter(|items| *items != ".") {
            None => path.to_string(),
            Some(items) if path == "." => items.to_string(),
            Some(items) => format!("{items}.{path}"),
        }
    }
}
