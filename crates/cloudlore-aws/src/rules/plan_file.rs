//! What the files in `rules/plan` hold: how to reach a service, and which calls to make.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value};

/// How to reach a service and how to talk to it.
#[derive(Debug, Deserialize)]
pub struct Service {
    /// Our name, such as `elbv2`. IAM can call it something else.
    pub name: String,
    pub(crate) signing_name: String,
    pub(crate) host: String,
    /// Global services have one address, in `us-east-1`.
    #[serde(default)]
    pub(crate) global: bool,
    /// A header that must hold the account number.
    pub(crate) account_header: Option<String>,
    pub(crate) protocol: Protocol,
    #[serde(default)]
    pub(crate) rate: Vec<Rate>,
}

/// How often AWS lets the whole account make these calls, all of them together.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rate {
    pub(crate) calls: Vec<String>,
    pub(crate) per_second: PerSecond,
    /// The name of the quota, if the plan of another service has the other calls that share it.
    pub(crate) shared_as: Option<String>,
}

/// More than 0. AWS has quotas such as 5 in 2 seconds, which is 2.5.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PerSecond(f64);

impl PerSecond {
    pub(crate) fn get(self) -> f64 {
        self.0
    }
}

impl<'de> Deserialize<'de> for PerSecond {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let number = f64::deserialize(deserializer)?;
        // Nothing in AWS's lists is slower than once a minute. So another number is a mistake.
        if (0.01..=100_000.0).contains(&number) {
            Ok(Self(number))
        } else {
            Err(de::Error::custom("per_second is not a possible rate"))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Protocol {
    AwsJson {
        version: String,
        target: String,
    },
    AwsQuery {
        version: String,
        /// Elements that are lists, and what their items are called, if that is not `member`.
        #[serde(default)]
        lists: BTreeMap<String, String>,
        /// Elements that are maps, written as `<entry><key/><value/></entry>`.
        #[serde(default)]
        maps: Vec<String>,
    },
    Ec2Query {
        version: String,
    },
    RestJson,
    RestXml {
        #[serde(default)]
        lists: BTreeMap<String, String>,
        /// Elements that can appear several times without a list around them.
        #[serde(default)]
        repeated: Vec<String>,
    },
}

/// How to make one call and read its answer. All paths start at the answer.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Call {
    #[serde(rename = "call")]
    pub(crate) name: String,
    /// Method and path, for REST services.
    pub(crate) http: Option<String>,
    #[serde(default)]
    pub(crate) input: Map<String, Value>,
    pub(crate) paging: Option<Paging>,
    /// The path of a field that says whether AWS left something out, for a call that has no way to ask
    /// for the rest. Then the answer is a gap.
    pub(crate) has_more: Option<String>,
    /// The whole answer is a JSON document, whatever the service's format. This is its name.
    pub(crate) json_body: Option<String>,
    /// Fields that hold JSON inside a string.
    #[serde(default)]
    pub(crate) json: Vec<String>,
    /// Error codes that mean "nothing is set".
    #[serde(default)]
    pub(crate) not_set: Vec<String>,
    /// Fields that the answer can have next to the list. Without the list, any other field means
    /// that this is not the answer we know, and not that the list is empty.
    #[serde(default)]
    pub(crate) other_fields: Vec<String>,
    /// The fields with the lists that the plan reads. Such an answer can never be empty. Set when
    /// the plan is read.
    #[serde(skip)]
    pub(crate) lists: Vec<String>,
    /// Lists inside the items of another list, which every item has: the outer one and the inner one.
    #[serde(skip)]
    pub(crate) inner_lists: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Paging {
    pub(crate) input: String,
    pub(crate) output: String,
    /// A field that says whether there is more, used to notice a missing `output`.
    pub(crate) more: Option<String>,
    /// More inputs from the last page, where one value does not say where to go on.
    #[serde(default)]
    pub(crate) also: BTreeMap<String, String>,
}

/// A call that finds resources, maybe of several types.
#[derive(Debug, Deserialize)]
pub(crate) struct ListCall {
    #[serde(flatten)]
    pub(crate) call: Call,
    pub(crate) find: Vec<Find>,
    /// Makes the call once for each resource of this type, found by an earlier list call.
    pub(crate) for_each: Option<String>,
    /// The kind of the link from each resource to that one, if no field of the answer shows it.
    pub(crate) parent_link: Option<String>,
    /// Inputs that come from that resource's own list item: input name, then path.
    #[serde(default)]
    pub(crate) bind: BTreeMap<String, String>,
    pub(crate) off: Option<SwitchedOff>,
}

/// A setting of the parent with which AWS refuses the call. So an error is no gap if the parent has
/// it, which its `[[detail]]` call says.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwitchedOff {
    pub(crate) call: String,
    pub(crate) field: String,
    pub(crate) value: String,
    pub(crate) reason: String,
}

/// One type of resource in the answer of a list call. Paths start at the item, and `.` is the
/// item itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Find {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) items: String,
    pub(crate) name: Option<String>,
    /// For the only one of its kind, when AWS gives it no name.
    pub(crate) fixed_name: Option<String>,
    /// Keeps only what comes after the last one of these.
    pub(crate) name_after_last: Option<String>,
    /// Either the path of the ARN, or a template that starts with `arn:`. The template can name
    /// `{region}`, `{account}`, `{owner}`, `{name}` and the inputs that came from the parent.
    pub(crate) arn: Option<String>,
    /// What its ARN looks like, if `arn` does not say so. In both, `{path}` can have a `/` in it
    /// and every other name cannot. Tells which ARNs of `tag:GetResources` are of this type.
    pub(crate) arn_like: Option<String>,
    /// The input with the ARN of the parent, if two parents can each have one with the same ARN. An
    /// ARN that lacks the name of the parent then gets an ID with it. Without an ARN, it is the input
    /// with the name of the parent, which is then always in the ID.
    pub(crate) parent_in_arn: Option<String>,
    /// What the list call leaves out by design. So a missing resource of this type is no mistake.
    pub(crate) leaves_out: Option<String>,
    /// The account that owns it, if it can be shared by another one.
    pub(crate) owner: Option<String>,
    /// A friendlier name, if it is set.
    pub(crate) title: Option<String>,
    /// The region it lives in, if a list call returns those of all regions.
    pub(crate) region: Option<String>,
    /// Other values that point to this resource, such as an ID or an address. Either a path or a
    /// template with `{name}` and `{region}`.
    #[serde(default)]
    pub(crate) refs: Vec<String>,
    /// Host names in `refs` only count if they end like this. The others belong to everyone.
    pub(crate) own_hosts: Option<String>,
    /// A longer ARN means something inside this resource, such as a version of a function.
    #[serde(default)]
    pub(crate) has_parts: bool,
    pub(crate) tags: Option<String>,
    /// Fields that AWS only returns when it left something out.
    #[serde(default)]
    pub(crate) gaps: Vec<String>,
}

impl Find {
    /// What the ARNs of this type look like. Nothing if AWS gives it no ARN.
    pub(crate) fn shape(&self) -> Option<&str> {
        let template = self.arn.as_deref().filter(|arn| arn.starts_with("arn:"));
        self.arn_like.as_deref().or(template)
    }
}

/// Asks about several resources in one request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Batch {
    pub(crate) input: String,
    /// What to put into the input, from the resource's own list item.
    pub(crate) path: String,
    pub(crate) size: usize,
}

/// Resources that a field of other resources names, and that no list call returned.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Also {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// `rule` or, if it is in another service, `events/rule`. Then that service is read first.
    pub(crate) from: String,
    /// Holds the ARN.
    pub(crate) field: String,
}

/// A field of other resources that picks one version of a resource, by its number. The call does not
/// return every version, so it is a gap if that one is missing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VersionUse {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// The `[[join]]` with the versions, and the field that holds the number of each.
    pub(crate) call: String,
    pub(crate) number: String,
    /// As in [`Also`].
    pub(crate) from: String,
    /// Holds the two fields below.
    pub(crate) field: String,
    /// One of the `refs` of the resource.
    pub(crate) id: String,
    /// The number. It names no fixed version if it is missing or starts with `$`.
    pub(crate) version: String,
}

/// A call whose items belong to resources that were already found.
#[derive(Debug, Deserialize)]
pub(crate) struct JoinCall {
    #[serde(flatten)]
    pub(crate) call: Call,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) items: String,
    /// The field of an item that holds the resource's ARN or another of its `refs`. It is a gap if
    /// an item has none, unless `no_key` says why that is normal.
    pub(crate) key: String,
    pub(crate) no_key: Option<String>,
    /// A better name for the resource, and the prefix to remove from it.
    pub(crate) name: Option<String>,
    pub(crate) name_prefix: Option<String>,
    pub(crate) title: Option<String>,
    /// Without this, one request covers everything.
    pub(crate) batch: Option<Batch>,
    /// Inputs that must be the same as in the list call that found the resource.
    #[serde(default)]
    pub(crate) same: Vec<String>,
    /// There is one item for each resource, so it is not stored as a list.
    #[serde(default)]
    pub(crate) single: bool,
    /// Each resource has at least one item, so it is a gap if there is none.
    #[serde(default)]
    pub(crate) every: bool,
    /// Deleting the resource does not delete these items. Fields that tell such an item apart.
    #[serde(default)]
    pub(crate) left_behind: Vec<String>,
    pub(crate) tags: Option<String>,
    #[serde(default)]
    pub(crate) refs: Vec<String>,
    #[serde(default)]
    pub(crate) gaps: Vec<String>,
}

/// A call made once for each resource of a type.
#[derive(Debug, Deserialize)]
pub(crate) struct DetailCall {
    #[serde(flatten)]
    pub(crate) call: Call,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// Inputs that come from the list call's item: input name, then path. `{arn}` is the ARN and
    /// `{name}` the name that the list call gave it.
    pub(crate) bind: BTreeMap<String, String>,
    /// The name of an earlier detail call for the same type. The paths in `bind` then start at its
    /// answer, and a resource where one of them leads nowhere has nothing to ask for.
    pub(crate) after: Option<String>,
    /// Inputs that must be the same as in the list call that found the resource.
    #[serde(default)]
    pub(crate) same: Vec<String>,
    pub(crate) arn: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) tags: Option<String>,
    /// This call only reads tags, and `tag:GetResources` can return them for many resources of
    /// this service at once.
    pub(crate) bulk_tags: Option<String>,
    /// The name to store the answer under, if the same call is made twice with other inputs.
    pub(crate) save_as: Option<String>,
    /// The field with the list, if the answer is one. Every call with pages has it.
    pub(crate) list: Option<String>,
    /// As in [`Find`], but only paths, from the start of the answer.
    #[serde(default)]
    pub(crate) refs: Vec<String>,
}

impl DetailCall {
    pub(crate) fn stored_as(&self) -> &str {
        self.save_as.as_deref().unwrap_or(&self.call.name)
    }
}

/// Resources that the detail calls are not made for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoDetail {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    /// Both must fit, and one that is left out fits everything. A test refuses a rule with neither.
    #[serde(default)]
    pub(crate) name_prefix: String,
    #[serde(default)]
    pub(crate) arn_prefix: String,
    pub(crate) reason: String,
}

/// A `[[limit]]`, which an answer leaves out although the call works, or a `[[skip]]`, a read call we
/// know about and do not make.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeftOut {
    pub(crate) call: String,
    pub(crate) reason: String,
    /// The types that it can use, such as `iam/role`.
    #[serde(default)]
    pub(crate) hides_use: Vec<String>,
    /// The types of what is left out, or that it is a part of. If the account has some that are not
    /// read, this reason comes first. If all are read and there are none, nothing is left out.
    #[serde(default)]
    pub(crate) about: Vec<String>,
    /// Many accounts have this, so its reason comes before the others.
    #[serde(default)]
    pub(crate) often: bool,
}
