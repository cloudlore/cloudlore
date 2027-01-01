//! What happened to each call, and what a copy does not know because of that.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write as _};

use serde_json::{Map, Value};

use crate::SafeText;
use crate::ask::Listed;
use crate::markdown::{cut, sentence, value};
use crate::snapshot::not_read_in;

/// The reason in a row for a call that was not made, because there is nothing to ask about.
pub const NOTHING_TO_ASK: &str = "nothing to ask about";

/// How a call ended. The database has it as text, see `Display`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// AWS gave a whole answer. It can be empty.
    Ok,
    /// AWS answered with an error that only means that the setting is empty.
    NotSet,
    /// AWS did not allow the call.
    Denied,
    /// There is no answer that can be used, for a reason other than permissions.
    Failed,
    /// Something is missing from the answer, such as the last pages of a list.
    Partial,
    /// Not asked on purpose, for some resources.
    Skipped,
    /// The plan leaves this call out, and the reason says why.
    NotSupported,
    /// cloudlore refused to send the call.
    Blocked,
    /// It belongs to a resource that does not exist. Nothing is missing from the copy.
    LeftBehind,
}

impl Status {
    /// True when the answer is known, even if the answer is "nothing is set".
    pub fn is_complete(self) -> bool {
        matches!(self, Self::Ok | Self::NotSet)
    }

    /// True when something is missing that a sync tries to get.
    pub fn is_gap(self) -> bool {
        !self.is_complete()
            && !matches!(self, Self::NotSupported | Self::Skipped | Self::LeftBehind)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ok => "ok",
            Self::NotSet => "not_set",
            Self::Denied => "denied",
            Self::Failed => "failed",
            Self::Partial => "partial",
            Self::Skipped => "skipped",
            Self::NotSupported => "not_supported",
            Self::Blocked => "blocked",
            Self::LeftBehind => "left_behind",
        })
    }
}

/// How much is missing if a call does not work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// One resource, a few items, or nothing.
    One,
    /// A few items of a list that was read to its end. The rest is there.
    Few,
    /// Resources that only this call finds.
    List,
    /// Settings of many resources that another call finds.
    Join,
    /// Most of what the call says. The resources are there, but not what they contain.
    Most,
}

/// What happened to one call, or to one call for one parent resource.
pub struct CoverageRow {
    /// The name that cloudlore has for the service, such as `sqs`.
    pub service: String,
    /// Where the call was sent, or `global`.
    pub region: String,
    /// The name of the call, or `-` if the row is about a resource and no single call.
    pub call: String,
    /// How much is missing from the copy if it did not work.
    pub reach: Reach,
    /// The resource that the call was about. None if it was about the whole service.
    pub parent: Option<SafeText>,
    /// How it ended.
    pub status: Status,
    /// Why, in words for the reader. Can be empty.
    pub reason: SafeText,
    /// How many items a list call returned, or how many resources a detail call was made for.
    pub count: usize,
}

/// How the reason starts for a call that would show more of the account, and that no plan has yet.
pub(crate) const NOT_COLLECTED: &str = "Not collected";
/// Entries in `meta`: what can use something unseen, and the types that a sync reads with the calls
/// that say something about each.
pub(crate) const USE_NOT_READ: &str = "use_not_read";
pub(crate) const TYPES_READ: &str = "types_read";

/// The gaps of one resource that an answer names.
const MAX_GAPS: usize = 10;
/// How long the reasons of an answer can be. Agents pay for each of them.
const MAX_REASONS: usize = 500;
/// The same if they are about something in the copy, and an answer is about few types.
const MAX_REASONS_HERE: usize = 2500;
const FEW_TYPES: usize = 3;
/// The last [rank](Unseen::rank) of reasons that are likely to matter.
const LIKELY: usize = 2;
/// Types that a suggested query names.
const MAX_QUERY_TYPES: usize = 5;

pub(crate) const FOUND_BY: &str = "found_by";

/// What can use a resource without a trace in the copy. From the plans of cloudlore.
#[derive(Default)]
pub(crate) struct Unseen {
    all: Vec<Reason>,
    /// Those with something in the copy.
    services: BTreeSet<String>,
    /// The types that the account has and cloudlore does not read, as far as AWS lists them.
    not_read: BTreeSet<String>,
    /// A copy of an earlier version has the reasons in `meta`, but no table for them.
    pub(crate) has_no_table: bool,
    /// The option that names this copy, if the commands need it.
    pub(crate) from: Option<String>,
}

/// The first sentence, if there is more. The dot of `1.2` or `e.g.` does not end one.
fn first_sentence(text: &str) -> Option<&str> {
    let ends = text.match_indices(". ").map(|(at, _)| at + 1);
    ends.map(|end| text.split_at(end))
        .find(|(_, after)| after.trim_start().starts_with(char::is_uppercase))
        .map(|(start, _)| start)
}

/// Behind "Not read:", the first words of these say nothing new.
fn without_status(text: &str) -> &str {
    let status = [
        "Not collected yet. ",
        "Not collected. ",
        "Never collected. ",
        "Blocked. ",
    ];
    let rest = status.iter().find_map(|status| text.strip_prefix(status));
    rest.filter(|rest| !rest.is_empty()).unwrap_or(text)
}

/// Without types, a reason is about all of them. An earlier version only wrote the reasons, and a
/// later one did not write the last two.
#[derive(Default)]
struct Reason {
    types: Vec<String>,
    text: String,
    service: Option<String>,
    /// Something is left out of what the copy has. Otherwise nobody made the call.
    is_limit: bool,
    /// The types of what is left out, or that it is a part of.
    about: Vec<String>,
    /// Many accounts have this.
    is_often: bool,
}

impl Unseen {
    /// `kinds` are the types with something in the copy, and `listed` is what AWS names besides them.
    pub(crate) fn read(
        text: Option<&str>,
        not_read: Option<&str>,
        kinds: &BTreeSet<String>,
        gaps: &Gaps,
        listed: &Listed,
    ) -> Self {
        let Some(text) = text else {
            return Self::default();
        };
        let one = |entry: &Value| {
            if let Value::String(reason) = entry {
                Some(Reason {
                    text: reason.clone(),
                    ..Reason::default()
                })
            } else {
                let list = |name| -> Option<Vec<String>> {
                    let all = entry.get(name)?.as_array()?.iter();
                    all.map(|one| one.as_str().map(str::to_owned)).collect()
                };
                let service = entry.get("service").and_then(Value::as_str);
                Some(Reason {
                    types: list("types")?,
                    text: entry.get("reason")?.as_str()?.to_owned(),
                    service: service.map(str::to_owned),
                    is_limit: entry.get("is_limit") == Some(&Value::Bool(true)),
                    about: list("about").unwrap_or_default(),
                    is_often: entry.get("often") == Some(&Value::Bool(true)),
                })
            }
        };
        let all = serde_json::from_str(text)
            .ok()
            .and_then(|all: Value| all.as_array()?.iter().map(one).collect::<Option<Vec<_>>>());
        let mut all: Vec<Reason> = all.unwrap_or_else(|| {
            let reason = "This copy says that some use was not read, but not in a way that this \
                          version of cloudlore understands.";
            vec![Reason {
                text: reason.to_owned(),
                ..Reason::default()
            }]
        });
        // Nothing is left out of a thing that the account does not have.
        let is_none =
            |kind: &String| !kinds.contains(kind) && gaps.has_none(kind) && !listed.has(kind);
        all.retain(|reason| reason.about.is_empty() || !reason.about.iter().all(is_none));
        let service = |kind: &String| kind.split('/').next().unwrap_or(kind).to_owned();
        Self {
            all,
            services: kinds.iter().map(service).collect(),
            not_read: not_read_in(not_read).into_keys().collect(),
            has_no_table: false,
            from: None,
        }
    }

    /// The reasons that fit a type, which is `<service>/<type>`.
    pub(crate) fn about(&self, kind: &str) -> Vec<&str> {
        let reasons = self.fitting(kind).into_iter();
        reasons.map(|reason| reason.text.as_str()).collect()
    }

    fn fitting(&self, kind: &str) -> Vec<&Reason> {
        let fits = |types: &[String]| types.is_empty() || types.iter().any(|one| one == kind);
        let all = self.all.iter();
        all.filter(|reason| fits(&reason.types)).collect()
    }

    /// The lower, the more a reason says about this copy.
    fn rank(&self, reason: &Reason) -> usize {
        let service = reason.service.as_ref();
        let is_here = service.is_some_and(|service| self.services.contains(service));
        match (is_here, reason.is_limit, reason.is_often) {
            _ if reason.about.iter().any(|kind| self.not_read.contains(kind)) => 0,
            (true, true, _) => 1,
            (true, false, true) => LIKELY,
            (true, false, false) => LIKELY + 1,
            // What is left out of something that was read says more than what nobody read at all.
            _ if !reason.text.starts_with(NOT_COLLECTED) => LIKELY + 2,
            _ => LIKELY + 3,
        }
    }

    /// The reasons that fit one of these types, a line for each. If there are many, how to get the
    /// rest.
    pub(crate) fn lines(&self, kinds: &BTreeSet<String>, name_types: bool) -> String {
        let mut reasons: Vec<(&str, usize, Vec<&str>)> = Vec::new();
        for kind in kinds {
            for reason in self.fitting(kind) {
                let (text, rank) = (reason.text.as_str(), self.rank(reason));
                match reasons.iter_mut().find(|(known, ..)| *known == text) {
                    Some((_, best, types)) => {
                        *best = rank.min(*best);
                        if !types.contains(&kind.as_str()) {
                            types.push(kind);
                        }
                    }
                    None => reasons.push((text, rank, vec![kind])),
                }
            }
        }
        reasons.sort_by_key(|(_, rank, _)| *rank);
        let about: BTreeSet<&str> = reasons
            .iter()
            .flat_map(|(.., types)| types)
            .copied()
            .collect();
        let is_about_few = about.len() <= FEW_TYPES;
        let names = |types: &[&str]| {
            let types: Vec<String> = types.iter().map(|kind| value(kind)).collect();
            types.join(", ")
        };
        let is_long = reasons.iter().map(|(text, ..)| text.len()).sum::<usize>() > MAX_REASONS;
        let mut cut: BTreeSet<&str> = BTreeSet::new();
        let mut text = String::new();
        let mut rest = reasons.as_slice();
        while let [(reason, rank, types), after @ ..] = rest {
            let max = if *rank <= LIKELY && is_about_few {
                MAX_REASONS_HERE
            } else {
                MAX_REASONS
            };
            let reason = without_status(reason);
            // The start says what was not read. See `rules/plan`.
            let start = first_sentence(reason).filter(|_| is_long);
            let reason = match start {
                Some(start) => format!("{} ...", sentence(start)),
                None => sentence(reason),
            };
            if !text.is_empty() && text.len() + reason.len() > max {
                break;
            }
            if start.is_some() {
                cut.extend(types);
            }
            let _ = if types.len() == kinds.len() && !name_types {
                writeln!(text, "Not read: {reason}")
            } else {
                writeln!(text, "Not read, for {}: {reason}", names(types))
            };
            rest = after;
        }
        if rest.is_empty() {
            if !cut.is_empty() {
                let types: Vec<&str> = cut.into_iter().collect();
                let _ = writeln!(text, "In full: {}", self.command(&types));
            }
        } else {
            let types: BTreeSet<&str> =
                rest.iter().flat_map(|(.., types)| types).copied().collect();
            let types: Vec<&str> = types.into_iter().collect();
            // It also has to return what was cut above.
            let all: BTreeSet<&str> = types.iter().copied().chain(cut).collect();
            let command = self.command(&all.into_iter().collect::<Vec<_>>());
            let _ = writeln!(
                text,
                "And {} more {} for {}: {command}",
                rest.len(),
                if rest.len() == 1 { "reason" } else { "reasons" },
                names(&types)
            );
        }
        text
    }

    fn command(&self, types: &[&str]) -> String {
        let from = self.from.as_deref().unwrap_or_default();
        format!("`cloudlore sql \"{}\"{from}`", self.query(types))
    }

    /// Gets all reasons for these types. One row for each reason, because `sql` shows only so many.
    fn query(&self, types: &[&str]) -> String {
        if self.has_no_table {
            return "SELECT r.value FROM meta m, json_each(m.value) r WHERE m.key = 'use_not_read'"
                .to_owned();
        }
        let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_');
        let is_plain = types.iter().all(|kind| kind.chars().all(is_plain));
        let names: Vec<String> = types.iter().map(|kind| format!("'{kind}'")).collect();
        let filter = if is_plain && types.len() <= MAX_QUERY_TYPES {
            format!(" WHERE type IN ({}, '*')", names.join(", "))
        } else {
            String::new()
        };
        if types.len() == 1 {
            return format!("SELECT reason FROM use_not_read{filter}");
        }
        format!(
            "SELECT reason, group_concat(type, ', ') AS types FROM use_not_read{filter} \
             GROUP BY reason ORDER BY min(rowid)"
        )
    }

    /// Each type with a reason. The type is `*` if it is about all.
    pub(crate) fn rows(&self) -> impl Iterator<Item = (&str, &str)> {
        self.all.iter().flat_map(|reason| {
            let all = reason.types.is_empty().then_some("*");
            let types = reason.types.iter().map(String::as_str).chain(all);
            types.map(move |kind| (kind, reason.text.as_str()))
        })
    }
}

/// The types that a sync reads, with the calls about each. Nothing if the copy does not say.
fn types_read(text: Option<&str>) -> Option<BTreeMap<String, Vec<String>>> {
    serde_json::from_str(text?).ok()
}

/// A call that did not work, or not fully.
#[derive(Clone)]
pub(crate) struct Gap {
    pub(crate) region: String,
    pub(crate) call: String,
    pub(crate) status: String,
    pub(crate) reason: String,
}

/// The gaps of a copy, by what they are about.
#[derive(Default)]
pub(crate) struct Gaps {
    /// By the ID of the resource that a call was for.
    of_resource: HashMap<String, Vec<Gap>>,
    /// The others, by service.
    of_service: HashMap<String, Vec<Gap>>,
    /// Service and call of all of them.
    failed: HashSet<(String, String)>,
    /// Where each service was asked.
    asked: HashSet<(String, String)>,
    types: Option<BTreeMap<String, Vec<String>>>,
    /// The calls, as `<service>:<call>`, that find each type and what it is a part of. An earlier
    /// version did not write them down.
    found_by: BTreeMap<String, Vec<String>>,
}

/// The gaps of one resource.
#[derive(Default)]
pub(crate) struct OwnGaps<'a> {
    pub(crate) sure: Vec<&'a Gap>,
    /// The copy does not say which types these calls are about.
    pub(crate) maybe: Vec<&'a Gap>,
}

impl OwnGaps<'_> {
    /// Up to two lines, with `start` before each.
    pub(crate) fn lines(&self, start: &str) -> String {
        let mut text = String::new();
        for (title, gaps) in [
            ("NOT READ for this resource, so unknown", &self.sure),
            ("Did not work, and may be about this resource", &self.maybe),
        ] {
            let shown = gaps.iter().take(MAX_GAPS).map(|gap| {
                let what = format!("{} {}", value(&gap.call), value(&gap.status));
                if gap.reason.is_empty() {
                    what
                } else {
                    format!("{what} ({})", sentence(&cut(&gap.reason, 300)))
                }
            });
            let mut shown: Vec<String> = shown.collect();
            if gaps.len() > MAX_GAPS {
                shown.push(format!("{} more, see COVERAGE.md", gaps.len() - MAX_GAPS));
            }
            if !shown.is_empty() {
                let _ = writeln!(text, "{start}{title}: {}", shown.join(", "));
            }
        }
        text
    }
}

impl Gaps {
    /// With the entries `types_read` and `found_by` of `meta`.
    pub(crate) fn new(types: Option<&str>, found_by: Option<&str>) -> Self {
        Self {
            types: types_read(types),
            found_by: types_read(found_by).unwrap_or_default(),
            ..Self::default()
        }
    }

    pub(crate) fn asked(&mut self, service: &str, region: &str) {
        self.asked.insert((service.to_owned(), region.to_owned()));
    }

    pub(crate) fn add(&mut self, service: &str, parent: Option<&str>, gap: Gap) {
        self.failed.insert((service.to_owned(), gap.call.clone()));
        let all = match parent {
            Some(parent) => self.of_resource.entry(parent.to_owned()),
            None => self.of_service.entry(service.to_owned()),
        };
        all.or_default().push(gap);
    }

    pub(crate) fn types(&self) -> Option<&BTreeMap<String, Vec<String>>> {
        self.types.as_ref()
    }

    /// Whether resources of a type can be missing. `kind` is `<service>/<type>`.
    pub(crate) fn may_miss(&self, kind: &str) -> bool {
        let found_by = self.found_by.get(kind).filter(|calls| !calls.is_empty());
        if let Some(found_by) = found_by {
            let is_one = |(service, call): &(String, String)| {
                let is_it =
                    |one: &String| one.split_once(':') == Some((service.as_str(), call.as_str()));
                found_by.iter().any(is_it)
            };
            return self.failed.iter().any(is_one);
        }
        let calls = self.types.as_ref().and_then(|types| types.get(kind));
        let calls = calls.filter(|calls| !calls.is_empty());
        let service = kind.split('/').next().unwrap_or(kind);
        self.failed.iter().any(|(of, call)| match calls {
            // Another service can be what names a resource, such as a rule and its connection.
            Some(calls) => calls.contains(call),
            None => of == service,
        })
    }

    /// Whether the copy is sure that there are none of a type, if it has none.
    fn has_none(&self, kind: &str) -> bool {
        self.found_by.contains_key(kind) && !self.may_miss(kind)
    }

    pub(crate) fn of(
        &self,
        [service, kind, region, id]: [&str; 4],
        arn: Option<&str>,
        config: &Map<String, Value>,
    ) -> OwnGaps<'_> {
        let mut own = OwnGaps::default();
        for name in [Some(id), arn.filter(|arn| *arn != id)]
            .into_iter()
            .flatten()
        {
            own.sure
                .extend(self.of_resource.get(name).into_iter().flatten());
        }
        let shared = self.of_service.get(service).into_iter().flatten();
        let calls = self.types.as_ref();
        let calls = calls.and_then(|types| types.get(&format!("{service}/{kind}")));
        // Such as a bucket in a region where nobody asked.
        let is_elsewhere = || {
            !self
                .asked
                .contains(&(service.to_owned(), region.to_owned()))
        };
        for gap in shared {
            // It has an answer, so the call only missed something else. A list is what was found
            // for this resource before the call stopped, so it can lack some.
            let answer = config.get(&gap.call);
            let has_answer = answer.is_some_and(|one| !one.is_null() && !one.is_array());
            if has_answer || gap.region != "global" && gap.region != region && !is_elsewhere() {
                continue;
            }
            match calls {
                // The call for a setting of the account writes its name even without an answer.
                _ if answer.is_some() => own.sure.push(gap),
                Some(calls) if calls.contains(&gap.call) => own.sure.push(gap),
                Some(_) => {}
                None => own.maybe.push(gap),
            }
        }
        for list in [&mut own.sure, &mut own.maybe] {
            list.sort_by_key(|gap| (&gap.call, &gap.status, &gap.reason));
            list.dedup_by_key(|gap| (&gap.call, &gap.status, &gap.reason));
        }
        own
    }
}
