//! Lists resources, also those inside other ones.

use std::collections::{BTreeMap, HashMap, hash_map};

use cloudlore_core::{FoundLink, RawResource, Reach, Status, as_data};
use serde_json::{Map, Value};

use super::CollectError;
use super::answer::{Answer, GONE};
use super::paths::{fill, items, join_path, text_at, texts_at, title, with_parent};
use super::run::{Ask, Entry, Run};
use crate::client::{CallError, is_region};
use crate::links::Found;
use crate::rules::{DetailCall, Find, ListCall, Plan, Service};

/// How many items a gap names.
const NAMED: usize = 3;

/// The ID of the parent that a request is about, and the inputs that came from it. None and empty for
/// a list call without a parent.
type Parent = (Option<String>, Map<String, Value>);

/// Where the items of one answer come from.
struct Asked<'a> {
    region: &'a str,
    /// The ID of the parent, if the call was made for one.
    parent: Option<String>,
    /// The inputs that came from the parent.
    bound: Map<String, Value>,
}

/// All resources of the service so far.
struct Listed<'a> {
    entries: &'a mut Vec<Entry>,
    /// By ID.
    seen: HashMap<String, Seen>,
}

struct Seen {
    /// Its place in `entries`.
    position: usize,
    /// If this list call found it and there is one.
    parent: Option<String>,
}

/// How many items of one type an answer had.
#[derive(Default)]
struct Added {
    readable: usize,
    unreadable: usize,
    /// The first names of those, if they have one. Ready for a reason.
    unreadable_names: Vec<String>,
    /// Of the readable ones, those that were not known yet.
    new: usize,
}

impl Run<'_> {
    /// `ready` are the answers, if this call was made already.
    pub(super) async fn list(
        &mut self,
        plan: &Plan,
        list: &ListCall,
        ready: Option<Vec<Answer>>,
        lists: &BTreeMap<&str, Status>,
        entries: &mut Vec<Entry>,
    ) -> Result<Status, CollectError> {
        let service = &plan.service;
        let call = &list.call;
        let (asks, parents, mut worst) = self.list_asks(service, list, lists, entries);
        if asks.is_empty() {
            self.nothing_to_ask(service, call, worst);
            return Ok(worst);
        }

        let answers = match ready {
            Some(ready) => ready,
            None => self.fetch_all(service, call, &asks).await?,
        };
        let seen = entries.iter().enumerate().map(|(position, entry)| {
            let seen = Seen {
                position,
                parent: None,
            };
            (entry.found.resource.id(), seen)
        });
        let seen = seen.collect();
        let mut listed = Listed { entries, seen };
        for (((parent, bound), ask), answer) in parents.into_iter().zip(&asks).zip(answers) {
            if parent.is_some() && answer.is_gone() {
                self.parent_is_gone(service, list, parent.as_deref());
                continue;
            }
            if let Some(why) = self
                .switched_off(plan, list, &answer, parent.as_deref(), listed.entries)
                .await?
            {
                let (name, reach) = (&call.name, Reach::One);
                self.row(
                    service,
                    name,
                    reach,
                    parent.as_deref(),
                    Status::Skipped,
                    why,
                    0,
                );
                continue;
            }
            let asked = Asked {
                region: &ask.region,
                parent,
                bound,
            };
            let status = self.list_answer(plan, list, asked, answer, &mut listed);
            if !status.is_complete() {
                worst = status;
            }
        }
        Ok(worst)
    }

    /// The requests, the parent that each one is about, and the worst that happened so far. No
    /// requests if there is no parent to ask about.
    fn list_asks(
        &mut self,
        service: &Service,
        list: &ListCall,
        lists: &BTreeMap<&str, Status>,
        entries: &[Entry],
    ) -> (Vec<Ask>, Vec<Parent>, Status) {
        let call = &list.call;
        let mut asks = Vec::new();
        // For each request, the name of the parent and the inputs that came from it.
        let mut parents = Vec::new();
        let mut worst = Status::Ok;
        if let Some(kind) = &list.for_each {
            let status = lists.get(kind.as_str()).copied().unwrap_or(Status::Failed);
            if !status.is_complete() {
                worst = status;
            }
            for entry in entries.iter().filter(|e| e.found.resource.kind == *kind) {
                let Some(bound) = self.bound(service, call, &list.bind, entry, &entry.item) else {
                    worst = Status::Failed;
                    continue;
                };
                let mut input = call.input.clone();
                input.extend(bound.clone());
                asks.push(Ask {
                    region: self.region_of(service, entry),
                    input,
                });
                parents.push((Some(entry.found.resource.id()), bound));
            }
        } else {
            asks.push(self.ask_here(call));
            parents.push((None, Map::new()));
        }
        (asks, parents, worst)
    }

    fn parent_is_gone(&mut self, service: &Service, list: &ListCall, parent: Option<&str>) {
        let status = Status::Partial;
        self.row(
            service,
            &list.call.name,
            Reach::One,
            parent,
            status,
            GONE,
            0,
        );
        // What was in it is gone too, or still listed as if it was there.
        for find in &list.find {
            self.is_incomplete(service, &find.kind);
        }
    }

    /// Adds what is in one answer, and a row about it. Returns how complete it is.
    fn list_answer(
        &mut self,
        plan: &Plan,
        list: &ListCall,
        asked: Asked<'_>,
        answer: Answer,
        listed: &mut Listed<'_>,
    ) -> Status {
        let (service, call) = (&plan.service, &list.call);
        let (mut status, mut reason) = (answer.status, answer.reason);
        let mut count = 0;
        let mut is_much_missing = answer.is_cut_short;
        for find in &list.find {
            let items = items(&answer.value, &find.items);
            let Added {
                readable,
                unreadable,
                unreadable_names,
                new,
            } = self.add_items(plan, list, find, &items, &asked, listed);
            if unreadable > 0 {
                status = Status::Partial;
                reason = format!("some items of type {} could not be read", find.kind);
                let others = unreadable - unreadable_names.len();
                if !unreadable_names.is_empty() {
                    reason = format!("{reason}: {}", unreadable_names.join(", "));
                    if others > 0 {
                        reason = format!("{reason} and {others} more");
                    }
                }
            }
            count += new;
            // What is in it is not asked for either.
            let is_parent = |list: &ListCall| list.for_each.as_ref() == Some(&find.kind);
            is_much_missing |=
                unreadable > readable || unreadable > 0 && plan.list.iter().any(is_parent);
        }
        // The same call can be made for several things, such as each kind of service that scales.
        if let Some(about) = plan.what_differs(list).filter(|_| !status.is_complete()) {
            reason = format!("{reason} (asked with {about})");
        }
        // One item that never works must not block every later sync.
        let reach = if answer.is_unclear {
            Reach::Most
        } else if status == Status::Partial && !is_much_missing {
            Reach::Few
        } else {
            Reach::List
        };
        // One row for all that worked, and one for each that did not.
        let parent = asked.parent.filter(|_| !status.is_complete());
        self.row(
            service,
            &call.name,
            reach,
            parent.as_deref(),
            status,
            &reason,
            count,
        );
        status
    }

    fn add_items(
        &mut self,
        plan: &Plan,
        list: &ListCall,
        find: &Find,
        items: &[&Value],
        asked: &Asked<'_>,
        listed: &mut Listed<'_>,
    ) -> Added {
        let (service, call) = (&plan.service, &list.call);
        let Asked {
            region,
            parent,
            bound,
        } = asked;
        let mut added = Added::default();
        for item in items.iter().copied() {
            let new = self.new_resource(plan, find, item, region, bound);
            let Some((mut found, name)) = new else {
                added.unreadable += 1;
                let name = title(self.hider, item, find.name.as_deref());
                if let Some(name) = name.filter(|_| added.unreadable_names.len() < NAMED) {
                    added.unreadable_names.push(as_data(name));
                }
                continue;
            };
            added.readable += 1;
            match listed.seen.entry(found.resource.id()) {
                hash_map::Entry::Vacant(new) => new.insert(Seen {
                    position: listed.entries.len(),
                    parent: parent.clone(),
                }),
                hash_map::Entry::Occupied(known) => {
                    let Seen {
                        position,
                        parent: known,
                    } = known.get();
                    // From another page or another list call, it can be the same one again. But only
                    // if AWS says the same about it.
                    let is_same = listed.entries.get(*position).is_some_and(|known| {
                        known.found.resource.kind == find.kind && known.item == *item
                    });
                    if !is_same || known.is_some() && known != parent {
                        self.same_arn(&found.resource);
                    }
                    continue;
                }
            };
            added.new += 1;
            self.report_gaps(service, call, &found.resource.id(), item, &find.gaps);
            if let (Some(kind), Some(to_ref)) = (&list.parent_link, parent) {
                found.parent = Some(FoundLink {
                    kind: kind.clone(),
                    to_ref: to_ref.clone(),
                    source_field: format!("the parent in {}", call.name),
                    detail: String::new(),
                    by_wildcard: false,
                });
            }
            found.resource.tags_path = find.tags.as_ref().map(|path| join_path(call, path));
            let config = &mut found.resource.config;
            config.insert(call.name.clone(), item.clone());
            listed.entries.push(Entry {
                found,
                item: item.clone(),
                name,
                parent: bound.clone(),
            });
        }
        added
    }

    /// Whether AWS refused a list call because of a setting of the parent. Then returns why. Asks for
    /// that setting, because the detail calls only come later.
    async fn switched_off<'b>(
        &mut self,
        plan: &Plan,
        list: &'b ListCall,
        answer: &Answer,
        parent: Option<&str>,
        entries: &[Entry],
    ) -> Result<Option<&'b str>, CollectError> {
        let error = answer.error.as_ref();
        let Some(off) = list
            .off
            .as_ref()
            .filter(|_| error.is_some_and(CallError::is_about_the_input))
        else {
            return Ok(None);
        };
        let mut entries = entries.iter();
        let entry = entries.find(|entry| Some(entry.found.resource.id().as_str()) == parent);
        let mut details = plan.detail.iter();
        let detail =
            details.find(|d| d.call.name == off.call && Some(&d.kind) == list.for_each.as_ref());
        let (Some(entry), Some(DetailCall { call, bind, .. })) = (entry, detail) else {
            return Ok(None);
        };
        let Some(bound) = self.bound(&plan.service, call, bind, entry, &entry.item) else {
            return Ok(None);
        };
        let mut input = call.input.clone();
        input.extend(bound);
        let region = self.region_of(&plan.service, entry);
        let asks = [Ask { region, input }];
        let answers = self.fetch_all(&plan.service, call, &asks).await?;
        let is_off =
            |answer: &Answer| text_at(&answer.value, &off.field) == Some(off.value.as_str());
        Ok(answers.iter().any(is_off).then_some(off.reason.as_str()))
    }

    /// Returns nothing if the item has no name or no ARN. Otherwise also returns the name before
    /// any friendlier one.
    fn new_resource(
        &self,
        plan: &Plan,
        find: &Find,
        item: &Value,
        asked: &str,
        parent: &Map<String, Value>,
    ) -> Option<(Found, String)> {
        let service = &plan.service;
        let name = match (&find.name, &find.fixed_name) {
            (Some(path), _) => text_at(item, path)?,
            (None, name) => name.as_deref()?,
        };
        let name = match &find.name_after_last {
            Some(mark) => name.rsplit(mark.as_str()).next().unwrap_or(name),
            None => name,
        };
        let region = match &find.region {
            // It becomes part of a host name and a folder name.
            Some(path) => Some(text_at(item, path)?).filter(|region| is_region(region))?,
            None if service.global => "global",
            None => asked,
        };
        let arn = match find.arn.as_deref() {
            Some(template) if template.starts_with("arn:") => {
                let owner = find.owner.as_ref().and_then(|path| text_at(item, path));
                let arn = fill(template, |wanted| match wanted {
                    "region" => Some(region),
                    "account" => Some(self.reader.account),
                    "owner" => Some(owner.unwrap_or(self.reader.account)),
                    "name" => Some(name),
                    input => parent.get(input)?.as_str(),
                })?;
                Some(arn)
            }
            Some(path) => Some(text_at(item, path)?.to_owned()),
            None => None,
        };
        let holder = find.parent_in_arn.as_ref();
        let holder = holder.and_then(|input| parent.get(input)?.as_str());
        let unique_id = arn
            .as_deref()
            .zip(holder)
            .and_then(|(arn, holder)| with_parent(arn, holder));
        let title = title(self.hider, item, find.title.as_deref());
        // A reference can be a template too, such as the address of a bucket.
        let (templates, paths): (Vec<_>, Vec<_>) = find
            .refs
            .iter()
            .map(String::as_str)
            .partition(|text| text.contains('{'));
        let mut refs = texts_at(item, &paths);
        if let Some(end) = &find.own_hosts {
            refs.retain(|text| !text.contains('.') || text.ends_with(end.as_str()));
        }
        refs.extend(templates.into_iter().filter_map(|template| {
            fill(template, |wanted| match wanted {
                "region" => Some(region),
                "name" => Some(name),
                "account" => Some(self.reader.account),
                _ => None,
            })
        }));
        // Then other settings only name it by its ARN.
        refs.extend(arn.clone().filter(|_| unique_id.is_some()));
        let mut resource = RawResource {
            account: self.reader.account.to_owned(),
            region: region.to_owned(),
            service: service.name.clone(),
            kind: find.kind.clone(),
            name: title.unwrap_or(name).to_owned(),
            arn,
            unique_id,
            config: Map::new(),
            tags_path: None,
            links: Vec::new(),
            summary: plan.summary.get(&find.kind).cloned().unwrap_or_default(),
        };
        if resource.arn.is_none() {
            // Two can have the same title, or the same name in two parents.
            resource.unique_id = match holder {
                Some(holder) => Some(resource.own_id(&format!("{holder}/{name}"))),
                None => title.map(|_| resource.own_id(name)),
            };
        }
        let found = Found {
            refs,
            parent: None,
            has_parts: find.has_parts,
            resource,
        };
        Some((found, name.to_owned()))
    }
}
