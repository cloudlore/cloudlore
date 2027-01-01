//! Asks about many resources at once, and gives each what the answers say about it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use cloudlore_core::{Reach, Status, as_data};
use serde_json::{Value, json};

use super::CollectError;
use super::answer::{Answer, GONE};
use super::paths::{items, join_path, text_at, texts_at, title};
use super::run::{Ask, Entry, Run};
use crate::client::CallError;
use crate::rules::{Batch, JoinCall, Service};

/// Finds the resource that an item of a `[[join]]` belongs to.
struct JoinIndex {
    /// By its ID, its ARN and everything else that points to it.
    by_ref: HashMap<String, BTreeSet<usize>>,
    /// Some answers only give the name.
    by_name: HashMap<String, BTreeSet<usize>>,
}

impl JoinIndex {
    fn new(entries: &[Entry], kind: &str) -> Self {
        let (mut by_ref, mut by_name) = (HashMap::new(), HashMap::new());
        let add = |all: &mut HashMap<String, BTreeSet<usize>>, name: String, position| {
            all.entry(name).or_default().insert(position);
        };
        for (position, entry) in entries.iter().enumerate() {
            let found = &entry.found;
            if found.resource.kind == kind {
                add(&mut by_name, entry.name.clone(), position);
                for other in found.refs.iter().cloned().chain([found.resource.id()]) {
                    add(&mut by_ref, other, position);
                }
            }
        }
        Self { by_ref, by_name }
    }

    /// Nothing if it can be about two resources. Then it says nothing about either. `asked` are
    /// those that the request was about.
    fn find(&self, key: &str, asked: Option<&BTreeSet<usize>>) -> Option<usize> {
        [&self.by_ref, &self.by_name].iter().find_map(|all| {
            let known = all.get(key)?;
            let mut known = known
                .iter()
                .filter(|position| asked.is_none_or(|asked| asked.contains(position)));
            known.next().copied().filter(|_| known.next().is_none())
        })
    }
}

/// The requests of a `[[join]]`. For each, the resources that no answer has mentioned yet.
struct Requests {
    asks: Vec<Ask>,
    /// In order, so that the gaps have the same order in every sync.
    waiting: Vec<BTreeSet<usize>>,
}

/// What the answers to one `[[join]]` say together.
struct Joining<'a> {
    service: &'a Service,
    join: &'a JoinCall,
    index: JoinIndex,
    /// The fields to show of an item whose resource does not exist. None if that is not sure.
    show: Option<&'a Vec<String>>,
    /// Keys of items whose resource was not found, and may still exist.
    lost: Vec<String>,
    /// The IDs of resources that AWS was asked about and did not return.
    unanswered: Vec<String>,
    /// By the position of the resource. Set last, because the index knows the old names.
    better_names: BTreeMap<usize, String>,
}

impl Run<'_> {
    pub(super) async fn join(
        &mut self,
        service: &Service,
        join: &JoinCall,
        list: Status,
        entries: &mut [Entry],
    ) -> Result<(), CollectError> {
        let call = &join.call;
        let mut requests = match &join.batch {
            Some(batch) => self.batches(service, join, batch, entries),
            None => self.one_for_all(join, entries),
        };
        if requests.asks.is_empty() {
            self.nothing_to_ask(service, call, list);
            return Ok(());
        }

        let mut answers = self.fetch_all(service, call, &requests.asks).await?;
        if let Some(batch) = &join.batch {
            let again = take_refused(batch, entries, &mut requests, &mut answers);
            answers.extend(self.fetch_all(service, call, &again.asks).await?);
            requests.waiting.extend(again.waiting);
        }
        // In all cases the call itself worked. Deleting a function leaves its triggers behind,
        // and that must not look like a failed call, which would block every later sync.
        let mut joining = Joining {
            service,
            join,
            index: JoinIndex::new(entries, &join.kind),
            // Only sure if every resource of this type is known.
            show: Some(&join.left_behind).filter(|show| list.is_complete() && !show.is_empty()),
            lost: Vec::new(),
            unanswered: Vec::new(),
            better_names: BTreeMap::new(),
        };
        for (answer, waiting) in answers.into_iter().zip(requests.waiting) {
            self.join_answer(&mut joining, answer, waiting, entries);
        }
        self.finish_join(joining, entries);
        Ok(())
    }

    /// Asks about some resources at a time. No requests if there are no resources of this type.
    fn batches(
        &self,
        service: &Service,
        join: &JoinCall,
        batch: &Batch,
        entries: &[Entry],
    ) -> Requests {
        let call = &join.call;
        let (mut asks, mut waiting) = (Vec::new(), Vec::new());
        // Only resources with the same region and the same parent fit into one request.
        let mut groups: BTreeMap<(String, String), Vec<(usize, &Entry)>> = BTreeMap::new();
        for (position, entry) in entries.iter().enumerate() {
            if entry.found.resource.kind == join.kind {
                let same = join.same.iter().filter_map(|name| entry.parent.get(name));
                let key = (
                    self.region_of(service, entry),
                    same.map(Value::to_string).collect::<Vec<_>>().join(" "),
                );
                groups.entry(key).or_default().push((position, entry));
            }
        }
        for ((region, _), group) in groups {
            for some in group.chunks(batch.size.max(1)) {
                let mut input = call.input.clone();
                for name in &join.same {
                    if let Some(value) = some.first().and_then(|(_, e)| e.parent.get(name)) {
                        input.insert(name.clone(), value.clone());
                    }
                }
                let values = some
                    .iter()
                    .filter_map(|(_, e)| text_at(&e.item, &batch.path));
                input.insert(batch.input.clone(), values.collect::<Vec<_>>().into());
                waiting.push(some.iter().map(|(position, _)| *position).collect());
                asks.push(Ask {
                    region: region.clone(),
                    input,
                });
            }
        }
        Requests { asks, waiting }
    }

    /// Asks once, without naming any resource.
    fn one_for_all(&self, join: &JoinCall, entries: &[Entry]) -> Requests {
        let mut all = BTreeSet::new();
        for (position, entry) in entries.iter().enumerate() {
            if join.every && entry.found.resource.kind == join.kind {
                all.insert(position);
            }
        }
        Requests {
            asks: vec![self.ask_here(&join.call)],
            waiting: vec![all],
        }
    }

    /// Adds the items of one answer to their resources, and says what is wrong with it.
    fn join_answer(
        &mut self,
        joining: &mut Joining<'_>,
        answer: Answer,
        mut waiting: BTreeSet<usize>,
        entries: &mut [Entry],
    ) {
        let join = joining.join;
        let (mut count, mut no_key) = (0, 0);
        let asked = join.batch.is_some().then(|| waiting.clone());
        for item in items(&answer.value, &join.items) {
            let Some(key) = text_at(item, &join.key) else {
                no_key += 1;
                continue;
            };
            // A function can be named with a version at the end.
            let index = &joining.index;
            let position = index
                .find(key, asked.as_ref())
                .or_else(|| index.find(key.rsplit_once(':')?.0, asked.as_ref()));
            let Some((position, entry)) = position.and_then(|p| Some((p, entries.get_mut(p)?)))
            else {
                self.without_resource(joining, key, item);
                continue;
            };
            waiting.remove(&position);
            if self.add_item(joining, item, entry) {
                count += 1;
            }
            if let Some(name) = title(self.hider, item, join.name.as_deref()) {
                let prefix = join.name_prefix.as_deref().unwrap_or_default();
                let name = name.strip_prefix(prefix).unwrap_or(name).to_owned();
                // With several names, the first in the alphabet wins, so that it never changes.
                let best = joining
                    .better_names
                    .entry(position)
                    .or_insert_with(|| name.clone());
                if name < *best {
                    *best = name;
                }
            }
        }
        if no_key > 0 {
            self.items_without_key(joining, no_key, count);
        }
        if answer.status == Status::Ok {
            let ids = waiting.iter().filter_map(|p| id_of(entries, *p));
            joining.unanswered.extend(ids);
        }
        if let Some(name) = refused_alone(join, &answer, &waiting, entries) {
            self.refused_resource(joining, &answer, &name);
        } else {
            self.join_row(joining, answer, waiting.len(), count);
        }
    }

    /// An item of a resource that is not in the copy.
    fn without_resource(&mut self, joining: &mut Joining<'_>, key: &str, item: &Value) {
        let Joining {
            service,
            join,
            show,
            ..
        } = *joining;
        if let Some(show) = show {
            let mut reason = format!("the {} does not exist", join.kind);
            for field in show {
                if let Some(text) = text_at(item, field) {
                    // Before it is marked, because hiding could take a part of the mark with it.
                    let text = self.hider.text(text);
                    let _ = write!(reason, ", {field}: {}", as_data(text.as_str()));
                }
            }
            let status = Status::LeftBehind;
            self.row(
                service,
                &join.call.name,
                Reach::One,
                Some(key),
                status,
                &reason,
                0,
            );
        } else {
            joining.lost.push(key.to_owned());
        }
    }

    /// Returns false if the resource has this item already.
    fn add_item(&mut self, joining: &Joining<'_>, item: &Value, entry: &mut Entry) -> bool {
        let Joining { service, join, .. } = *joining;
        let call = &join.call;
        self.report_gaps(service, call, &entry.found.resource.id(), item, &join.gaps);
        entry.found.refs.extend(texts_at(item, &join.refs));
        let resource = &mut entry.found.resource;
        if let Some(path) = &join.tags {
            resource.tags_path = Some(join_path(call, path));
        }
        if let Some(title) = title(self.hider, item, join.title.as_deref()) {
            resource.name = title.to_owned();
        }
        if join.single {
            let known = resource.config.insert(call.name.clone(), item.clone());
            if known.is_some_and(|known| known != *item) {
                let id = resource.id();
                let reason =
                    "AWS said two different things about it, and only the last one is here";
                let (one, status) = (Reach::One, Status::Partial);
                self.row(service, &call.name, one, Some(&id), status, reason, 0);
            }
            return true;
        }
        if let Value::Array(list) = resource
            .config
            .entry(call.name.clone())
            .or_insert_with(|| Value::Array(Vec::new()))
            // AWS can return an item on two pages.
            && !list.contains(item)
        {
            list.push(item.clone());
            return true;
        }
        false
    }

    /// Items that do not name a resource. `count` others in the same answer do.
    fn items_without_key(&mut self, joining: &Joining<'_>, no_key: usize, count: usize) {
        let Joining { service, join, .. } = *joining;
        let name = &join.call.name;
        let mut reason = format!("{no_key} items do not say what they belong to");
        let (status, reach) = match &join.no_key {
            Some(why) => {
                let _ = write!(reason, ". {why}");
                (Status::Skipped, Reach::One)
            }
            // A single one can be odd, and says nothing about the others.
            None if no_key > count => (Status::Partial, Reach::Most),
            None => (Status::Partial, Reach::Few),
        };
        let skipped = if join.no_key.is_some() { no_key } else { 0 };
        self.row(service, name, reach, None, status, &reason, skipped);
    }

    /// One resource that was asked about on its own, and that AWS refused.
    fn refused_resource(&mut self, joining: &Joining<'_>, answer: &Answer, name: &str) {
        let Joining { service, join, .. } = *joining;
        let (status, reason) = if answer.is_gone() {
            (Status::Partial, GONE)
        } else {
            (answer.status, answer.reason.as_str())
        };
        self.row(
            service,
            &join.call.name,
            Reach::One,
            Some(name),
            status,
            reason,
            0,
        );
    }

    /// The row about one answer. `waiting` resources are not in it, and `count` items are new.
    fn join_row(
        &mut self,
        joining: &Joining<'_>,
        answer: Answer,
        waiting: usize,
        mut count: usize,
    ) {
        let Joining { service, join, .. } = *joining;
        let (is_cut_short, is_unclear) = (answer.is_cut_short, answer.is_unclear);
        let (status, mut reason) = (answer.status, answer.reason);
        if join.batch.is_some() && !status.is_complete() && waiting > 1 {
            reason = format!("{reason} (asked about {waiting} resources)");
        }
        // Without an answer, this says how much is missing. The next sync compares it.
        if join.batch.is_some() && !status.is_complete() && status != Status::Partial {
            count = waiting;
        }
        // A list that ended has everything, even if a part of it could not be read.
        let reach = if is_unclear {
            Reach::Most
        } else if status == Status::Partial && !is_cut_short {
            Reach::Few
        } else {
            Reach::Join
        };
        self.row(
            service,
            &join.call.name,
            reach,
            None,
            status,
            &reason,
            count,
        );
    }

    /// What can only be said after the last answer.
    fn finish_join(&mut self, joining: Joining<'_>, entries: &mut [Entry]) {
        let Joining {
            service,
            join,
            lost,
            unanswered,
            better_names,
            ..
        } = joining;
        for (position, name) in better_names {
            if let Some(entry) = entries.get_mut(position) {
                entry.found.resource.name = name;
            }
        }
        for (names, what) in [
            (lost, "belongs to a resource that was not found"),
            (unanswered, "was asked about, but AWS did not return it"),
        ] {
            for name in names {
                let reason = format!("type {}: this {what}", join.kind);
                let status = Status::Partial;
                self.row(
                    service,
                    &join.call.name,
                    Reach::One,
                    Some(&name),
                    status,
                    &reason,
                    0,
                );
            }
        }
    }
}

/// Takes out the groups that AWS refused, and asks about each of their resources on its own.
fn take_refused(
    batch: &Batch,
    entries: &[Entry],
    requests: &mut Requests,
    answers: &mut Vec<Answer>,
) -> Requests {
    let Requests { asks, waiting } = requests;
    // One resource that is gone can make AWS refuse the whole group.
    let refused = |i: &usize| {
        let error = answers[*i].error.as_ref();
        error.is_some_and(CallError::is_about_the_input) && waiting[*i].len() > 1
    };
    let refused: Vec<usize> = (0..answers.len()).filter(refused).collect();
    let (mut again, mut waiting_again) = (Vec::new(), Vec::new());
    for i in refused.iter().rev() {
        answers.remove(*i);
        let ask = asks.remove(*i);
        for position in waiting.remove(*i) {
            let entry = entries.get(position);
            let value = entry.and_then(|entry| text_at(&entry.item, &batch.path));
            let mut input = ask.input.clone();
            input.insert(batch.input.clone(), json!([value]));
            again.push(Ask {
                region: ask.region.clone(),
                input,
            });
            waiting_again.push(BTreeSet::from([position]));
        }
    }
    Requests {
        asks: again,
        waiting: waiting_again,
    }
}

fn id_of(entries: &[Entry], position: usize) -> Option<String> {
    let entry = entries.get(position);
    entry.map(|entry| entry.found.resource.id())
}

/// The ID of the only resource that a request was about, if AWS refused the request because of it.
fn refused_alone(
    join: &JoinCall,
    answer: &Answer,
    waiting: &BTreeSet<usize>,
    entries: &[Entry],
) -> Option<String> {
    // A single resource was asked about, so this says nothing about the others.
    let single = (join.batch.is_some() && waiting.len() == 1 && !answer.status.is_complete())
        .then(|| waiting.iter().find_map(|p| id_of(entries, *p)))
        .flatten();
    let about_it = answer
        .error
        .as_ref()
        .is_some_and(CallError::is_about_the_input);
    single.filter(|_| about_it)
}
