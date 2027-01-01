//! Reads one region, one service after another or several at the same time.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use cloudlore_core::{CoverageRow, Hider, NOTHING_TO_ASK, RawResource, Reach, Status, values_at};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde_json::{Map, Value};

use super::also::{Named, named};
use super::answer::Answer;
use super::paths::text_at;
use super::planned::{is_regional, tag_types};
use super::progress::Steps;
use super::reader::Reader;
use super::silence::Silence;
use super::{CollectError, TAG_CALL, in_order};
use crate::client::CallError;
use crate::links::{Found, GLOBAL};
use crate::rules::{Call, Plan, Service};

/// How many services of one region are read at the same time. Each has its own limits at AWS.
const PARALLEL_SERVICES: usize = 8;
/// How many requests of one call wait for an answer at the same time.
const PARALLEL: usize = 10;

/// One region, or one service of it until its results are added to the others.
pub(super) struct Run<'a> {
    pub(super) steps: &'a Steps<'a>,
    pub(super) reader: Reader<'a>,
    pub(super) hider: &'a Hider,
    /// By ARN, of all resources that `tag:GetResources` returned.
    pub(super) tags: Arc<HashMap<String, Value>>,
    /// Whether that call returned all it was asked for.
    pub(super) all_listed: bool,
    /// Service and type, where the copy may lack some because a call did not work.
    pub(super) incomplete: HashSet<(String, String)>,
    /// In memory only, until all are collected and their secrets are hidden.
    pub(super) found: Vec<Found>,
    pub(super) coverage: Vec<CoverageRow>,
    /// For each `[[also]]` of the plan, what services that are already read name in its field.
    pub(super) named: Vec<Vec<Named>>,
    pub(super) silence: RefCell<Silence>,
}

/// A resource of the service being read, with the item that the list call returned for it.
pub(super) struct Entry {
    pub(super) found: Found,
    pub(super) item: Value,
    /// The name in the list call, before any friendlier one.
    pub(super) name: String,
    /// The inputs of that list call that came from a parent resource.
    pub(super) parent: Map<String, Value>,
}

/// One request of a call that is made several times.
pub(super) struct Ask {
    pub(super) region: String,
    pub(super) input: Map<String, Value>,
}

fn name_of(plan: &Plan) -> &str {
    &plan.service.name
}

/// The other services whose resources name some of this one. They have to be read first.
fn needs(plan: &Plan) -> impl Iterator<Item = &str> {
    let others = plan
        .also
        .iter()
        .filter_map(|also| also.from.split_once('/'));
    others
        .map(|(service, _)| service)
        .filter(|service| *service != name_of(plan))
}

impl Run<'_> {
    pub(super) async fn plans(
        &mut self,
        plans: &[Plan],
        is_home: bool,
    ) -> Result<(), CollectError> {
        self.bulk_tags(plans).await?;
        let here = plans.iter().filter(|plan| is_home || is_regional(plan));
        let mut waiting: Vec<(usize, &Plan)> = here.enumerate().collect();
        let mut open: HashSet<&str> = waiting.iter().map(|(_, plan)| name_of(plan)).collect();
        let mut running = FuturesUnordered::new();
        // In the order of the plans, and those that need others last. So two syncs of the same
        // account give the same copy.
        let mut done: BTreeMap<(bool, usize), Self> = BTreeMap::new();
        loop {
            while running.len() < PARALLEL_SERVICES {
                let is_ready =
                    |(_, plan): &(usize, &Plan)| needs(plan).all(|name| !open.contains(name));
                let ready = waiting.iter().position(is_ready);
                // If two needed each other, they would wait forever. Then the first one starts.
                let first = (running.is_empty() && !waiting.is_empty()).then_some(0);
                let Some(next) = ready.or(first) else {
                    break;
                };
                let (position, plan) = waiting.remove(next);
                let mut run = self.for_one_service();
                let others = done.values().flat_map(|run| &run.found);
                run.named = plan
                    .also
                    .iter()
                    .map(|also| named(also, name_of(plan), others.clone()))
                    .collect();
                running.push(async move {
                    let result = run.service(plan).await;
                    result.map(|()| (plan, position, run))
                });
            }
            let Some(finished) = running.next().await else {
                break;
            };
            let (plan, position, run) = finished?;
            open.remove(name_of(plan));
            done.insert((needs(plan).next().is_some(), position), run);
        }
        drop(running);
        for run in done.into_values() {
            self.found.extend(run.found);
            self.coverage.extend(run.coverage);
            self.incomplete.extend(run.incomplete);
        }
        self.reader.check_login_again().await
    }

    /// Knows the tags, and has found nothing yet.
    fn for_one_service(&self) -> Self {
        Self {
            steps: self.steps,
            reader: self.reader,
            hider: self.hider,
            tags: Arc::clone(&self.tags),
            all_listed: self.all_listed,
            incomplete: HashSet::new(),
            found: Vec::new(),
            coverage: Vec::new(),
            named: Vec::new(),
            silence: RefCell::default(),
        }
    }

    /// One gap for each list, so that a copy that has them is not replaced.
    pub(super) fn nothing_worked(
        &mut self,
        plans: &[Plan],
        reason: &str,
    ) -> Result<(), CollectError> {
        for plan in plans.iter().filter(|plan| is_regional(plan)) {
            for list in plan.list.iter().filter(|list| list.for_each.is_none()) {
                let (name, status) = (&list.call.name, Status::Failed);
                self.row(&plan.service, name, Reach::List, None, status, reason, 0);
            }
        }
        if !tag_types(plans).is_empty() {
            let (tag, status) = (Service::tag()?, Status::Skipped);
            self.row(&tag, TAG_CALL, Reach::One, None, status, reason, 0);
        }
        Ok(())
    }

    pub(super) fn same_arn(&mut self, resource: &RawResource) {
        self.coverage.push(CoverageRow {
            service: resource.service.clone(),
            region: if resource.region == GLOBAL {
                GLOBAL.to_owned()
            } else {
                self.reader.client.region().to_owned()
            },
            call: "-".to_owned(),
            reach: Reach::One,
            parent: Some(self.hider.text(&resource.name)),
            status: Status::Partial,
            reason: self
                .hider
                .text("another resource has the same ARN, so this one was left out"),
            count: 0,
        });
    }

    fn step_done(&self, service: &Service) {
        self.steps.done.set(self.steps.done.get() + 1);
        self.steps.show(&service.name, 0, 1);
    }

    async fn service(&mut self, plan: &Plan) -> Result<(), CollectError> {
        let service = &plan.service;
        let mut entries: Vec<Entry> = Vec::new();
        // What happened to the list calls of each type.
        let mut lists: BTreeMap<&str, Status> = BTreeMap::new();
        for list in &plan.list {
            let status = self.list(plan, list, &lists, &mut entries).await?;
            self.step_done(service);
            for find in &list.find {
                let known = lists.entry(find.kind.as_str()).or_insert(status);
                if !status.is_complete() {
                    *known = status;
                }
            }
        }
        for (kind, status) in &lists {
            if !status.is_complete() {
                self.is_incomplete(service, kind);
            }
        }
        let status_of = |kind: &str| lists.get(kind).copied().unwrap_or(Status::Failed);
        for join in &plan.join {
            self.join(service, join, status_of(&join.kind), &mut entries)
                .await?;
            self.step_done(service);
        }
        for detail in &plan.detail {
            self.details(plan, detail, Some(status_of(&detail.kind)), &mut entries)
                .await?;
            self.step_done(service);
        }
        // Only now all ARNs are known, so nothing is asked for twice.
        let mut more = self.also(plan, &entries);
        if !more.is_empty() {
            for detail in &plan.detail {
                self.details(plan, detail, None, &mut more).await?;
            }
        }
        entries.append(&mut more);
        // The ID is the ARN, and a detail call can say that two are the same.
        let mut ids = HashSet::new();
        for Entry { found, .. } in entries {
            if ids.insert(found.resource.id()) {
                self.found.push(found);
                self.steps.found.set(self.steps.found.get() + 1);
            } else {
                self.same_arn(&found.resource);
            }
        }
        for limit in &plan.limit {
            let status = Status::Skipped;
            self.row(
                service,
                &limit.call,
                Reach::One,
                None,
                status,
                &limit.reason,
                0,
            );
        }
        for skip in &plan.skip {
            let status = Status::NotSupported;
            self.row(
                service,
                &skip.call,
                Reach::One,
                None,
                status,
                &skip.reason,
                0,
            );
        }
        Ok(())
    }

    pub(super) fn is_incomplete(&mut self, service: &Service, kind: &str) {
        let kind = (service.name.clone(), kind.to_owned());
        self.incomplete.insert(kind);
    }

    /// Where to send a request about this resource.
    pub(super) fn region_of(&self, service: &Service, entry: &Entry) -> String {
        if service.global {
            self.reader.client.region().to_owned()
        } else {
            entry.found.resource.region.clone()
        }
    }

    /// Inputs that come from a resource's own list item or another answer about it, or its ARN. If
    /// one is missing, that is reported and nothing is returned.
    pub(super) fn bound(
        &mut self,
        service: &Service,
        call: &Call,
        bind: &BTreeMap<String, String>,
        entry: &Entry,
        answer: &Value,
    ) -> Option<Map<String, Value>> {
        let mut bound = Map::new();
        for (target, path) in bind {
            let value = match path.as_str() {
                "{arn}" => entry.found.resource.arn.as_deref(),
                "{name}" => Some(entry.name.as_str()),
                path => text_at(answer, path),
            };
            let Some(value) = value else {
                let reason = format!("no value for the input {target}");
                let id = entry.found.resource.id();
                let status = Status::Failed;
                self.row(
                    service,
                    &call.name,
                    Reach::One,
                    Some(&id),
                    status,
                    &reason,
                    0,
                );
                return None;
            };
            bound.insert(target.clone(), value.into());
        }
        Some(bound)
    }

    pub(super) fn nothing_to_ask(&mut self, service: &Service, call: &Call, list: Status) {
        let (reach, status, reason) = if list.is_complete() {
            (Reach::List, Status::Ok, NOTHING_TO_ASK)
        } else {
            let reason = "not sent, because the list call did not work";
            (Reach::One, list, reason)
        };
        self.row(service, &call.name, reach, None, status, reason, 0);
    }

    /// Makes several requests, some at the same time. The answers are in the same order.
    pub(super) async fn fetch_all(
        &self,
        service: &Service,
        call: &Call,
        asks: &[Ask],
    ) -> Result<Vec<Answer>, CollectError> {
        let show = |asked| self.steps.show(&service.name, asked, asks.len());
        show(0);
        let done = Cell::new(0);
        let answers = asks.iter().map(|ask| {
            let done = &done;
            async move {
                let answer = if self.silence.borrow().is_over(&ask.region) {
                    Ok(Answer::not_asked(service))
                } else {
                    let answer = self.reader.fetch(service, call, &ask.region, &ask.input);
                    let answer = answer.await?;
                    let is_silent = matches!(answer.error, Some(CallError::Network(_)));
                    self.silence.borrow_mut().note(&ask.region, !is_silent);
                    Ok(answer)
                };
                done.set(done.get() + 1);
                show(done.get());
                answer
            }
        });
        let answers = in_order(answers, PARALLEL).await;
        self.silence.borrow_mut().call_done();
        answers
    }

    /// Some answers say that AWS left something out, for example settings it could not decrypt.
    pub(super) fn report_gaps(
        &mut self,
        service: &Service,
        call: &Call,
        name: &str,
        item: &Value,
        gaps: &[String],
    ) {
        for path in gaps {
            if !values_at(item, path).iter().all(|value| value.is_null()) {
                let reason = format!("AWS left something out and reported {path}");
                self.row(
                    service,
                    &call.name,
                    Reach::One,
                    Some(name),
                    Status::Partial,
                    &reason,
                    0,
                );
            }
        }
    }

    fn region(&self, service: &Service) -> String {
        let region = if service.global {
            "global"
        } else {
            self.reader.client.region()
        };
        region.to_owned()
    }

    #[expect(clippy::too_many_arguments, reason = "they are the columns of a row")]
    pub(super) fn row(
        &mut self,
        service: &Service,
        call: &str,
        reach: Reach,
        parent: Option<&str>,
        status: Status,
        reason: &str,
        count: usize,
    ) {
        let same = self.coverage.iter_mut().rev().find(|row| {
            parent.is_none()
                && row.parent.is_none()
                && row.call == call
                && row.service == service.name
                && row.reach == reach
                && row.status == status
                && row.reason == self.hider.text(reason)
        });
        if let Some(row) = same {
            row.count += count;
            return;
        }
        self.coverage.push(CoverageRow {
            service: service.name.clone(),
            region: self.region(service),
            call: call.to_owned(),
            reach,
            parent: parent.map(|parent| self.hider.text(parent)),
            status,
            reason: self.hider.text(reason),
            count,
        });
    }
}
