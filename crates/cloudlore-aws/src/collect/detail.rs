//! Asks for the details of each resource.

use cloudlore_core::{BULK_TAGS, RawResource, Reach, Status};
use serde_json::json;

use super::answer::{Answer, GONE};
use super::paths::{text_at, texts_at, title};
use super::run::{Ask, Entry, Run};
use super::{CollectError, TAG_CALL};
use crate::rules::{DetailCall, Plan, Service};

/// An earlier answer says that the resource has no such thing, such as a user pool without a domain.
fn has_nothing_to_ask(detail: &DetailCall, resource: &RawResource) -> bool {
    let first = detail.after.as_ref();
    let answer = first.and_then(|first| resource.config.get(first));
    answer.is_some_and(|answer| {
        let mut paths = detail.bind.values();
        paths.any(|path| text_at(answer, path).is_none())
    })
}

impl Run<'_> {
    /// Makes a call for each resource of a type. `list` is what happened to the call that found
    /// them.
    pub(super) async fn details(
        &mut self,
        plan: &Plan,
        detail: &DetailCall,
        list: Option<Status>,
        entries: &mut [Entry],
    ) -> Result<(), CollectError> {
        let service = &plan.service;
        let call = &detail.call;
        let mut asks = Vec::new();
        let mut positions = Vec::new();
        let (mut any, mut from_bulk) = (false, 0);
        let stored_as = detail.stored_as();
        for (position, entry) in entries.iter_mut().enumerate() {
            let resource = &mut entry.found.resource;
            if resource.kind != detail.kind {
                continue;
            }
            if has_nothing_to_ask(detail, resource) {
                continue;
            }
            any = true;
            let arn = resource.arn.as_deref().unwrap_or_default();
            let skip = plan.no_detail.iter().find(|skip| {
                skip.kind == resource.kind
                    && resource.name.starts_with(&skip.name_prefix)
                    && arn.starts_with(&skip.arn_prefix)
            });
            if let Some(skip) = skip {
                let status = Status::Skipped;
                self.row(
                    service,
                    stored_as,
                    Reach::One,
                    None,
                    status,
                    &skip.reason,
                    1,
                );
                continue;
            }
            let tags = resource.arn.as_ref().and_then(|arn| self.tags.get(arn));
            if let Some(tags) = tags.filter(|_| detail.bulk_tags.is_some()) {
                let answer = json!({ "Tags": tags });
                resource.config.insert(BULK_TAGS.to_owned(), answer);
                resource.tags_path = Some(format!("{BULK_TAGS}.Tags"));
                from_bulk += 1;
                continue;
            }
            let first = detail.after.as_ref();
            let answer = first.map_or(Some(&entry.item), |first| {
                entry.found.resource.config.get(first)
            });
            let Some(answer) = answer else {
                let id = entry.found.resource.id();
                let first = first.map_or("", String::as_str);
                let reason = format!("not sent, because {first} did not work");
                let (one, status) = (Reach::One, Status::Failed);
                self.row(service, stored_as, one, Some(&id), status, &reason, 0);
                continue;
            };
            let Some(bound) = self.bound(service, call, &detail.bind, entry, answer) else {
                continue;
            };
            let mut input = call.input.clone();
            input.extend(bound);
            for name in &detail.same {
                if let Some(value) = entry.parent.get(name) {
                    input.insert(name.clone(), value.clone());
                }
            }
            asks.push(Ask {
                region: self.region_of(service, entry),
                input,
            });
            positions.push(position);
        }
        if let Some(list) = list.filter(|_| !any) {
            self.nothing_to_ask(service, call, list);
        }
        if from_bulk > 0 {
            let reason = format!("read with tag:{TAG_CALL}");
            let status = Status::Ok;
            self.row(
                service,
                &call.name,
                Reach::One,
                None,
                status,
                &reason,
                from_bulk,
            );
        }
        let answers = self.fetch_all(service, call, &asks).await?;
        for (position, answer) in positions.into_iter().zip(answers) {
            if let Some(entry) = entries.get_mut(position) {
                self.detail(service, detail, answer, entry);
            }
        }
        Ok(())
    }

    /// Adds one answer to the resource.
    fn detail(
        &mut self,
        service: &Service,
        detail: &DetailCall,
        answer: Answer,
        entry: &mut Entry,
    ) {
        let stored_as = detail.stored_as();
        let resource = &mut entry.found.resource;
        let id = resource.id();
        let gone = answer.is_gone();
        let (mut status, mut reason) = (answer.status, answer.reason);
        if gone {
            (status, reason) = (Status::Partial, GONE.to_owned());
        }
        if !answer.value.is_null() {
            if let Some(path) = &detail.arn {
                if let Some(arn) = text_at(&answer.value, path) {
                    resource.arn = Some(arn.to_owned());
                } else {
                    status = Status::Partial;
                    reason = format!("missing: {path}");
                }
            }
            if let Some(title) = title(self.hider, &answer.value, detail.title.as_deref()) {
                resource.name = title.to_owned();
            }
            if let Some(path) = &detail.tags {
                resource.tags_path = Some(format!("{stored_as}.{path}"));
            }
            entry
                .found
                .refs
                .extend(texts_at(&answer.value, &detail.refs));
            resource.config.insert(stored_as.to_owned(), answer.value);
        }
        if status.is_complete() {
            self.row(service, stored_as, Reach::One, None, status, "", 1);
        } else {
            // Without this answer, the ARN is only a guess.
            if detail.arn.is_some() {
                self.is_incomplete(service, &detail.kind);
            }
            self.row(
                service,
                stored_as,
                Reach::One,
                Some(&id),
                status,
                &reason,
                0,
            );
        }
    }
}
