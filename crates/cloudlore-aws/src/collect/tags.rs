//! Reads the tags of many resources at once.

use std::collections::{BTreeSet, HashMap};

use cloudlore_core::{Reach, Status};
use serde_json::{Value, json};

use super::paths::{items, text_at};
use super::planned::{left_out, tag_call, tag_types};
use super::run::Run;
use super::{CollectError, TAG_CALL};
use crate::rules::{Plan, Service};

impl Run<'_> {
    /// Reads the tags of all resources, which also says what exists. If this does not work, or a
    /// resource is not in the answer, its tags are read with the service's own call. So a tag that
    /// this call leaves out is not lost. Returns the tags by ARN.
    pub(super) async fn bulk_tags(
        &mut self,
        plans: &[Plan],
    ) -> Result<HashMap<String, Value>, CollectError> {
        let mut tags = HashMap::new();
        let types = tag_types(plans);
        if types.is_empty() {
            return Ok(tags);
        }
        let service = Service::tag()?;
        self.steps.show(&service.name, 0, 1);
        // Whoever only wants some services should not wait for the tags of all others.
        let is_everything = left_out(plans).is_empty();
        let filter = (!is_everything).then_some(&types);
        let (mut status, reason) = self.read_tags(&service, filter, &mut tags).await?;
        self.all_listed = status == Status::Ok;
        let mut reasons = Vec::new();
        if !self.all_listed {
            reasons.push(reason);
            reasons.push("So nobody checked whether AWS knows more resources than these".into());
            // A shorter list can still work, and the login may not be able to read tags otherwise.
            if is_everything && matches!(status, Status::Partial | Status::Failed) {
                let (again, reason) = self.read_tags(&service, Some(&types), &mut tags).await?;
                status = again;
                if again != Status::Ok {
                    reasons.push(format!("Asked again for fewer services: {reason}"));
                }
            }
            if status != Status::Ok {
                reasons.push("The other tags were read one resource at a time".into());
            }
            status = Status::Skipped;
        }
        let mut reason = reasons.join(". ");
        if !reason.is_empty() {
            reason.push('.');
        }
        let count = tags.len();
        self.row(&service, TAG_CALL, Reach::One, None, status, &reason, count);
        Ok(tags)
    }

    /// Makes that call once, and keeps what it returns. Without `types`, it asks for everything.
    async fn read_tags(
        &self,
        service: &Service,
        types: Option<&BTreeSet<&str>>,
        all: &mut HashMap<String, Value>,
    ) -> Result<(Status, String), CollectError> {
        let call = tag_call();
        let mut input = call.input.clone();
        if let Some(types) = types {
            input.insert("ResourceTypeFilters".to_owned(), json!(types));
        }
        let region = self.reader.client.region();
        let answer = self.reader.fetch(service, &call, region, &input).await?;
        let (mut status, mut reason) = (answer.status, answer.reason);
        for item in items(&answer.value, "ResourceTagMappingList") {
            if let (Some(arn), Some(tags)) = (text_at(item, "ResourceARN"), item.get("Tags")) {
                all.insert(arn.to_owned(), tags.clone());
            } else if status == Status::Ok {
                status = Status::Partial;
                "some items could not be read".clone_into(&mut reason);
            }
        }
        Ok((status, reason))
    }
}
