//! The answers to `show` and `used-by` for one resource.

use std::fmt::Write as _;

use serde_json::Value;

use super::links::{Direction, NoLinks};
use super::own_access::{about_part, own_access};
use super::text::json;
use super::{AskError, Copy, Resource};
use crate::coverage::OwnGaps;
use crate::markdown::{cut, value};

const MAX_CONFIG: usize = 6000;

impl Copy {
    fn header(&self, resource: &Resource) -> Result<String, AskError> {
        let mut text = format!("## {}\n", resource.label());
        let _ = writeln!(text, "{} {}", value(&resource.region), value(&resource.id));
        // Two resources can share one, and then the ID has more than AWS gave.
        if let Some(arn) = resource.arn.as_ref().filter(|arn| **arn != resource.id) {
            let _ = writeln!(text, "AWS calls it {}", value(arn));
        }
        let (_, config) = self.stored_config(resource)?;
        text.push_str(&self.own_gaps(resource, &config).lines(""));
        Ok(text)
    }

    fn own_gaps(&self, resource: &Resource, config: &Value) -> OwnGaps<'_> {
        let none = serde_json::Map::new();
        let Resource {
            service,
            kind,
            region,
            id,
            ..
        } = resource;
        self.gaps.of(
            [service, kind, region, id],
            resource.arn.as_deref(),
            config.as_object().unwrap_or(&none),
        )
    }

    /// Tags and settings. Where an answer is missing, they say so, because otherwise it looks like a
    /// setting that is not set.
    pub(super) fn config(&self, resource: &Resource) -> Result<(Value, Value), AskError> {
        let (tags, mut config) = self.stored_config(resource)?;
        let gaps = self.own_gaps(resource, &config).sure;
        if let Value::Object(config) = &mut config {
            for gap in gaps {
                let answer = config.entry(gap.call.clone()).or_insert(Value::Null);
                if answer.is_null() {
                    *answer = format!("[not read: {}]", gap.status).into();
                }
            }
        }
        Ok((tags, config))
    }

    fn stored_config(&self, resource: &Resource) -> Result<(Value, Value), AskError> {
        let (tags, config): (String, String) = self.db.query_row(
            "SELECT tags, config FROM resources WHERE id = ?1",
            [&resource.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let parse = |text: &str| serde_json::from_str(text).unwrap_or(Value::Null);
        Ok((parse(&tags), parse(&config)))
    }

    pub(super) fn show_one(&self, resource: &Resource) -> Result<String, AskError> {
        let mut text = self.header(resource)?;
        let (tags, config) = self.config(resource)?;
        if tags.as_object().is_some_and(|tags| !tags.is_empty()) {
            let _ = writeln!(text, "Tags: {}", cut(&json(&tags), MAX_CONFIG));
        }
        let settings = json(&config);
        let _ = writeln!(text, "Settings: {}", cut(&settings, MAX_CONFIG));
        if settings.chars().count() > MAX_CONFIG {
            self.cut_note(&mut text, resource);
        }
        let none = if self.is_incomplete()? {
            "nothing found, but this copy is INCOMPLETE, see below"
        } else {
            "nothing found"
        };
        let none = NoLinks {
            none: none.to_owned(),
            ..NoLinks::default()
        };
        text.push_str(&self.last_use(resource)?);
        self.links(&mut text, resource, Direction::Uses, &none)?;
        self.allowed(&mut text, resource)?;
        let network = self.network(resource)?;
        let none = self.no_links(resource, &network, "ask `used-by`")?;
        self.links(&mut text, resource, Direction::UsedBy, &none)?;
        text.push_str("Whose policies allow access to it: ask `used-by`.\n");
        Ok(text)
    }

    pub(super) fn used_by_one(&self, resource: &Resource) -> Result<String, AskError> {
        let mut text = self.header(resource)?;
        let network = self.network(resource)?;
        let none = self.no_links(resource, &network, "see below")?;
        self.links(&mut text, resource, Direction::UsedBy, &none)?;
        text.push_str(&self.last_use(resource)?);
        text.push_str(&network.text);
        self.allowed_on(&mut text, resource)?;
        let (_, config) = self.config(resource)?;
        // Each with what has the settings.
        let mut own = Vec::new();
        let mut add = |of: Resource, config: &Value, mut path: String| {
            let mut found = Vec::new();
            own_access(config, &mut path, &mut found);
            own.extend(
                found
                    .into_iter()
                    .map(|(field, access)| (of.clone(), field, access)),
            );
        };
        add(resource.clone(), &config, String::new());
        // Such as those of CloudWatch Logs, which are for all log groups of the account.
        let shared = "type = 'resource-policy' AND (service, region) =
            (SELECT service, region FROM resources WHERE id = ?1)";
        for policy in self.resources(shared, &resource.id)? {
            let (_, config) = self.config(&policy)?;
            let label = policy.label();
            add(policy, &config, label);
        }
        // Who may send events to a bus starts its rules, and who may call an API calls its stages.
        if let Some(whole) = self.container(resource)? {
            let takes_events = self.whole(resource)?.is_some();
            let (_, config) = self.config(&whole)?;
            let mut found = Vec::new();
            own_access(&config, &mut whole.label(), &mut found);
            for (field, access) in found {
                if let Some(kept) = about_part(access, resource, takes_events) {
                    own.push((whole.clone(), field, kept));
                }
            }
        }
        let is_shared = !own.is_empty();
        for (of, field, access) in own {
            let access = json(&access);
            let shown = cut(&access, MAX_CONFIG);
            let _ = writeln!(
                text,
                "Settings that also give access, {}: {shown}",
                value(&field)
            );
            if access.chars().count() > MAX_CONFIG {
                self.cut_note(&mut text, &of);
            }
        }
        if is_shared && resource.full_kind() == "s3/bucket" {
            text.push_str(&self.public_block(resource, &config)?);
        }
        Ok(text)
    }

    fn cut_note(&self, text: &mut String, resource: &Resource) {
        let file = self.folder.join(&resource.path).join("config.json");
        let _ = writeln!(
            text,
            "CUT HERE, the rest is in {}",
            value(&file.to_string_lossy())
        );
    }
}
