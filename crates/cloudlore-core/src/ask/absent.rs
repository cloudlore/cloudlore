//! What to say about something that is not in the copy.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::text::list;
use super::types::{Listed, is_listed_by, is_only_type, is_type, listed_by, service_in};
use super::{AskError, Copy, MAX_FEW};
use crate::coverage::NOT_COLLECTED;
use crate::markdown::{cut, value};
use crate::snapshot::{not_read_in, places, strings_in};

/// Ends a sentence about a type that was not read.
const UNKNOWN: &str = "so this copy does not say whether the account has any.";

impl Copy {
    /// Says what is known about something that is not in this copy. `is_type_name` is false if it
    /// can be the name of a resource too. Then this is silent when in doubt.
    pub(super) fn why_absent(
        &self,
        text: &mut String,
        name: &str,
        is_type_name: bool,
    ) -> Result<(), AskError> {
        if !self.elsewhere(text, name)? && !self.unread(text, name, true)? {
            self.absent(text, name, is_type_name)?;
        }
        Ok(())
    }

    /// Says so if `name` is an ARN of another account, or of a region that nobody read.
    fn elsewhere(&self, text: &mut String, name: &str) -> Result<bool, AskError> {
        let arn: Vec<&str> = name.trim().splitn(6, ':').collect();
        let ["arn", _, service, region, account, _] = arn[..] else {
            return Ok(false);
        };
        // Policies that AWS made are of the account `aws`.
        let is_account = |text: &str| text.len() == 12 && text.bytes().all(|c| c.is_ascii_digit());
        let ours = self.meta("account")?.unwrap_or_default();
        let (of, here) = if is_account(account) && is_account(&ours) && account != ours {
            (
                format!("account {account}"),
                format!("is of account {ours}"),
            )
        } else {
            let Some(regions) = self.meta("region")? else {
                return Ok(false);
            };
            // Such as a bucket in another region.
            let sql = "SELECT EXISTS (SELECT 1 FROM coverage WHERE service = ?1 AND region = ?2)";
            let is_read = region.is_empty()
                || regions.split(',').any(|one| one == region)
                || self
                    .db
                    .query_row(sql, [service, region], |row| row.get(0))?;
            if is_read {
                return Ok(false);
            }
            (
                format!("region {}", value(&cut(region, 100))),
                format!("only has {}", places(Some(&regions), std::iter::empty())),
            )
        };
        let _ = writeln!(
            text,
            "This ARN is of {of}, and this copy {here}, so cloudlore did not look for it."
        );
        Ok(true)
    }

    /// Says whether cloudlore reads what `name` means, and how many of that type are here.
    fn absent(&self, text: &mut String, name: &str, is_type_name: bool) -> Result<(), AskError> {
        let types = self.gaps.types();
        let counts = self.counts()?;
        let known: BTreeSet<&String> = types
            .into_iter()
            .flat_map(BTreeMap::keys)
            .chain(counts.keys())
            .collect();
        let mut found: Vec<&String> = known
            .iter()
            .copied()
            .filter(|kind| is_type(name, kind, false))
            .collect();
        let is_type_here = found.iter().any(|kind| is_only_type(name, kind));
        let calls = self.not_collected(name, found.is_empty())?;
        if !calls.is_empty() {
            let mut names = String::new();
            list(&mut names, calls.into_iter(), MAX_FEW);
            let _ = writeln!(
                text,
                "cloudlore does not read {}, {UNKNOWN}",
                names.trim_end()
            );
            if found.is_empty() {
                return Ok(());
            }
        }
        if !is_type_here && !is_type_name {
            if found.is_empty() {
                return self.unread_arn(text, name);
            }
            self.may_exist(text, found);
            return Ok(());
        }
        if is_type_here {
            found.retain(|kind| is_only_type(name, kind));
        } else if found.is_empty() {
            let is_loose = |kind: &&String| is_type(name, kind, true);
            found = known.into_iter().filter(is_loose).collect();
        }
        if found.is_empty() {
            return self.no_such_type(text, name);
        }
        let (here, none): (Vec<_>, Vec<_>) = found
            .into_iter()
            .partition(|kind| counts.contains_key(*kind));
        if !here.is_empty() {
            if !is_type_here {
                let _ = write!(text, "No type is called {}. ", value(&cut(name, 300)));
            }
            let mut names = String::new();
            let here = here.iter().filter_map(|kind| {
                let count = counts.get(*kind)?;
                Some(format!("{} {count}", value(kind)))
            });
            list(&mut names, here, MAX_FEW);
            let _ = writeln!(
                text,
                "This copy has {}. `cloudlore find` with a type lists them.",
                names.trim_end()
            );
        }
        self.none_here(text, none)
    }

    /// Says so if one resource of these types can exist without being here.
    fn may_exist(&self, text: &mut String, types: Vec<&String>) {
        // One resource. That it is not here says nothing about the others of its type.
        let missed = types.into_iter().filter(|kind| self.gaps.may_miss(kind));
        let services: BTreeSet<&str> = missed.map(|kind| service_in(kind)).collect();
        if !services.is_empty() {
            let services: Vec<String> = services.into_iter().map(value).collect();
            let _ = writeln!(
                text,
                "Some calls to {} did not work, so it can exist without being here.",
                services.join(", ")
            );
        }
    }

    /// What to say if no type fits `name`.
    fn no_such_type(&self, text: &mut String, name: &str) -> Result<(), AskError> {
        let name = value(&cut(name, 300));
        let _ = if !self.left_out_services()?.is_empty() {
            writeln!(
                text,
                "This copy has no resources of type {name}. Some services were left out of \
                 this copy, {UNKNOWN}"
            )
        } else if self.gaps.types().is_some() {
            writeln!(text, "cloudlore reads no type called {name}, {UNKNOWN}")
        } else {
            writeln!(
                text,
                "This copy has no resources of type {name}. This copy does not say whether \
                 cloudlore reads this type."
            )
        };
        Ok(())
    }

    /// What it means that the copy has no resources of these types.
    fn none_here(&self, text: &mut String, none: Vec<&String>) -> Result<(), AskError> {
        let (unsure, sure): (Vec<_>, Vec<_>) =
            none.into_iter().partition(|kind| self.gaps.may_miss(kind));
        let (listed, sure) = self.listed_by_aws(sure)?;
        if !sure.is_empty() {
            let mut names = String::new();
            list(&mut names, sure.iter().map(|kind| value(kind)), MAX_FEW);
            let _ = writeln!(
                text,
                "cloudlore reads {}, and found none.\nCOVERAGE.md says what its calls leave out.",
                names.trim_end()
            );
        }
        for kind in listed.iter().take(MAX_FEW) {
            let _ = writeln!(
                text,
                "This copy has none of {}, but AWS lists some. They may be deleted recently, or \
                 cloudlore missed them.",
                value(kind)
            );
        }
        for kind in unsure.iter().take(MAX_FEW) {
            let _ = writeln!(
                text,
                "This copy has none of {}, but some calls to {} did not work.",
                value(kind),
                value(service_in(kind))
            );
        }
        Ok(())
    }

    /// Says so if `name` is an ARN of a type that the sync does not read.
    fn unread_arn(&self, text: &mut String, name: &str) -> Result<(), AskError> {
        let read = strings_in(self.meta("arns_read")?.as_deref());
        let arn: Vec<&str> = name.trim().splitn(6, ':').collect();
        let ["arn", _, service, region, account, rest] = arn[..] else {
            return Ok(());
        };
        let word = rest.trim_start_matches('/').split_once([':', '/']);
        let word = word.map(|(word, _)| word);
        let is_read = |shape: &String| {
            let shape: Vec<&str> = shape.splitn(4, ':').collect();
            let [of, in_region, in_account, name] = shape[..] else {
                return false;
            };
            // Those of a bucket or a queue have only the name.
            of == service
                && if name.contains('{') {
                    (region.is_empty(), account.is_empty())
                        == (in_region.is_empty(), in_account.is_empty())
                } else {
                    word == Some(name)
                }
        };
        // An earlier version did not write them.
        if read.is_empty() || read.iter().any(is_read) {
            return Ok(());
        }
        let is_service = |shape: &String| shape.split(':').next() == Some(service);
        let what = match word {
            _ if !read.iter().any(is_service) => {
                format!("cloudlore read nothing of {}", value(&cut(service, 100)))
            }
            Some(word) => {
                let kind = value(&cut(&format!("{service}/{word}"), 100));
                format!("{kind} is not a type that cloudlore read")
            }
            None => "What this ARN names is not a type that cloudlore read".to_owned(),
        };
        let _ = writeln!(
            text,
            "{what} for this copy, so it says nothing about this one."
        );
        Ok(())
    }

    /// Splits types without resources into those that AWS lists all the same, and the others.
    pub(super) fn listed_by_aws<'a>(
        &self,
        kinds: Vec<&'a String>,
    ) -> rusqlite::Result<(Vec<&'a String>, Vec<&'a String>)> {
        let listed = Listed::read(
            self.meta("not_found")?.as_deref(),
            self.meta("not_found_types")?.as_deref(),
        );
        Ok(kinds.into_iter().partition(|kind| listed.has(kind)))
    }

    /// The calls that cloudlore does not make, and that list what `name` means.
    fn not_collected(&self, name: &str, is_loose: bool) -> Result<Vec<String>, AskError> {
        let mut query = self.db.prepare(
            "SELECT DISTINCT service, call FROM coverage
             WHERE status = 'not_supported' AND instr(reason, ?1) = 1 ORDER BY 1, 2",
        )?;
        let rows = query.query_map([NOT_COLLECTED], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let types = self.gaps.types();
        let mut calls = Vec::new();
        for row in rows {
            let (service, call) = row?;
            let listed = listed_by(&service, &call);
            if !is_listed_by(name, &listed, is_loose) {
                continue;
            }
            // Another call reads these. This one would only add a detail, such as `GetUser`.
            let mut read = types.into_iter().flat_map(BTreeMap::keys);
            let is_read = read.any(|kind| is_only_type(&listed, kind));
            if !is_read {
                calls.push(format!("{}:{}", value(&service), value(&call)));
            }
        }
        Ok(calls)
    }

    /// Says so if `name` is about types that the account has and cloudlore does not read.
    pub(super) fn unread(
        &self,
        text: &mut String,
        name: &str,
        is_loose: bool,
    ) -> Result<bool, AskError> {
        let all = not_read_in(self.meta("not_read")?.as_deref());
        let found = all.iter().filter(|(kind, _)| is_type(name, kind, is_loose));
        let found = found.map(|(kind, count)| format!("{count} of {}", value(&cut(kind, 100))));
        let mut names = String::new();
        list(&mut names, found, MAX_FEW);
        let is_there = !names.trim().is_empty();
        if is_there {
            let _ = writeln!(
                text,
                "This account has {}, but cloudlore does not read them. Untagged ones are not \
                 counted.",
                names.trim_end()
            );
        }
        Ok(is_there)
    }
}
