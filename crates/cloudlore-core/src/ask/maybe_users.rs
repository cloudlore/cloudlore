//! Which policies with a wildcard or an exception may be about a resource.

use std::collections::{BTreeSet, HashMap};

use super::patterns::{is_indirect, may_lead_to};
use super::statement::{Statement, each_statement, says_use};
use super::{Copy, Resource, is_aws_own};
use crate::glob;

/// Which policies may be about a resource that no link leads to, so that it may be in use.
pub(super) struct MaybeUsers<'a> {
    /// The statements with the ARNs that they can be about.
    open: Vec<(&'a Statement, Vec<String>)>,
    all_but: Vec<&'a Statement>,
    by_wildcard: HashMap<String, Vec<String>>,
    /// What says something about each type. Worked out once, for accounts with many resources.
    kinds: HashMap<String, KindUsers<'a>>,
}

#[derive(Default)]
struct KindUsers<'a> {
    /// Without a wildcard, by ARN.
    exact: HashMap<String, Vec<&'a str>>,
    patterns: Vec<(String, &'a str)>,
    /// The parts of the statements for all but some resources.
    all_but: Vec<(&'a Statement, &'a str)>,
    /// Those that can lead anywhere.
    unknown: Vec<&'a Statement>,
}

impl<'a> MaybeUsers<'a> {
    pub(super) fn new(
        statements: &'a [Statement],
        by_wildcard: HashMap<String, Vec<String>>,
    ) -> Self {
        let (all_but, open): (Vec<_>, Vec<_>) = statements.iter().partition(|one| one.is_except);
        Self {
            open: open.into_iter().map(|one| (one, one.arns())).collect(),
            all_but,
            by_wildcard,
            kinds: HashMap::new(),
        }
    }

    /// The IDs of what has these policies.
    pub(super) fn of(&mut self, resource: &Resource) -> BTreeSet<&str> {
        let by_wildcard = self.by_wildcard.get(&resource.id);
        let mut who: BTreeSet<&str> = by_wildcard
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let Some(arn) = resource.arn.as_deref() else {
            return who;
        };
        let kind = resource.full_kind();
        if !self.kinds.contains_key(&kind) {
            let found = self.kind(resource);
            self.kinds.insert(kind.clone(), found);
        }
        if let Some(users) = self.kinds.get(&kind) {
            who.extend(users.exact.get(arn).into_iter().flatten());
            let patterns = users.patterns.iter();
            let fits = patterns.filter(|(pattern, _)| glob(pattern.as_bytes(), arn.as_bytes()));
            who.extend(fits.map(|(_, holder)| *holder));
            let all_but = users.all_but.iter();
            let fits = all_but.filter(|(one, part)| !one.leaves_out(part, arn));
            who.extend(fits.map(|(one, _)| one.holder.as_str()));
            let unknown = users.unknown.iter();
            let fits = unknown.filter(|one| may_lead_to(&one.to_ref, resource));
            who.extend(fits.map(|one| one.holder.as_str()));
        }
        // A policy for all policies says nothing about itself.
        who.remove(resource.id.as_str());
        who
    }

    /// A policy with all actions, or all but some, says nothing about use.
    fn kind(&self, one_of: &Resource) -> KindUsers<'a> {
        let mut users = KindUsers::default();
        for (one, arns) in &self.open {
            let holder = one.holder.as_str();
            let mut parts = each_statement(&one.detail).into_iter();
            if !parts.any(|part| says_use(part, one_of)) {
                continue;
            }
            for arn in arns {
                if arn.contains(['*', '?']) {
                    users.patterns.push((arn.clone(), holder));
                } else {
                    users.exact.entry(arn.clone()).or_default().push(holder);
                }
            }
            if one.to.is_none() && is_indirect(&one.to_ref) {
                users.unknown.push(one);
            }
        }
        for one in &self.all_but {
            let parts = each_statement(&one.detail).into_iter();
            let parts = parts.filter(|part| says_use(part, one_of));
            users.all_but.extend(parts.map(|part| (*one, part)));
        }
        users
    }
}

impl Copy {
    /// What only wildcards name, where each match has a link of its own.
    pub(super) fn by_wildcard(&self) -> rusqlite::Result<HashMap<String, Vec<String>>> {
        let mut query = self.db.prepare(
            "SELECT DISTINCT to_id, from_id FROM links WHERE is_pattern AND to_id != from_id
             AND kind NOT IN ('grants_access_to_all_except', 'denies_access_to',
                 'denies_access_to_all_except')",
        )?;
        let mut rows = query.query([])?;
        let mut all: HashMap<String, Vec<String>> = HashMap::new();
        while let Some(row) = rows.next()? {
            let holder: String = row.get(1)?;
            if !is_aws_own(&holder) {
                all.entry(row.get(0)?).or_default().push(holder);
            }
        }
        Ok(all)
    }
}
