//! Stores what `unused` finds in a new copy, for SQL.

use std::collections::{BTreeSet, HashMap};

use rusqlite::params;

use super::maybe_users::MaybeUsers;
use super::permissions::IS_PART;
use super::statement::Statement;
use super::unused::is_by_address;
use super::{Copy, POLICY_KINDS, is_aws_own};
use crate::database::{USER, not_used};

/// Names in one cell of the view `unused`.
const MAX_STORED_NAMES: usize = 20;

impl Copy {
    /// Stores what the command `unused` finds, and what SQL cannot work out itself. Only for a new
    /// copy.
    pub(crate) fn store_unused(&self) -> rusqlite::Result<()> {
        let tx = self.db.unchecked_transaction()?;
        let mut insert = self
            .db
            .prepare("INSERT INTO use_not_read VALUES (?1, ?2)")?;
        for (kind, reason) in self.unseen.rows() {
            insert.execute([kind, reason])?;
        }
        if self.is_incomplete()? {
            insert.execute(["*", "This copy is INCOMPLETE, see COVERAGE.md."])?;
        }
        let left_out = self.left_out_services()?;
        if !left_out.is_empty() {
            let reason = format!("These services were not read: {}.", left_out.join(", "));
            insert.execute(["*", &reason])?;
        }
        let mut statements = self.open_statements()?;
        let mut arns = BTreeSet::new();
        for one in statements.iter().filter(|one| !one.is_except) {
            for arn in one.arns() {
                // To GLOB, a bracket has a meaning that it does not have in a policy.
                arns.insert([
                    one.to_ref.clone(),
                    one.detail.clone(),
                    arn.replace('[', "[[]"),
                ]);
            }
        }
        // The same for the parts of what a policy names.
        let kinds = IS_PART.map(|kind| format!("'{kind}'")).join(", ");
        let filter = format!("?1 = '' AND service || '/' || type IN ({kinds})");
        let mut on_whole: HashMap<String, Vec<Statement>> = HashMap::new();
        for part in self.resources(&filter, "")? {
            let (Some(whole), Some(arn)) = (self.whole(&part)?, &part.arn) else {
                continue;
            };
            if !on_whole.contains_key(&whole.id) {
                let filter = "WHERE to_id = ?1 AND kind = 'grants_access_to'";
                let mut found = self.statements(filter, &[&whole.id])?;
                let by_pattern =
                    |one: &&Statement| one.to.is_none() && one.to_ref != "*" && one.is_on(&whole);
                found.extend(statements.iter().filter(by_pattern).cloned());
                on_whole.insert(whole.id.clone(), found);
            }
            for one in on_whole.get(&whole.id).into_iter().flatten() {
                if one.is_only_on(&whole, &part) && one.about_part(&part).is_some() {
                    let arn = arn.replace('[', "[[]");
                    arns.insert([one.to_ref.clone(), one.detail.clone(), arn]);
                }
            }
        }
        let mut insert = self
            .db
            .prepare("INSERT INTO policy_arns VALUES (?1, ?2, ?3)")?;
        for one in arns {
            insert.execute(one)?;
        }
        statements.retain(|statement| !is_aws_own(&statement.holder));
        let names = self.holders()?;
        let mut users_of = MaybeUsers::new(&statements, self.by_wildcard()?);
        let missing = self.attached_to_missing()?;
        let shared = self.shared()?;
        let self_started = self.self_started()?;
        let mut insert = self.db.prepare("INSERT INTO not_used VALUES (?1, ?2)")?;
        for resource in self.resources(&format!("?1 = '' AND {}", not_used()), "")? {
            let kind = resource.full_kind();
            let who = if is_by_address(&kind, missing.contains_key(&resource.id)) {
                Some("programs that know its address".to_owned())
            } else if self_started.contains(&resource.id) {
                Some("events or its schedule".to_owned())
            } else if kind == USER {
                Some("whoever logs in as this user".to_owned())
            } else {
                let missing = missing.get(&resource.id).into_iter().flatten();
                let mut who: Vec<String> = missing
                    .map(|to| format!("{to} (not in this copy)"))
                    .collect();
                let shared = shared.get(&resource.id).into_iter().flatten();
                who.extend(shared.map(|one| format!("{one} by its own settings")));
                let holders = users_of.of(&resource).into_iter();
                let holders: BTreeSet<&String> = holders.filter_map(|id| names.get(id)).collect();
                who.extend(holders.into_iter().cloned());
                if who.len() > MAX_STORED_NAMES {
                    let more = who.len() - MAX_STORED_NAMES;
                    who.truncate(MAX_STORED_NAMES);
                    who.push(format!("and {more} more"));
                }
                (!who.is_empty()).then(|| who.join(","))
            };
            insert.execute(params![resource.id, who])?;
        }
        drop(insert);
        tx.commit()
    }

    /// Type and name of everything that has a policy, by ID.
    fn holders(&self) -> rusqlite::Result<HashMap<String, String>> {
        let mut query = self.db.prepare(&format!(
            "SELECT id, type || ' ' || name FROM resources
             WHERE id IN (SELECT from_id FROM links WHERE is_pattern OR kind IN {POLICY_KINDS})"
        ))?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    }
}
