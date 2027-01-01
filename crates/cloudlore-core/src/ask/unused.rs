//! The answer to `unused`: what nothing in the copy uses.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use serde_json::{Map, Value};

use super::by_name::short_name;
use super::last_use::{LONG_UNUSED_DAYS, LastUsed};
use super::maybe_users::MaybeUsers;
use super::text::{Groups, list, write_lines};
use super::types::{is_only_type, service_in};
use super::{AskError, Copy, MAX_NAMES, Resource, Watch, check_length, is_aws_own};
use crate::database::{BY_ADDRESS, FROM_USED, SELF_STARTED, USER, is_self_started, not_used};
use crate::markdown::value;

const LEFT_BEHIND: &str = "Left behind by something that no longer exists:";

/// What nothing in the copy uses, by what else is known about it.
#[derive(Default)]
struct Unused {
    free: Groups,
    /// Only policies with a wildcard or an exception cover these.
    maybe: Groups,
    /// Their own settings let others use these.
    by_own: Groups,
    by_address: Groups,
    /// Rules and schedules that are on, and what fetches its data by itself.
    by_event: Groups,
    users: Groups,
    /// One line for each that is only attached to things that are not in the copy.
    gone: Vec<String>,
    /// The types of all of them.
    kinds: BTreeSet<String>,
}

impl Unused {
    fn write(&self, out: &mut String) {
        if self.free.is_empty()
            && self.maybe.is_empty()
            && self.by_own.is_empty()
            && self.by_address.is_empty()
            && self.by_event.is_empty()
            && self.users.is_empty()
            && self.gone.is_empty()
        {
            out.push_str("Nothing. Each is used by or attached to something, or is not there to be used, such as \
                 a setting of the account or a key that AWS manages.\n");
        }
        if !self.free.is_empty() {
            out.push_str("Nothing in this copy uses these:\n");
            self.free.write(out);
        }
        if !self.maybe.is_empty() {
            out.push_str(
                "Only policies with a wildcard or an exception cover these, so they may be in use. \
                 `cloudlore used-by NAME` shows the policies:\n",
            );
            self.maybe.write(out);
        }
        if !self.by_own.is_empty() {
            out.push_str(
                "Their own policy, grants or access list let others use these, so they may be in \
                 use. `cloudlore used-by NAME` shows whom:\n",
            );
            self.by_own.write(out);
        }
        if !self.by_address.is_empty() {
            out.push_str(
                "Nothing here says who uses these, but programs connect to them by address, so do not \
                 call them unused:\n",
            );
            self.by_address.write(out);
        }
        if !self.by_event.is_empty() {
            out.push_str("Events or a schedule start these, so do not call them unused:\n");
            self.by_event.write(out);
        }
        if !self.users.is_empty() {
            out.push_str(
                "People or programs may log in as these users, and this copy does not say when they \
                 last did, so do not call them unused:\n",
            );
            self.users.write(out);
        }
    }
}

impl Copy {
    /// What nothing in the copy uses.
    pub fn unused(&self, kind: Option<&str>) -> Result<String, AskError> {
        let _watch = Watch::answer()?;
        let mut out = String::new();
        let kind = kind.unwrap_or_default().trim();
        check_length([kind].into_iter())?;
        // A whole service, or as in `find`, so `Volume` and `volumes` work too.
        let fits = |one: &str| {
            kind.is_empty() || service_in(one) == kind.to_lowercase() || is_only_type(kind, one)
        };
        let every = self.of_types(fits, "1")?;
        if every.is_empty() {
            return self.no_such_kind(kind);
        }
        let all = self.of_types(fits, &not_used())?;
        let (mut found, last_used) = self.sort_unused(&all)?;
        let old_roles = old_roles(&every, &last_used);
        let services = every.iter().filter(|_| !kind.is_empty());
        let left_behind = self.left_behind(&services.map(|one| one.service.as_str()).collect())?;
        if !(all.is_empty() && old_roles.is_empty()) {
            self.warn_incomplete(&mut out)?;
        }
        if !old_roles.is_empty() {
            found.kinds.insert("iam/role".to_owned());
        }
        out.push_str(&self.unseen.lines(&found.kinds, false));
        found.write(&mut out);
        let old = format!(
            "Roles that something here names, but that nobody used in the {LONG_UNUSED_DAYS} days \
             before this copy:"
        );
        let missing = "Attached to or used by only things that are not in this copy. AWS may have \
             deleted those, or cloudlore did not collect them:";
        write_lines(&mut out, missing, &found.gone);
        write_lines(&mut out, &old, &old_roles);
        write_lines(&mut out, LEFT_BEHIND, &left_behind);
        if !kind.is_empty() {
            self.unread(&mut out, kind, true)?;
        }
        out.push_str(
            "Things that run by themselves, such as services and functions, are here too. Use from \
             outside this copy is not known, and policies that allow every action do not count.\n",
        );
        out.push_str(&self.footer()?);
        Ok(out)
    }

    /// The answer if the copy has nothing of a type. An empty `kind` means every type.
    fn no_such_kind(&self, kind: &str) -> Result<String, AskError> {
        let mut out = String::new();
        if kind.is_empty() {
            out.push_str("This copy has no resources.\n");
        } else {
            self.why_absent(&mut out, kind, true)?;
        }
        // Of every service, because the type that is gone can be the one that was asked for.
        write_lines(&mut out, LEFT_BEHIND, &self.left_behind(&BTreeSet::new())?);
        self.overview(&mut out)?;
        out.push_str(&self.footer()?);
        Ok(out)
    }

    /// Says for each of `all` why it may be in use after all. Also returns when the other roles were
    /// last used.
    fn sort_unused(
        &self,
        all: &[Resource],
    ) -> Result<(Unused, HashMap<String, LastUsed>), AskError> {
        let missing = self.attached_to_missing()?;
        let shared = self.shared()?;
        let mut statements = self.open_statements()?;
        // They may look at everything, which says nothing.
        statements.retain(|statement| !is_aws_own(&statement.holder));
        let mut users_of = MaybeUsers::new(&statements, self.by_wildcard()?);
        let mut last_used = self.last_used()?;
        let self_started = self.self_started()?;
        let mut found = Unused::default();
        for resource in all {
            let kind = resource.full_kind();
            found.kinds.insert(kind.clone());
            if is_by_address(&kind, missing.contains_key(&resource.id)) {
                found.by_address.add(value(&kind), short_name(resource));
                continue;
            }
            if self_started.contains(&resource.id) {
                found.by_event.add(value(&kind), short_name(resource));
                continue;
            }
            if kind == USER {
                found.users.add(value(&kind), short_name(resource));
                continue;
            }
            let last_used = last_used.remove(&resource.id);
            let last_used =
                last_used.map_or_else(String::new, |role| format!(" ({})", role.when()));
            let is_covered = !users_of.of(resource).is_empty();
            let is_shared = shared.contains_key(&resource.id);
            if let Some(targets) = missing.get(&resource.id) {
                let too = if is_shared {
                    " (its own policy, grants or access list let others use it too)"
                } else if is_covered {
                    " (policies with a wildcard or an exception cover it too)"
                } else {
                    ""
                };
                let mut line = format!("{}{last_used}{too}: ", resource.label());
                list(&mut line, targets.iter().map(|to| value(to)), MAX_NAMES);
                found.gone.push(line);
            } else {
                let group = match (is_shared, is_covered) {
                    (true, _) => &mut found.by_own,
                    (false, true) => &mut found.maybe,
                    (false, false) => &mut found.free,
                };
                group.add(value(&kind), short_name(resource) + &last_used);
            }
        }
        Ok((found, last_used))
    }

    /// Says so if something that uses them can be missing in this copy.
    fn warn_incomplete(&self, out: &mut String) -> rusqlite::Result<()> {
        let mut why = Vec::new();
        if self.is_incomplete()? {
            why.push("this copy is INCOMPLETE");
        }
        if !self.left_out_services()?.is_empty() {
            why.push("some services were not read");
        }
        if !why.is_empty() {
            let _ = writeln!(
                out,
                "Do not call these unused, because {}. The last line says what is missing.",
                why.join(" and ")
            );
        }
        Ok(())
    }

    /// What each resource is attached to, or used by, that is not in this copy.
    pub(super) fn attached_to_missing(
        &self,
    ) -> rusqlite::Result<HashMap<String, BTreeSet<String>>> {
        let mut query = self.db.prepare(&format!(
            "SELECT from_id, to_ref FROM links WHERE to_id IS NULL AND kind IN {FROM_USED}"
        ))?;
        let mut rows = query.query([])?;
        let mut all: HashMap<String, BTreeSet<String>> = HashMap::new();
        while let Some(row) = rows.next()? {
            let to: String = row.get(1)?;
            all.entry(row.get(0)?).or_default().insert(to);
        }
        Ok(all)
    }

    /// The IDs of what events or a schedule start.
    pub(super) fn self_started(&self) -> rusqlite::Result<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        let can_be = format!("?1 = '' AND service || '/' || type IN {SELF_STARTED}");
        for one in self.resources(&can_be, "")? {
            if self.is_self_started(&one)? {
                ids.insert(one.id);
            }
        }
        Ok(ids)
    }

    pub(super) fn is_self_started(&self, resource: &Resource) -> rusqlite::Result<bool> {
        let kind = resource.full_kind();
        if !SELF_STARTED.contains(&format!("'{kind}'")) {
            return Ok(false);
        }
        let config: String = self.db.query_row(
            "SELECT config FROM resources WHERE id = ?1",
            [&resource.id],
            |row| row.get(0),
        )?;
        let config: Map<String, Value> = serde_json::from_str(&config).unwrap_or_default();
        Ok(is_self_started(&kind, &config))
    }

    /// One line for each thing whose owner is gone, in these services. Without any, in all.
    fn left_behind(&self, services: &BTreeSet<&str>) -> Result<Vec<String>, AskError> {
        let mut query = self.db.prepare(
            "SELECT service, call, coalesce(parent, ''), reason FROM coverage
             WHERE status = 'left_behind'
             AND (?1 = '[]' OR service IN (SELECT value FROM json_each(?1)))
             ORDER BY 1, 2, 3, 4",
        )?;
        let rows = query.query_map([serde_json::json!(services).to_string()], |row| {
            let part = |column| row.get::<_, String>(column).map(|text| value(&text));
            Ok(format!(
                "{}:{} for {}: {}\n",
                part(0)?,
                part(1)?,
                part(2)?,
                part(3)?
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Whether people and programs can use it without a link. Only the networks that a private zone is
/// attached to can see it, so if all are gone, nobody does.
pub(super) fn is_by_address(kind: &str, is_left_behind: bool) -> bool {
    BY_ADDRESS.contains(&kind) && !(is_left_behind && kind == "route53/hosted-zone")
}

/// One line for each role that nobody used for long, with `last_used` by ID.
fn old_roles(every: &[Resource], last_used: &HashMap<String, LastUsed>) -> Vec<String> {
    // The rest has links, for example from a policy that lets someone pass the role on.
    let mut old_roles = Vec::new();
    for role in every.iter().filter(|one| one.kind == "role") {
        let used = last_used.get(&role.id).filter(|used| used.is_long_ago);
        // Nobody can delete the ones that AWS made.
        let is_ours = !role.is_aws_own() && !role.id.contains(":role/aws-reserved/");
        if let Some(used) = used.filter(|_| is_ours) {
            old_roles.push(format!("{}: {}\n", role.label(), used.when()));
        }
    }
    old_roles
}
