//! The answer to `unused`: what nothing in the copy uses.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use rusqlite::OptionalExtension;
use serde_json::{Map, Value};

use super::by_name::short_name;
use super::last_use::{LONG_UNUSED_DAYS, LastUsed};
use super::maybe_users::MaybeUsers;
use super::text::{Groups, list, write_lines};
use super::types::{as_type, is_only_type, service_in};
use super::{AskError, Copy, MAX_NAMES, Resource, Watch, check_length, is_aws_own};
use crate::database::{FROM_USED, not_used};
use crate::markdown::{shown, value};
use crate::on_its_own::{OUTSIDE, OnItsOwn, Source, names, needs_settings};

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
    /// Rules and schedules that are on, and what fetches its data or its work by itself.
    by_event: Groups,
    running: Groups,
    stacks: Groups,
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
            && self.running.is_empty()
            && self.stacks.is_empty()
            && self.users.is_empty()
            && self.gone.is_empty()
        {
            out.push_str("Nothing. Each is used by or attached to something, or is not there to be used, such as \
                 a setting of the account, a part of a cluster or a key that AWS manages.\n");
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
        if !self.running.is_empty() {
            out.push_str(
                "These are running, or scaling can start them, so do not call them unused:\n",
            );
            self.running.write(out);
        }
        if !self.stacks.is_empty() {
            out.push_str(
                "Nothing uses a stack, but deleting one also deletes what it made, so do not call \
                 these unused:\n",
            );
            self.stacks.write(out);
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
            kind.is_empty() || service_in(one) == as_type(kind) || is_only_type(kind, one)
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
        let _ = writeln!(
            out,
            "{OUTSIDE} Policies that allow every action do not count."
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
        let mut found = Unused::default();
        for resource in all {
            let kind = resource.full_kind();
            found.kinds.insert(kind.clone());
            let mut reasons = self.on_its_own(resource)?;
            reasons.retain(|one| !is_gone(one, &kind, missing.contains_key(&resource.id)));
            if let Some(reason) = reasons.first() {
                let mut name = short_name(resource);
                let group = match reason {
                    OnItsOwn::Address => &mut found.by_address,
                    OnItsOwn::Login => &mut found.users,
                    OnItsOwn::Event => &mut found.by_event,
                    OnItsOwn::Arrives(from) => {
                        let from = names(from, shown);
                        let _ = write!(name, " (from {from})");
                        &mut found.by_event
                    }
                    OnItsOwn::Running | OnItsOwn::Scaled | OnItsOwn::Part => &mut found.running,
                    OnItsOwn::Stack => &mut found.stacks,
                };
                group.add(value(&kind), name);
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

    /// Why a resource can be in use without a link to it.
    pub(super) fn on_its_own(&self, resource: &Resource) -> rusqlite::Result<Vec<OnItsOwn>> {
        let kind = resource.full_kind();
        if !needs_settings(&kind) {
            return Ok(OnItsOwn::of(&kind, &Map::new(), false));
        }
        let mut query = self.db.prepare_cached(
            "SELECT config, EXISTS (SELECT 1 FROM links WHERE to_id = ?1 AND kind = 'scales')
             FROM resources WHERE id = ?1",
        )?;
        let (config, is_scaled): (String, bool) =
            query.query_row([&resource.id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let config: Map<String, Value> = serde_json::from_str(&config).unwrap_or_default();
        let mut reasons = OnItsOwn::of(&kind, &config, is_scaled);
        for reason in &mut reasons {
            if let OnItsOwn::Arrives(sources) = reason {
                for source in sources {
                    self.name_source(resource, source)?;
                }
            }
        }
        Ok(reasons)
    }

    /// Puts the type and name in place of the ARN if the source is here. The ARN can be that of a part,
    /// such as the stream of a table.
    fn name_source(&self, function: &Resource, source: &mut Source) -> rusqlite::Result<()> {
        let Source::Arn(arn) = source else {
            return Ok(());
        };
        let mut query = self.db.prepare_cached(
            "SELECT to_id FROM links WHERE from_id = ?1 AND kind = 'reads_from'
             AND (to_id = ?2 OR substr(?2, 1, length(to_id) + 1) IN (to_id || '/', to_id || ':'))",
        )?;
        let id = query.query_row([&function.id, arn.as_str()], |row| row.get::<_, String>(0));
        // Two in different regions can share a name.
        if let Some(id) = id.optional()?
            && let Some(one) = self.resources("id = ?1", &id)?.pop()
            && one.own_id.is_none()
        {
            *arn = format!("{}/{}", one.full_kind(), one.name);
        }
        Ok(())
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

/// Only the networks that a private zone is attached to can see it, so if all are gone, nobody does.
pub(super) fn is_gone(reason: &OnItsOwn, kind: &str, is_left_behind: bool) -> bool {
    *reason == OnItsOwn::Address && is_left_behind && kind == "route53/hosted-zone"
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
