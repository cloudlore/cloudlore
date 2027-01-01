//! What the policies of a resource allow, and whose policies allow access to it.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use rusqlite::OptionalExtension;

use super::links::Direction;
use super::patterns::covers;
use super::statement::{About, BY_PATH, Statement, shown_detail};
use super::text::{Groups, list};
use super::{AskError, Copy, MAX_NAMES, MAX_WHO, POLICY_KINDS, Resource};
use crate::markdown::{cut, value};

/// A right to one can also be a right to all below it. See [`BY_PATH`].
const PARAMETER: &str = "ssm/parameter";
const OF_PARAMETERS: &str =
    "to_id IN (SELECT id FROM resources WHERE service = 'ssm' AND type = 'parameter')";
/// Policies name the whole for logins to one of these, calls of it or events for it: the cluster, the
/// API or the event bus.
pub(super) const IS_PART: [&str; 4] = [
    "rds/db-instance",
    "apigateway/stage",
    "apigatewayv2/stage",
    "events/rule",
];
/// The links `l` from `f` through which something has rights. A user has the rights of its groups. A
/// group of servers has none of its cluster.
const HOLDS_RIGHTS: &str = "(l.kind IN ('runs', 'assumes_role', 'has_policy') \
     OR l.kind = 'member_of' AND f.service = 'iam')";
/// This runs images, and those have no rights. What runs in other links has a role.
const RUNS_IMAGES: &str = "ecs/task-definition";

const ACCESS_TITLES: [&str; 4] = [
    "Allowed by policies that name or match it",
    "Allowed by policies with a wildcard or an exception",
    "Denied by policies, which wins",
    "UNKNOWN whether these lead to it, because this copy does not have what is behind them",
];

/// Whose policies allow or deny access to one resource, as far as the statements were looked at.
struct Access {
    /// One for each of [`ACCESS_TITLES`].
    groups: [Groups; 4],
    names_role: bool,
    is_by_path: bool,
    limits: BTreeSet<String>,
    /// Who has each policy, by the ID of the policy, role, user or group. With what a role is for.
    around: HashMap<String, Vec<(Resource, String)>>,
    /// How many roles and policies of AWS itself are left out.
    aws_own: usize,
    /// The holders of statements for everything, with only actions of other services.
    other_services: BTreeSet<String>,
}

impl Access {
    fn new() -> Self {
        Self {
            groups: [const { Groups::new() }; 4],
            names_role: false,
            is_by_path: false,
            limits: BTreeSet::new(),
            around: HashMap::new(),
            aws_own: 0,
            other_services: BTreeSet::new(),
        }
    }

    fn write(&self, text: &mut String, resource: &Resource, iam_gaps: bool) {
        if !self.groups.iter().all(Groups::is_empty) {
            text.push_str(
                "Each line below is a whole statement, with its conditions and exceptions.\n",
            );
        }
        for (title, group) in ACCESS_TITLES.iter().zip(&self.groups) {
            if !group.is_empty() {
                let _ = writeln!(text, "{title}:");
                group.write(text);
            }
        }
        if resource.arn.is_none() {
            text.push_str(
                "Who has access is UNKNOWN, because AWS gives no ARN for it, and policies name \
                 things by their ARN.\n",
            );
        } else if self.groups.iter().all(Groups::is_empty) {
            text.push_str(if iam_gaps {
                "No policy that was read allows access to it, but some were not.\n"
            } else {
                "No policy of a role, user or group allows access to it.\n"
            });
        }
        if self.is_by_path && !self.groups[2].is_empty() {
            let _ = writeln!(
                text,
                "A deny on the parameter itself does not stop `{BY_PATH}` on a path above it. Only a \
                 deny of that action on each of those paths does."
            );
        }
        if self.names_role {
            text.push_str(
                "Not followed: who else can take on these roles. Ask `used-by` for a role.\n",
            );
        }
        if self.aws_own > 0 {
            text.push_str("Left out: roles that AWS made for its own services.\n");
        }
        if !self.other_services.is_empty() {
            let _ = writeln!(
                text,
                "Left out: {} that may use * but only with actions of other services.",
                match self.other_services.len() {
                    1 => "1 policy or role".to_owned(),
                    count => format!("{count} policies or roles"),
                }
            );
        }
        write_limits(text, &self.limits);
    }
}

impl Copy {
    /// What the policies of a resource allow, through its role, groups and task definition.
    pub(super) fn allowed(&self, text: &mut String, resource: &Resource) -> Result<(), AskError> {
        let mut groups = [Groups::default(), Groups::default()];
        let mut limits = BTreeSet::new();
        let (mut missing, mut is_iam) = (BTreeSet::new(), false);
        for (holder, role_use) in self.around(resource, Direction::Uses)? {
            self.add_limits(&holder, &mut limits)?;
            missing.extend(self.missing_holders(&holder)?);
            is_iam |= holder.service == "iam";
            for statement in self.statements("WHERE from_id = ?1", &[&holder.id])? {
                let mut what = shown_detail(&statement.detail);
                let _ = write!(what, " (policy in {}", holder.label());
                if !role_use.is_empty() {
                    let _ = write!(what, ", {}", value(&role_use));
                }
                what.push(')');
                let mut to = if statement.is_except {
                    "everything except NotResource".to_owned()
                } else {
                    match &statement.to {
                        Some(id) => self.by_id(id)?.map_or_else(|| value(id), |r| r.label()),
                        None => value(&cut(&statement.to_ref, 300)),
                    }
                };
                // Unless the ARN itself covers these.
                let below = statement.below().filter(|_| !statement.is_except);
                if below.is_some_and(|below| !covers(&statement.to_ref, &below)) {
                    let _ = write!(to, " and with `{BY_PATH}` all parameters below it");
                }
                groups[usize::from(statement.is_deny)].add(what, to);
            }
        }
        for (title, group) in ["Its policies allow", "Its policies deny, which wins"]
            .iter()
            .zip(&groups)
        {
            if !group.is_empty() {
                let _ = writeln!(text, "{title}:");
                group.write(text);
            }
        }
        if !missing.is_empty() {
            let else_ = if groups.iter().all(Groups::is_empty) {
                ""
            } else {
                " else"
            };
            let _ = write!(
                text,
                "What{else_} its policies allow is UNKNOWN, because this copy does not have "
            );
            let mut names = String::new();
            list(
                &mut names,
                missing.iter().map(|one| value(&cut(one, 300))),
                MAX_WHO,
            );
            let _ = writeln!(text, "{}.", names.trim_end());
        }
        if is_iam && self.iam()?.1 {
            text.push_str(
                "INCOMPLETE: some calls to IAM failed, so some of its policies may be missing here.\n",
            );
        }
        write_limits(text, &limits);
        Ok(())
    }

    /// The roles, groups and policies that a resource has and that are not in this copy. A wildcard
    /// names none.
    fn missing_holders(&self, resource: &Resource) -> rusqlite::Result<Vec<String>> {
        let mut query = self.db.prepare_cached(&format!(
            "SELECT DISTINCT l.to_ref FROM links l JOIN resources f ON f.id = l.from_id
             WHERE l.from_id = ?1 AND l.to_id IS NULL AND NOT l.is_pattern AND {HOLDS_RIGHTS}
                 AND NOT (l.kind = 'runs' AND f.service || '/' || f.type = '{RUNS_IMAGES}')"
        ))?;
        let rows = query.query_map([&resource.id], |row| row.get(0))?;
        rows.collect()
    }

    /// Whose policies allow or deny access to a resource.
    pub(super) fn allowed_on(
        &self,
        text: &mut String,
        resource: &Resource,
    ) -> Result<(), AskError> {
        let (has_iam, iam_gaps) = self.iam()?;
        if !has_iam {
            text.push_str(
                "Who has access is UNKNOWN, because this copy has no users, roles and policies.\n",
            );
            return Ok(());
        }
        if iam_gaps {
            text.push_str("INCOMPLETE: some calls to IAM failed, so someone with access may be missing here.\n");
        }
        let whole = self.whole(resource)?;
        let mut access = Access::new();
        for statement in self.statements_on(resource, whole.as_ref())? {
            self.add_access(&mut access, resource, whole.as_ref(), statement)?;
        }
        access.write(text, resource, iam_gaps);
        Ok(())
    }

    /// The statements that may be about a resource, or about the `whole` that it is a part of.
    fn statements_on(
        &self,
        resource: &Resource,
        whole: Option<&Resource>,
    ) -> rusqlite::Result<Vec<Statement>> {
        let mut filter = "WHERE to_id = ?1 OR to_id IS NULL OR kind LIKE '%_all_except'".to_owned();
        if resource.full_kind() == PARAMETER {
            let _ = write!(filter, " OR {OF_PARAMETERS}");
        }
        filter.push_str(" OR to_id = ?2");
        let whole_id = whole.map_or(&resource.id, |whole| &whole.id);
        let ids = [&resource.id, whole_id];
        self.statements(&filter, &ids.map(String::as_str))
    }

    /// Adds what one statement says about a resource, and who has it.
    fn add_access(
        &self,
        access: &mut Access,
        resource: &Resource,
        whole: Option<&Resource>,
        statement: Statement,
    ) -> Result<(), AskError> {
        let mut is_unknown = false;
        let on_whole = whole
            .filter(|whole| statement.is_only_on(whole, resource))
            .and_then(|_| statement.about_part(resource));
        let is_on_whole = on_whole.is_some();
        let about = on_whole.map_or_else(|| statement.about(resource), About::This);
        let detail = match about {
            About::This(detail) => detail,
            About::Below(detail) => {
                access.is_by_path |= !statement.is_deny;
                detail
            }
            About::Unknown => {
                is_unknown = true;
                statement.detail.clone()
            }
            About::OtherActions => {
                access.other_services.insert(statement.holder);
                return Ok(());
            }
            About::Nothing => return Ok(()),
        };
        let Some(holder) = self.by_id(&statement.holder)? else {
            return Ok(());
        };
        // Another resource can have the same ARN, and then the ID is something else.
        let is_named = statement.to.as_ref() == Some(&resource.id)
            || resource.arn.as_ref() == Some(&statement.to_ref);
        let names_whole = is_on_whole && statement.to.is_some();
        let names_it = (is_named || names_whole) && !statement.is_except;
        if holder.is_aws_own() && !names_it {
            access.aws_own += 1;
            return Ok(());
        }
        if !access.around.contains_key(&holder.id) {
            let found = self.around(&holder, Direction::UsedBy)?;
            access.around.insert(holder.id.clone(), found);
        }
        let group = match (statement.is_deny, names_it) {
            _ if is_unknown => 3,
            (true, _) => 2,
            (false, true) => 0,
            (false, false) => 1,
        };
        let mut what = shown_detail(&detail);
        if is_unknown && statement.is_deny {
            what.insert_str(0, "a deny of ");
        }
        if (!names_it || is_on_whole) && !statement.is_except {
            let _ = write!(what, " on {}", value(&cut(&statement.to_ref, 300)));
        }
        let _ = write!(what, " (policy in {})", holder.label());
        let who = access.around.get(&holder.id).map(Vec::as_slice);
        let mut is_held = false;
        for (who, role_use) in who.unwrap_or_default() {
            // A policy does nothing by itself.
            if who.kind == "policy" {
                continue;
            }
            is_held = true;
            access.names_role |= who.kind == "role" && !statement.is_deny;
            self.add_limits(who, &mut access.limits)?;
            let mut label = who.label();
            if !role_use.is_empty() && who.kind != "role" {
                let _ = write!(label, " ({})", value(role_use));
            }
            access.groups[group].add(what.clone(), label);
        }
        if !is_held {
            access.groups[group].add(what, "nobody has this policy".to_owned());
        }
        Ok(())
    }

    /// The ID of what a resource is a part of, if policies name that for logins to the part or calls
    /// of it. See [`Statement::about_part`].
    pub(super) fn whole(&self, resource: &Resource) -> rusqlite::Result<Option<Resource>> {
        if !IS_PART.contains(&resource.full_kind().as_str()) {
            return Ok(None);
        }
        // No event starts a rule that only has a schedule.
        let sql = "SELECT service = 'events'
                 AND json_type(config, '$.ListRules.ScheduleExpression') IS NOT NULL
                 AND json_type(config, '$.ListRules.EventPattern') IS NULL
             FROM resources WHERE id = ?1";
        let mut query = self.db.prepare_cached(sql)?;
        if query.query_row([&resource.id], |row| row.get(0))? {
            return Ok(None);
        }
        self.container(resource)
    }

    /// The same, also for a rule that only has a schedule.
    pub(super) fn container(&self, part: &Resource) -> rusqlite::Result<Option<Resource>> {
        if !IS_PART.contains(&part.full_kind().as_str()) {
            return Ok(None);
        }
        let sql = "SELECT to_id FROM links
             WHERE from_id = ?1 AND kind = 'member_of' AND to_id IS NOT NULL";
        let mut query = self.db.prepare_cached(sql)?;
        let id: Option<String> = query.query_row([&part.id], |row| row.get(0)).optional()?;
        match id {
            Some(id) => Ok(self.resources("id = ?1", &id)?.pop()),
            None => Ok(None),
        }
    }

    /// Whether the copy has anything from IAM, and whether something of it is missing.
    fn iam(&self) -> Result<(bool, bool), AskError> {
        Ok(self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM resources WHERE service = 'iam'),
             EXISTS (SELECT 1 FROM coverage WHERE service = 'iam'
                 AND status IN ('denied', 'failed', 'partial', 'blocked'))",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    /// `at` itself, and what it holds rights through, or who holds rights through it. With each,
    /// what the role on the way is for.
    fn around(
        &self,
        at: &Resource,
        direction: Direction,
    ) -> Result<Vec<(Resource, String)>, AskError> {
        let (this, other) = match direction {
            Direction::Uses => ("from_id", "to_id"),
            Direction::UsedBy => ("to_id", "from_id"),
        };
        let mut query = self.db.prepare_cached(&format!(
            "SELECT DISTINCT l.kind, l.detail, l.{other} FROM links l
             JOIN resources f ON f.id = l.from_id
             WHERE l.{this} = ?1 AND l.{other} IS NOT NULL AND {HOLDS_RIGHTS}"
        ))?;
        let mut all = Vec::new();
        let mut waiting = VecDeque::from([(at.id.clone(), String::new())]);
        let mut seen = HashSet::from([waiting[0].clone()]);
        while let Some((id, role_use)) = waiting.pop_front() {
            let mut rows = query.query([&id])?;
            while let Some(row) = rows.next()? {
                let (kind, detail): (String, String) = (row.get(0)?, row.get(1)?);
                let is_use = kind == "assumes_role" && !detail.is_empty();
                let next = (
                    row.get::<_, String>(2)?,
                    if is_use { detail } else { role_use.clone() },
                );
                if seen.insert(next.clone()) {
                    waiting.push_back(next);
                }
            }
            if let Some(resource) = self.by_id(&id)? {
                all.push((resource, role_use));
            }
        }
        Ok(all)
    }

    pub(super) fn statements(&self, filter: &str, id: &[&str]) -> rusqlite::Result<Vec<Statement>> {
        let mut query = self.db.prepare_cached(&format!(
            "SELECT DISTINCT from_id, kind, detail,
                CASE WHEN kind LIKE '%_all_except' THEN NULL ELSE to_id END,
                CASE WHEN kind LIKE '%_all_except' THEN '' ELSE to_ref END
             FROM (SELECT * FROM links {filter}) WHERE kind IN {POLICY_KINDS} ORDER BY 1, 2, 3, 5"
        ))?;
        let rows = query.query_map(rusqlite::params_from_iter(id), |row| {
            let kind: String = row.get(1)?;
            Ok(Statement {
                holder: row.get(0)?,
                is_deny: kind.starts_with("denies"),
                is_except: kind.ends_with("_all_except"),
                detail: row.get(2)?,
                to: row.get(3)?,
                to_ref: row.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// A permission boundary is an upper limit for what the policies allow.
    fn add_limits(&self, holder: &Resource, all: &mut BTreeSet<String>) -> Result<(), AskError> {
        if !["role", "user"].contains(&holder.kind.as_str()) {
            return Ok(());
        }
        let mut query = self.db.prepare_cached(
            "SELECT t.atom FROM resources r, json_tree(r.config) t
             WHERE r.id = ?1 AND t.key = 'PermissionsBoundaryArn'",
        )?;
        let mut rows = query.query([&holder.id])?;
        while let Some(row) = rows.next()? {
            let limit: Option<String> = row.get(0)?;
            let limit = value(&limit.unwrap_or_default());
            all.insert(format!("{} by {limit}", holder.label()));
        }
        Ok(())
    }

    /// The policies that allow something without naming a resource of this copy, or that allow it on
    /// everything but some resources. Also those for parameters, which can be about more than the one
    /// that they name.
    pub(super) fn open_statements(&self) -> rusqlite::Result<Vec<Statement>> {
        let filter = format!(
            "WHERE to_id IS NULL AND kind = 'grants_access_to' OR kind = 'grants_access_to_all_except'
             OR kind = 'grants_access_to' AND {OF_PARAMETERS}"
        );
        self.statements(&filter, &[])
    }
}

fn write_limits(text: &mut String, limits: &BTreeSet<String>) {
    if !limits.is_empty() {
        text.push_str("A permission boundary limits what these can do:\n");
        list(text, limits.iter().cloned(), MAX_NAMES);
    }
}
