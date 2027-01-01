//! Finds the resources that someone means with a name, and what each of them is called.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use super::patterns::{forms, service_of};
use super::text::list;
use super::{AskError, Copy, MAX_FEW, MAX_WHO, Resource};
use crate::markdown::{cut, value};
use crate::snapshot::not_found_in;

impl Copy {
    /// The resources that someone can mean with `name`.
    pub(super) fn resolve(&self, name: &str) -> Result<Vec<Resource>, AskError> {
        let name = name.trim().trim_end_matches('/');
        if name.is_empty() {
            return Err(AskError::NoName);
        }
        for filter in [
            // The last one is the ID at the end of an ARN, such as `sg-123`. It belongs here,
            // because anyone can give another resource that ID as its name.
            "?1 IN (id, arn, path, name, type || '/' || name, service || '/' || name, \
             service || '/' || type || '/' || name) \
             OR substr(id, -length(?1) - 1) IN ('/' || ?1, ':' || ?1)",
            "lower(?1) IN (lower(id), lower(arn), lower(name), lower(type || '/' || name), \
             lower(service || '/' || name), lower(service || '/' || type || '/' || name))",
        ] {
            let found = self.resources(filter, name)?;
            if !found.is_empty() {
                return Ok(found);
            }
        }
        // As the answers write it, such as `web (i-123)`.
        let own_id = name
            .strip_suffix(')')
            .and_then(|name| name.rsplit_once(" ("));
        if let Some((name, id)) = own_id {
            let name = without_marks(name);
            let mut found = self.resolve(&without_marks(id))?;
            found.retain(|one| name.ends_with(&without_marks(&cut(&one.name, 300))));
            return Ok(found);
        }
        let plain = without_marks(name);
        if plain == name || plain.is_empty() {
            return Ok(Vec::new());
        }
        self.resolve(&plain)
    }

    /// What `name` means if AWS also uses it for something in the copy, or for a part of that. With
    /// a line that says so. Only the line if the copy has another version of it.
    pub(super) fn other_name(
        &self,
        name: &str,
    ) -> Result<Option<(Vec<Resource>, String)>, AskError> {
        let name = name.trim().trim_end_matches('/');
        let shown = value(&cut(name, 300));
        let is_arn = name.starts_with("arn:");
        let mut wholes = if is_arn { forms(name) } else { Vec::new() };
        // What comes after a colon is a version, an alias or something else inside. After a slash
        // it can be the rest of a name.
        let mut rest = name;
        while let Some((start, _)) = rest.rsplit_once(':') {
            let is_whole = if is_arn {
                start.matches(':').count() >= 5
            } else {
                start.contains([':', '/'])
            };
            if !is_whole {
                break;
            }
            wholes.push(start.to_owned());
            rest = start;
        }
        // Who took on a role has an ARN with the name of the role, but without its path.
        let mut session = None;
        if let ["arn", _, "sts", _, account, rest] = name.splitn(6, ':').collect::<Vec<_>>()[..]
            && let Some(rest) = rest.strip_prefix("assumed-role/")
        {
            session = Some(account);
            wholes = vec![format!(
                "iam/role/{}",
                rest.split('/').next().unwrap_or(rest)
            )];
        }
        for whole in wholes.iter().filter(|one| !one.contains(['*', '?'])) {
            let mut found = self.resolve(whole)?;
            if let Some(account) = session {
                found.retain(|role| {
                    let arn = role.arn.as_deref();
                    arn.and_then(|arn| arn.split(':').nth(4)) == Some(account)
                });
            }
            let others = self.other_versions(name, whole)?;
            if !others.is_empty() {
                let mut arns = String::new();
                list(
                    &mut arns,
                    others.iter().map(|arn| value(&cut(arn, 300))),
                    MAX_WHO,
                );
                let note = format!(
                    "{shown} is not in this copy, but another version is: {}. The two can differ, \
                     so this does not answer for it.\n",
                    arns.trim_end()
                );
                return Ok(Some((Vec::new(), note)));
            }
            if !found.is_empty() {
                // Only whole names. A cut one would lose the end of its mark.
                let mut labels = String::new();
                list(&mut labels, found.iter().map(Resource::label), MAX_FEW);
                let labels = labels.trim_end();
                let note = if session.is_some() {
                    format!("{shown} is a session of {labels}. This is about {labels}.\n")
                } else if name.ends_with(":*") {
                    format!("{shown} is everything in {labels}. This is about {labels}.\n")
                } else {
                    format!(
                        "{shown} is part of {labels}. cloudlore did not read that part. This is \
                         about all of {labels}.\n"
                    )
                };
                return Ok(Some((found, note)));
            }
        }
        let mut owners = self.has_as_own_arn(name)?;
        if owners.is_empty() {
            // A key goes by one of its aliases here, and people write the others in the same way.
            let alias = ["kms/key/", "key/"]
                .iter()
                .find_map(|start| name.strip_prefix(start))
                .unwrap_or(name);
            if !alias.contains([':', '/']) {
                owners = self.has_as_own_arn(&format!("alias/{alias}"))?;
            }
        }
        let [(id, path)] = owners.as_slice() else {
            let found = self.at_address(name)?;
            let [one] = found.as_slice() else {
                return Ok(None);
            };
            let label = one.label();
            let note = format!("{shown} leads to {label}. This is about {label}.\n");
            return Ok(Some((found, note)));
        };
        let Some(owner) = self.by_id(id)? else {
            return Ok(None);
        };
        let label = owner.label();
        let path = value(path);
        let note =
            format!("{shown} is in the settings of {label}, as {path}. This is about {label}.\n");
        Ok(Some((vec![owner], note)))
    }

    /// The ARNs in the copy that only differ from `name` in what comes after `whole`, such as the
    /// revision of a task definition.
    fn other_versions(&self, name: &str, whole: &str) -> rusqlite::Result<Vec<String>> {
        let version = name
            .strip_prefix(whole)
            .and_then(|end| end.strip_prefix(':'));
        let is_number = version.is_some_and(|text| text.bytes().all(|c| c.is_ascii_digit()));
        // Otherwise it is only the type, and all of that type would fit.
        let has_name = !whole.starts_with("arn:")
            || whole
                .splitn(6, ':')
                .nth(5)
                .is_some_and(|rest| rest.contains([':', '/']));
        if !is_number || !has_name {
            return Ok(Vec::new());
        }
        // The last part of an ARN here has to be a version too.
        let sql = "SELECT arn FROM (SELECT arn, rtrim(arn, '0123456789') AS start FROM resources)
             WHERE start != arn AND (start = ?1 || ':'
                 OR substr(start, -length(?1) - 2) IN (':' || ?1 || ':', '/' || ?1 || ':'))
             ORDER BY length(arn), arn";
        let mut query = self.db.prepare(sql)?;
        let rows = query.query_map([whole], |row| row.get(0))?;
        rows.collect()
    }

    /// The resources with `name` in their settings as an ARN of their own service that is not a link
    /// to something else, such as the alias of a key. With the place.
    fn has_as_own_arn(&self, name: &str) -> rusqlite::Result<Vec<(String, String)>> {
        // Without one of these, it can be any text.
        if !name.contains([':', '/']) {
            return Ok(Vec::new());
        }
        let mut query = self.db.prepare(
            "SELECT r.id, t.fullkey, r.arn, t.atom FROM resources r, json_tree(r.config) t
             WHERE instr(r.config, ?1) AND t.type = 'text' AND t.atom LIKE 'arn:%'
             AND (t.atom = ?1 OR substr(t.atom, -length(?1) - 1) = ':' || ?1)
             AND NOT EXISTS (SELECT 1 FROM links l WHERE l.from_id = r.id AND l.to_ref = t.atom)
             ORDER BY r.id, t.id",
        )?;
        let mut rows = query.query([name])?;
        let mut all: Vec<(String, String)> = Vec::new();
        while let Some(row) = rows.next()? {
            let (id, path): (String, String) = (row.get(0)?, row.get(1)?);
            let (own, other): (Option<String>, String) = (row.get(2)?, row.get(3)?);
            let is_own = own.is_some_and(|own| service_of(&own) == service_of(&other));
            if is_own && all.last().is_none_or(|(last, _)| *last != id) {
                all.push((id, path));
            }
        }
        Ok(all)
    }

    /// Whose settings or policies name something that is not in this copy.
    fn who_names(&self, name: &str) -> Result<BTreeSet<String>, AskError> {
        let sql = "SELECT DISTINCT from_id FROM links WHERE to_ref = ?1 AND to_id IS NULL";
        let mut query = self.db.prepare(sql)?;
        let rows = query.query_map([name.trim()], |row| row.get(0))?;
        let mut ids: Vec<String> = rows.collect::<rusqlite::Result<_>>()?;
        ids.extend(
            self.has_as_own_arn(name.trim())?
                .into_iter()
                .map(|(id, _)| id),
        );
        let mut names = BTreeSet::new();
        for id in ids {
            names.extend(self.by_id(&id)?.map(|one| one.label()));
        }
        Ok(names)
    }

    pub(super) fn named_by(&self, text: &mut String, name: &str) -> Result<(), AskError> {
        let who = self.who_names(name)?;
        if !who.is_empty() {
            text.push_str("These name it: ");
            list(text, who.into_iter(), MAX_FEW);
        }
        Ok(())
    }

    pub(super) fn not_found(&self, text: &mut String, name: &str) -> Result<(), AskError> {
        let _ = writeln!(text, "Nothing in this copy is called {}.", value(name));
        self.named_by(text, name)?;
        let mut parts = name.trim().trim_end_matches('/').rsplit(['/', ':']);
        let last = parts.clone().next();
        // Not a version.
        let word = parts.find(|part| part.chars().any(char::is_alphabetic));
        let near = word.or(last).unwrap_or(name);
        let near = self.resources("instr(lower(name), lower(?1))", near)?;
        if !near.is_empty() {
            text.push_str("Similar names:\n");
            list(text, near.iter().map(Resource::label), 20);
        }
        for arn in not_found_in(self.meta("not_found")?.as_deref()) {
            let is_same = |last: &str| arn.rsplit(['/', ':']).next() == Some(last);
            if last.is_some_and(|last| !last.is_empty() && is_same(last)) {
                let _ = writeln!(
                    text,
                    "AWS lists {}, but it is not in this copy. It may be deleted recently, or \
                     cloudlore missed it.",
                    value(&cut(&arn, 300))
                );
            }
        }
        let _ = writeln!(text, "Services in this copy: {}", self.services()?);
        Ok(())
    }
}

/// Its name, and its ID if others have the same name.
pub(super) fn short_name(resource: &Resource) -> String {
    let name = if resource.name.is_empty() {
        &resource.id
    } else {
        &resource.name
    };
    let name = value(&cut(name, 300));
    match &resource.own_id {
        Some(id) => format!("{name} ({id})"),
        None => name,
    }
}

/// For resources that look the same because they share service, type and name, a text that tells
/// them apart, by ID. This is the end of the ID, such as `igw-123`, or all of it if the ends are
/// the same too.
pub(super) fn own_ids(all: &[Resource]) -> HashMap<String, String> {
    let mut same: HashMap<_, Vec<&str>> = HashMap::new();
    for resource in all {
        let key = (&resource.service, &resource.kind, short_name(resource));
        same.entry(key).or_default().push(&resource.id);
    }
    let mut own = HashMap::new();
    for ((_, _, name), ids) in same.into_iter().filter(|(_, ids)| ids.len() > 1) {
        let end = |id: &str| value(id.rsplit(['/', ':']).next().unwrap_or(id));
        let ends: HashSet<String> = ids.iter().map(|id| end(id)).collect();
        let is_enough = ends.len() == ids.len() && !ends.contains(&name) && !ends.contains("");
        for id in ids {
            own.insert(id.to_owned(), if is_enough { end(id) } else { value(id) });
        }
    }
    own
}

/// A name without the marks that [`value`] puts around it.
fn without_marks(name: &str) -> String {
    name.replace('`', "")
}

/// Names it so that nothing else fits, for when several share a name.
pub(super) fn address(resource: &Resource) -> String {
    format!("{} = {}", resource.label(), value(&resource.path))
}
