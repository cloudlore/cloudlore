//! Finds what has an address, such as the URL of a queue or the host name of a database.

use std::collections::BTreeSet;

use super::{AskError, Copy, Resource};
use crate::on_its_own::BY_ADDRESS;

impl Copy {
    /// What people and programs reach at `address`. Nothing if several things can have it.
    pub(super) fn at_address(&self, address: &str) -> Result<Vec<Resource>, AskError> {
        let (scheme, rest) = address.split_once("://").unwrap_or(("", address));
        let rest = rest.split(['?', '#']).next().unwrap_or(rest);
        let mut path = rest.split('/');
        let start = path.next().unwrap_or_default();
        if scheme.eq_ignore_ascii_case("s3") {
            return self.resolve(&format!("s3/bucket/{start}"));
        }
        let Some(host) = host(address) else {
            return Ok(Vec::new());
        };
        if let Some(known) = host.strip_suffix(".amazonaws.com") {
            let (first, second) = (path.next().unwrap_or(""), path.next().unwrap_or(""));
            let found = self.by_shape(known, first, second)?;
            if !found.is_empty() {
                return Ok(found);
            }
        }
        self.by_own_address(&host)
    }

    /// Queues, buckets and APIs have no address in their settings, but AWS makes it from the name or
    /// ID. `known` is the host without its end, and the others are the start of the path.
    fn by_shape(&self, known: &str, first: &str, second: &str) -> Result<Vec<Resource>, AskError> {
        let labels: Vec<&str> = known.split('.').collect();
        match labels[..] {
            ["sqs", region] | [region, "queue"] => {
                return self.resolve(&format!("arn:aws:sqs:{region}:{first}:{second}"));
            }
            ["s3", ..] if !first.is_empty() => {
                return self.resolve(&format!("s3/bucket/{first}"));
            }
            [id, "execute-api", region] => {
                let mut found = self.resolve(id)?;
                found.retain(|one| {
                    one.region == region
                        && ["apigateway/rest-api", "apigatewayv2/api"]
                            .contains(&one.full_kind().as_str())
                });
                return Ok(found);
            }
            _ => {}
        }
        // `name.s3.region`, `name.s3-region` or `name.s3-website.region`. The name can have dots.
        let end = [".s3.", ".s3-"].iter().filter_map(|end| known.rfind(end));
        let name = end.max().map(|end| &known[..end]);
        match name.or_else(|| known.strip_suffix(".s3")) {
            Some(name) => self.resolve(&format!("s3/bucket/{name}")),
            None => Ok(Vec::new()),
        }
    }

    /// The one resource with this host in its settings that programs reach by address. Some of these
    /// also name the address of another one, and then they have a link for it.
    fn by_own_address(&self, wanted: &str) -> Result<Vec<Resource>, AskError> {
        let kinds: Vec<String> = BY_ADDRESS
            .iter()
            // A zone names the addresses of others.
            .filter(|kind| **kind != "route53/hosted-zone")
            .chain(&["lambda/function"])
            .map(|kind| format!("'{kind}'"))
            .collect();
        let mut query = self.db.prepare(&format!(
            "SELECT r.id, t.atom FROM resources r, json_tree(r.config) t
             WHERE r.service || '/' || r.type IN ({}) AND instr(lower(r.config), ?1)
             AND t.type = 'text' AND instr(lower(t.atom), ?1)
             AND NOT EXISTS (SELECT 1 FROM links l
                 WHERE l.from_id = r.id AND l.to_id IS NULL AND instr(lower(l.to_ref), ?1))",
            kinds.join(", ")
        ))?;
        let mut rows = query.query([wanted])?;
        let mut ids = BTreeSet::new();
        while let Some(row) = rows.next()? {
            let atom: String = row.get(1)?;
            if host(&atom).as_deref() == Some(wanted) {
                ids.insert(row.get::<_, String>(0)?);
            }
        }
        let mut linked = self
            .db
            .prepare("SELECT to_id FROM links WHERE from_id = ?1 AND to_id IS NOT NULL")?;
        let mut own = Vec::new();
        for id in &ids {
            let to = linked.query_map([id], |row| row.get::<_, String>(0))?;
            let to: Vec<String> = to.collect::<rusqlite::Result<_>>()?;
            if !to.iter().any(|to| to != id && ids.contains(to)) {
                own.push(id);
            }
        }
        match own[..] {
            [id] => Ok(self.by_id(id)?.into_iter().collect()),
            _ => Ok(Vec::new()),
        }
    }
}

/// The host in an address, in lower case. Nothing for a text that is not one.
fn host(address: &str) -> Option<String> {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    let rest = rest.split(['/', '?', '#']).next()?;
    // A login can come before it, and a port after it.
    let rest = rest.rsplit('@').next()?;
    let host = rest.split(':').next()?.trim_end_matches('.');
    let is_host = host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c));
    is_host.then(|| host.to_ascii_lowercase())
}
