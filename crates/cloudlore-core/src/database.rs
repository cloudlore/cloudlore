//! The database of a copy: its tables, how a sync fills them, and what it reads from the copy
//! before.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Map, Value};

use crate::ask::Copy;
use crate::hide::{SafeResource, SafeText};
use crate::snapshot::{PlacedLink, PlacedResource, is_refused};
use crate::{CoverageRow, NOTHING_TO_ASK, Reach, Snapshot, Status};

const TABLES: &str = "
CREATE TABLE resources (
    id TEXT PRIMARY KEY, account TEXT NOT NULL, region TEXT NOT NULL, service TEXT NOT NULL,
    type TEXT NOT NULL, name TEXT NOT NULL, arn TEXT, tags TEXT NOT NULL, config TEXT NOT NULL,
    path TEXT NOT NULL
);
CREATE TABLE links (
    from_id TEXT NOT NULL REFERENCES resources(id), to_id TEXT REFERENCES resources(id),
    to_ref TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL,
    source_field TEXT NOT NULL, is_pattern INTEGER NOT NULL
);
CREATE TABLE coverage (
    service TEXT NOT NULL, region TEXT NOT NULL, call TEXT NOT NULL, parent TEXT,
    status TEXT NOT NULL, reason TEXT NOT NULL, count INTEGER NOT NULL
);
-- What is different from the copy before. `field`, `before` and `after` are only for `changed`.
CREATE TABLE changes (
    change TEXT NOT NULL, id TEXT NOT NULL, region TEXT NOT NULL, service TEXT NOT NULL,
    type TEXT NOT NULL, name TEXT NOT NULL, field TEXT, before TEXT, after TEXT
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE INDEX links_from ON links(from_id);
CREATE INDEX links_to ON links(to_id);
CREATE INDEX links_to_ref ON links(to_ref);
-- The links with names, so that most questions need no join.
CREATE VIEW connections AS
SELECT f.type AS from_type, f.name AS from_name, l.kind, l.detail,
    t.type AS to_type, t.name AS to_name, l.to_ref,
    l.is_pattern, l.source_field AS found_in, f.path AS from_path, t.path AS to_path
FROM links l JOIN resources f ON f.id = l.from_id LEFT JOIN resources t ON t.id = l.to_id;
-- What the policies of a resource allow, through its role, groups and task definition. A
-- statement that allows everything except some resources gives one row without a target.
CREATE VIEW access AS
WITH RECURSIVE holds(who, via, role, role_use) AS (
    SELECT id, id, '', '' FROM resources
    UNION SELECT h.who, l.to_id,
        CASE WHEN l.kind = 'assumes_role' THEN l.to_id ELSE h.role END,
        CASE WHEN l.kind = 'assumes_role' AND l.detail != '' THEN l.detail ELSE h.role_use END
    FROM holds h JOIN links l ON l.from_id = h.via JOIN resources v ON v.id = h.via
    WHERE l.to_id IS NOT NULL AND (l.kind IN ('runs', 'assumes_role', 'has_policy')
        -- A user has the rights of its groups. A group of servers has none of its cluster.
        OR l.kind = 'member_of' AND v.service = 'iam')
),
-- For each role on its own, because a deny of one role says nothing about another.
denied(who, role, policies) AS (
    SELECT h.who, h.role, group_concat(DISTINCT p.name) FROM holds h
    JOIN links d ON d.from_id = h.via JOIN resources p ON p.id = d.from_id
    WHERE d.kind IN ('denies_access_to', 'denies_access_to_all_except')
    GROUP BY h.who, h.role
),
grants AS (
    SELECT from_id, to_id, to_ref, detail, is_pattern FROM links WHERE kind = 'grants_access_to'
    UNION SELECT from_id, NULL, '* except NotResource', detail, 1 FROM links
    WHERE kind = 'grants_access_to_all_except'
)
SELECT f.type AS from_type, f.name AS from_name, g.detail AS actions,
    t.type AS to_type, t.name AS to_name, g.to_ref,
    g.is_pattern, h.role_use, p.type AS policy_type, p.name AS policy_name,
    coalesce(d.policies, '') AS denied_by, f.path AS from_path, t.path AS to_path
FROM grants g JOIN holds h ON h.via = g.from_id
JOIN resources f ON f.id = h.who JOIN resources p ON p.id = g.from_id
LEFT JOIN resources t ON t.id = g.to_id
LEFT JOIN denied d ON d.who = h.who AND d.role = h.role;
-- What nothing in this copy uses, and that is not attached to anything in it. `maybe_used_by`
-- names what it is attached to outside this copy, and those whose policies allow it with a
-- wildcard or for all but some resources, for actions of its own service. A policy with all
-- actions, or all but some, says nothing about use. The command `unused` worked this out.
CREATE TABLE not_used (id TEXT PRIMARY KEY REFERENCES resources(id), maybe_used_by TEXT);
-- What can use a resource of a type without a trace in this copy. The type `*` is every type.
CREATE TABLE use_not_read (type TEXT NOT NULL, reason TEXT NOT NULL);
-- For a policy that names no resource of this copy, the ARNs of resources that it can be about, for
-- GLOB. A policy for the objects in a bucket is about the bucket, for example.
CREATE TABLE policy_arns (to_ref TEXT NOT NULL, actions TEXT NOT NULL, arn TEXT NOT NULL);
CREATE INDEX policy_arns_to ON policy_arns(to_ref, actions);
CREATE VIEW unused AS
SELECT r.service, r.type, r.name, r.id, r.path, n.maybe_used_by,
-- There can be many, and the same for each resource of a type.
(SELECT CASE count(*) WHEN 0 THEN NULL WHEN 1 THEN min(reason)
    ELSE count(*) || ' reasons, see the table use_not_read' END
    FROM use_not_read u WHERE u.type IN ('*', r.service || '/' || r.type)) AS not_read,
iif(r.service = 'iam' AND r.type = 'role',
    json_extract(r.config, '$.GetAccountAuthorizationDetails.RoleLastUsed.LastUsedDate'), NULL
) AS last_used
FROM not_used n JOIN resources r ON r.id = n.id;
";

/// Which resources `r` nothing uses. An answer always asks this, also in a copy of an earlier
/// version, which can have stored something else.
const NOT_USED: &str = "
-- Settings of the whole account, and of a listener, a user pool or something that AWS scales. They are
-- not there to be used, and neither is a stream of metrics.
r.service || '/' || r.type NOT IN ('apigateway/account', 's3control/public-access-block',
    'logs/resource-policy', 'elbv2/listener-rule', 'application-autoscaling/scaling-policy',
    'application-autoscaling/scheduled-action', 'cloudwatch/metric-stream',
    'cognito-idp/identity-provider')
-- Nothing uses an alarm. One that watches only what is gone is still worth a line.
AND NOT (r.service = 'cloudwatch' AND r.type GLOB '*alarm' AND NOT EXISTS (
    SELECT 1 FROM links l WHERE l.from_id = r.id AND l.kind = 'watches'))
-- AWS makes this one in every region, and nobody can delete it.
AND NOT (r.service = 'scheduler' AND r.type = 'schedule-group' AND r.name = 'default')
-- Keys that AWS manages. Nobody can delete them.
AND NOT (r.service = 'kms' AND r.name GLOB 'aws/*')
-- Roles that AWS made for itself.
AND NOT (r.service = 'iam' AND r.type = 'role'
    AND (r.id GLOB '*:role/aws-service-role/*' OR r.id GLOB '*:role/aws-reserved/*'))
-- AWS says that these are in use, and not always in a setting by what.
AND NOT (r.service = 'ec2' AND r.type = 'network-interface'
    AND json_extract(r.config, '$.DescribeNetworkInterfaces.status') IS 'in-use')
AND NOT EXISTS (
    SELECT 1 FROM links l JOIN resources f ON f.id = l.from_id
    WHERE l.to_id = r.id AND l.from_id != r.id AND IS_USE
    AND r.service || '/' || r.type || ' ' || l.kind || ' ' || f.service || '/' || f.type
        NOT IN (OWN_PARTS)
    -- The own nodes of a database or a cache.
    AND NOT (l.kind = 'member_of' AND r.service IN ('rds', 'elasticache'))
)
-- Something else uses one of its own parts, such as a server in a subnet of a network.
AND NOT (r.service || '/' || r.type IN (WHOLES) AND EXISTS (
    WITH RECURSIVE part(id) AS (
        SELECT r.id UNION SELECT l.from_id FROM part p JOIN resources t ON t.id = p.id
        JOIN links l ON l.to_id = p.id JOIN resources f ON f.id = l.from_id
        WHERE t.service || '/' || t.type || ' ' || l.kind || ' ' || f.service || '/' || f.type
            IN (OWN_PARTS)
    )
    SELECT l.from_id FROM part p JOIN links l ON l.to_id = p.id JOIN resources f ON f.id = l.from_id
    WHERE p.id != r.id AND IS_USE
    -- `NOT IN` would work out all parts again for every link.
    EXCEPT SELECT id FROM part
)) AND NOT EXISTS (
    SELECT 1 FROM links l WHERE l.from_id = r.id AND l.kind IN FROM_USED
    -- What is not in this copy may be deleted. A wildcard may fit something that is here.
    AND (l.to_id IS NOT NULL OR l.is_pattern)
)";

/// Links that start at what is used, or at what makes no sense without the other end. An alarm
/// does not use the queue that it watches.
pub(crate) const FROM_USED: &str = "('attached_to', 'used_by', 'scales', 'watches')";

/// Which links `l` from `f` are a use. A wildcard that covers something is not, and neither is a
/// stack that made it, a setting that scales it, an alarm about it, or a key that names what it
/// encrypts in the grant for that.
const IS_USE: &str = "NOT l.is_pattern AND l.kind NOT IN ('grants_access_to_all_except',
    'denies_access_to', 'denies_access_to_all_except', 'scales', 'watches')
    AND NOT (l.kind = 'contains' AND f.type = 'stack')
    AND NOT (l.kind = 'mentions' AND f.service = 'kms' AND f.type = 'key' AND EXISTS (
        SELECT 1 FROM links b
        WHERE b.from_id = l.to_id AND b.to_id = l.from_id AND b.kind = 'encrypted_by'))";

/// What is only a part of something, with the link that says so: the whole, the link and the part. A
/// part goes away with the whole, or says nothing without it, so it is no use of the whole. What
/// uses a part from outside does use the whole.
const OWN_PARTS: &[(&str, &str, &str)] = &[
    // They only say where a load balancer listens.
    ("elbv2/load-balancer", "attached_to", "elbv2/listener"),
    // Each API needs one before anybody can call it.
    ("apigateway/rest-api", "member_of", "apigateway/stage"),
    ("apigatewayv2/api", "member_of", "apigatewayv2/stage"),
    // AWS makes one of most of these with each network. The others hold nothing by themselves.
    ("ec2/vpc", "in_network", "ec2/subnet"),
    ("ec2/vpc", "in_network", "ec2/route-table"),
    // This one says that it is the main one of the network.
    ("ec2/vpc", "attached_to", "ec2/route-table"),
    ("ec2/vpc", "in_network", "ec2/network-acl"),
    ("ec2/vpc", "in_network", "ec2/security-group"),
    ("ec2/vpc", "attached_to", "ec2/internet-gateway"),
    // Rules for the traffic of a subnet.
    ("ec2/subnet", "attached_to", "ec2/route-table"),
    ("ec2/subnet", "attached_to", "ec2/network-acl"),
    // AWS shows these with what they belong to. A gateway is used if a route leads to it.
    ("ec2/nat-gateway", "attached_to", "ec2/address"),
    ("ec2/nat-gateway", "attached_to", "ec2/network-interface"),
    ("ec2/vpc-endpoint", "attached_to", "ec2/network-interface"),
    // They exist only inside a cluster.
    ("eks/cluster", "member_of", "eks/node-group"),
    ("eks/cluster", "member_of", "eks/fargate-profile"),
    ("eks/cluster", "runs_on", "eks/addon"),
    ("eks/cluster", "runs_on", "eks/pod-identity"),
    ("eks/cluster", "grants_access_to", "eks/access-entry"),
    // Where a file system can be reached, and a folder of it.
    ("efs/file-system", "attached_to", "efs/mount-target"),
    ("efs/file-system", "member_of", "efs/access-point"),
    ("efs/mount-target", "attached_to", "ec2/network-interface"),
    // They exist only inside a user pool.
    (
        "cognito-idp/user-pool",
        "member_of",
        "cognito-idp/user-pool-client",
    ),
    (
        "cognito-idp/user-pool",
        "member_of",
        "cognito-idp/identity-provider",
    ),
];

pub(crate) fn is_own_part(whole: &str, link: &str, part: &str) -> bool {
    OWN_PARTS.contains(&(whole, link, part))
}

pub(crate) fn not_used() -> String {
    let list = |all: Vec<String>| {
        let quoted: Vec<String> = all.iter().map(|one| format!("'{one}'")).collect();
        quoted.join(", ")
    };
    let parts = OWN_PARTS.iter();
    let parts = parts.map(|(whole, link, part)| format!("{whole} {link} {part}"));
    let wholes = OWN_PARTS.iter().map(|(whole, ..)| (*whole).to_owned());
    NOT_USED
        .replace("IS_USE", IS_USE)
        .replace("FROM_USED", FROM_USED)
        .replace("OWN_PARTS", &list(parts.collect()))
        .replace("WHOLES", &list(wholes.collect()))
}

/// Programs and people connect to these by an address that they often get from outside AWS, or from
/// a secret. So no link says nothing about use.
pub(crate) const BY_ADDRESS: [&str; 21] = [
    "apigateway/rest-api",
    "apigateway/stage",
    "apigatewayv2/api",
    "apigatewayv2/domain-name",
    "apigatewayv2/stage",
    "cloudfront/distribution",
    "cognito-identity/identity-pool",
    "cognito-idp/user-pool",
    "cognito-idp/user-pool-client",
    "ec2/vpc-endpoint",
    "efs/access-point",
    "efs/file-system",
    "eks/cluster",
    "elasticache/cluster",
    "elasticache/replication-group",
    "elasticache/serverless-cache",
    "elbv2/load-balancer",
    "kinesis/consumer",
    "rds/db-cluster",
    "rds/db-instance",
    "route53/hosted-zone",
];

/// Someone logs in as a user from outside AWS, and cloudlore does not read when that was last.
pub(crate) const USER: &str = "iam/user";

/// Why no link to these is not the same as no use.
pub(crate) const MAY_KNOW: &str = "programs may know its address";
pub(crate) const MAY_LOG_IN: &str = "someone may log in as this user";

pub(crate) const STARTS: &str = "events or its schedule start it";

/// The types that `is_self_started` knows.
pub(crate) const SELF_STARTED: &str =
    "('events/rule', 'scheduler/schedule', 'firehose/delivery-stream')";

/// Whether this runs without anything that leads to it: a rule or a schedule of `EventBridge` that is
/// on, or a Firehose stream that fetches its data from another stream.
pub(crate) fn is_self_started(kind: &str, config: &Map<String, Value>) -> bool {
    let text = |path: &[&str]| {
        let mut steps = path.iter();
        let first = config.get(*steps.next()?)?;
        steps.try_fold(first, |at, step| at.get(step))?.as_str()
    };
    match kind {
        "events/rule" => config.get("ListRules").is_some_and(|rule| {
            let starts = ["EventPattern", "ScheduleExpression"];
            text(&["ListRules", "State"]) != Some("DISABLED")
                && starts.iter().any(|name| rule.get(name).is_some())
        }),
        "scheduler/schedule" => {
            text(&["ListSchedules", "State"]).is_some_and(|state| state != "DISABLED")
        }
        "firehose/delivery-stream" => {
            let call = "DescribeDeliveryStream";
            text(&[call, "DeliveryStreamDescription", "DeliveryStreamType"])
                .is_some_and(|from| from != "DirectPut")
        }
        _ => false,
    }
}

/// Entries in `meta`: the services that `--only` left out, and what stands out next to the copy
/// before.
pub(crate) const NOT_ASKED: &str = "services_not_read";
pub(crate) const COMPARED: &str = "compared";
/// The time of the copy that `changes` compares with, and what to know about it.
pub(crate) const CHANGES_SINCE: &str = "changes_since";
pub(crate) const CHANGES_NOTES: &str = "changes_notes";

/// Fills an empty file. `file` must already exist, so that its permissions are already private.
pub(crate) fn write(
    file: &Path,
    snapshot: &Snapshot,
    resources: &[PlacedResource<'_>],
    links: &[PlacedLink<'_>],
    compared: Option<&str>,
    synced_at: &str,
) -> rusqlite::Result<()> {
    let mut db = Connection::open(file)?;
    // The file is thrown away if anything fails, so it needs no journal next to it.
    db.pragma_update(None, "journal_mode", "OFF")?;
    db.execute_batch(TABLES)?;
    let tx = db.transaction()?;
    for PlacedResource { resource, path } in resources {
        tx.execute(
            "INSERT INTO resources VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                resource.id(),
                resource.account(),
                resource.region(),
                resource.service(),
                resource.kind(),
                resource.name(),
                resource.arn(),
                resource.tags().to_string(),
                Value::Object(resource.config().clone()).to_string(),
                path,
            ],
        )?;
    }
    for placed in links {
        tx.execute(
            "INSERT INTO links VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                placed.from.resource.id(),
                placed.to.map(|to| to.resource.id()),
                placed.link.to_ref,
                placed.link.kind,
                placed.link.detail,
                placed.link.source_field,
                placed.link.by_wildcard || placed.to.is_none() && placed.link.is_pattern(),
            ],
        )?;
    }
    for row in &snapshot.coverage {
        insert_coverage(&tx, row)?;
    }
    let few_missing = few_missing(&snapshot.coverage);
    if !few_missing.is_empty() {
        let value = Value::from_iter(few_missing.into_iter().map(Vec::from)).to_string();
        tx.execute(
            "INSERT INTO meta VALUES (?1, ?2)",
            params![FEW_MISSING, value],
        )?;
    }
    if let Some(changes) = &snapshot.changes {
        let notes = Value::from(changes.notes.clone()).to_string();
        for (key, value) in [(CHANGES_SINCE, &changes.since), (CHANGES_NOTES, &notes)] {
            tx.execute("INSERT INTO meta VALUES (?1, ?2)", params![key, value])?;
        }
        for row in &changes.rows {
            tx.execute(
                "INSERT INTO changes VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    row.what.text(),
                    row.id,
                    row.region,
                    row.service,
                    row.kind,
                    row.name,
                    row.field,
                    row.before,
                    row.after,
                ],
            )?;
        }
    }
    if let Some(note) = compared {
        tx.execute("INSERT INTO meta VALUES (?1, ?2)", params![COMPARED, note])?;
    }
    for (key, value) in &snapshot.meta {
        tx.execute("INSERT INTO meta VALUES (?1, ?2)", params![key, value])?;
    }
    tx.execute(
        "INSERT INTO meta VALUES ('synced_at', ?1), ('complete', ?2)",
        params![synced_at, snapshot.is_complete().to_string()],
    )?;
    tx.commit()?;
    // The same code that answers the command, so that both say the same.
    Copy::over(db, PathBuf::new())?.store_unused()
}

/// How long a sync reads from the copy that it replaces. A large one takes seconds.
const MAX_EARLIER: Duration = Duration::from_secs(300);

/// Opens the copy that a new one replaces. The folder can come from someone else, and something in it
/// that never ends must not hold up the sync. Then it counts as one that cannot be read.
pub(crate) fn open_earlier(file: &Path) -> rusqlite::Result<Connection> {
    let mut db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    // Only plain tables. The limit below counts steps, and one step of a view, of a virtual table or
    // of a column that is worked out can take hours.
    let sql = "SELECT count(*) FROM sqlite_schema s
        WHERE lower(s.name) IN ('resources', 'links', 'coverage', 'meta')
            AND (s.type != 'table' OR s.sql NOT LIKE 'CREATE TABLE%'
                OR EXISTS (SELECT 1 FROM pragma_table_xinfo(s.name) WHERE hidden != 0))";
    if db.query_row(sql, [], |row| row.get::<_, i64>(0))? > 0 {
        let code = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB);
        let why = "cloudlore did not write this database".to_owned();
        return Err(rusqlite::Error::SqliteFailure(code, Some(why)));
    }
    let start = Instant::now();
    db.progress_handler(10_000, Some(move || start.elapsed() > MAX_EARLIER))?;
    Ok(db)
}

/// The types of which the new copy has less than half of what the copy in `file` has. AWS says that
/// a list worked even if it left something out, so somebody has to look. One or two that are gone
/// say nothing. If fewer services were asked now, there is nothing to compare.
pub(crate) fn shrunk(file: &Path, snapshot: &Snapshot) -> rusqlite::Result<Vec<String>> {
    let db = open_earlier(file)?;
    let before = |key| {
        let sql = "SELECT value FROM meta WHERE key = ?1";
        let text = db.query_row(sql, [key], |row| row.get::<_, String>(0));
        text.optional()
    };
    let now = |key| snapshot.meta.get(key).cloned();
    if before("account")? != now("account") || before("region")? != now("region") {
        return Ok(Vec::new());
    }
    let (before, asked) = (before("services")?, now("services"));
    let (before, asked) = (before.unwrap_or_default(), asked.unwrap_or_default());
    // Some services also name resources of another one, so one that is left out can matter to all.
    if before
        .split(',')
        .any(|name| !asked.split(',').any(|other| other == name))
    {
        return Ok(Vec::new());
    }
    // A service that was asked in several regions counts in each of them. One small region that lost
    // everything would not stand out otherwise.
    let asked_in = |service: &str| {
        let rows = snapshot
            .coverage
            .iter()
            .filter(|row| row.service == service);
        rows.map(|row| row.region.as_str())
            .collect::<HashSet<_>>()
            .len()
    };
    let mut is_split: HashMap<&str, bool> = HashMap::new();
    let mut now: HashMap<(&str, &str, &str), i64> = HashMap::new();
    for resource in &snapshot.resources {
        let service = resource.service();
        let is_split = is_split
            .entry(service)
            .or_insert_with(|| asked_in(service) > 1);
        let region = if *is_split { resource.region() } else { "" };
        *now.entry((service, resource.kind(), region)).or_default() += 1;
    }
    let sql = "SELECT service, type, count(*), iif(service IN (
            SELECT service FROM coverage GROUP BY service HAVING count(DISTINCT region) > 1
        ), region, '') AS place FROM resources GROUP BY 1, 2, 4 ORDER BY 1, 2, 4";
    let mut query = db.prepare(sql)?;
    let mut rows = query.query([])?;
    let mut all = Vec::new();
    while let Some(row) = rows.next()? {
        let (service, kind): (String, String) = (row.get(0)?, row.get(1)?);
        let before: i64 = row.get(2)?;
        let region: String = row.get(3)?;
        let now = now.get(&(service.as_str(), kind.as_str(), region.as_str()));
        let now = now.copied().unwrap_or(0);
        if now * 2 < before && before - now > 2 {
            let place = if region.is_empty() {
                String::new()
            } else {
                format!(" in {region}")
            };
            all.push(format!("{service}/{kind}{place} from {before} to {now}"));
        }
    }
    Ok(all)
}

/// The time in UTC. SQLite already knows how to write dates, so we need no other library.
pub(crate) fn now() -> rusqlite::Result<String> {
    Connection::open_in_memory()?.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
        [],
        |row| row.get(0),
    )
}

/// The entry in `meta` with the calls that only missed a few items.
const FEW_MISSING: &str = "few_missing";

/// Service, call, parent and region of the lists that were read to their end, with a few items missing.
/// The next sync must not take them for calls that do not work.
fn few_missing(coverage: &[CoverageRow]) -> BTreeSet<[String; 4]> {
    let keys = |is_few: bool| {
        let gaps = coverage.iter().filter(|row| row.status.is_gap());
        let some = gaps.filter(move |row| (row.reach == Reach::Few) == is_few);
        let keys = some.map(|row| {
            let [service, call, parent] = key_of(row);
            [service, call, parent, row.region.clone()]
        });
        keys.collect::<BTreeSet<_>>()
    };
    &keys(true) - &keys(false)
}

fn key_of(row: &CoverageRow) -> [String; 3] {
    let parent = row.parent.as_ref().map_or("", |parent| parent.as_str());
    [row.service.clone(), row.call.clone(), parent.to_owned()]
}

/// What the new copy lost, if one compares it with the one before.
#[derive(Default)]
pub(crate) struct Lost {
    /// The calls that make the new copy worse than the one before.
    pub(crate) calls: Vec<String>,
    /// Calls that AWS now refuses for some resources, but not for enough to keep the old copy.
    pub(crate) refused: Vec<String>,
    /// Calls that now do not work for some resources, for another reason.
    pub(crate) failed: Vec<String>,
}

/// Which of these failed calls make the new copy worse than the one in `file`. `now` has the
/// resources of the new copy by ID, and `coverage` is all of its rows.
///
/// A call about a single resource counts if AWS refuses it now and did not before. If that is so for
/// at least half of them, and for three or more resources, the login lost a permission. One bucket
/// with a policy of its own must not block every sync. If such a call did not work for another reason,
/// that says nothing about the login, so it never counts.
///
/// A region is compared with itself. One that was added cannot make anything worse. If the copies
/// have no region in common, all of the earlier one counts, because a good copy of one region is
/// worth more than a failed one of another.
pub(crate) fn lost(
    file: &Path,
    failed: &[&CoverageRow],
    now: &HashMap<&str, &SafeResource>,
    coverage: &[CoverageRow],
) -> rusqlite::Result<Lost> {
    let db = open_earlier(file)?;
    let mut read: HashMap<(&str, Option<&str>), Earlier> = HashMap::new();
    let mut lost = Lost::default();
    let mut gone: BTreeMap<(bool, &str, &str, &str), HashSet<&str>> = BTreeMap::new();
    let in_place = |region: &str, is_split: bool| {
        if is_split && region != "global" {
            format!(" in {region}")
        } else {
            String::new()
        }
    };
    let places = coverage.iter().map(|row| row.region.as_str());
    let places: HashSet<&str> = places.filter(|place| *place != "global").collect();
    // There can be one failed call for each of many resources, and all ask for the same few services.
    let mut asked_before: HashMap<&str, HashSet<String>> = HashMap::new();
    for row in failed {
        let service = row.service.as_str();
        let before = match asked_before.entry(service) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(regions_of(&db, service)?),
        };
        let mut asked = coverage.iter().filter(|other| other.service == service);
        let region = if before.contains(&row.region) {
            Some(row.region.as_str())
        } else if asked.any(|other| before.contains(&other.region)) {
            continue;
        } else {
            None
        };
        let earlier = match read.entry((service, region)) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(Earlier::read(&db, service, region)?),
        };
        if row.reach == Reach::One {
            if let Some(parent) = row.parent.as_ref().filter(|_| earlier.had_answer(row, now)) {
                let (call, region) = (row.call.as_str(), row.region.as_str());
                let key = (is_refused(row), service, call, region);
                gone.entry(key).or_default().insert(parent.as_str());
            }
        } else if earlier.was_better(row, now, coverage) {
            let place = in_place(&row.region, places.len() > 1);
            lost.calls.push(format!("{service}:{}{place}", row.call));
        }
    }
    let mut most = Vec::new();
    let mut resources = HashSet::new();
    for ((is_refused, service, call, region), parents) in gone {
        let count = parents.len();
        let same = coverage
            .iter()
            .filter(|row| row.service == service && row.call == call && row.region == region);
        let answered = same.filter(|row| row.status.is_complete());
        let answered = answered.fold(0, |sum: usize, row| sum.saturating_add(row.count));
        let place = in_place(region, places.len() > 1);
        let s = if count == 1 { "" } else { "s" };
        let text = format!("{service}:{call}{place} for {count} resource{s}");
        if !is_refused {
            lost.failed.push(text);
            continue;
        }
        if count >= answered {
            most.push(format!("{service}:{call}{place}"));
            resources.extend(parents);
        }
        lost.refused.push(text);
    }
    if resources.len() > 2 {
        lost.calls.extend(most);
    }
    Ok(lost)
}

/// The regions where an earlier copy asked a service.
fn regions_of(db: &Connection, service: &str) -> rusqlite::Result<HashSet<String>> {
    let mut query = db.prepare("SELECT DISTINCT region FROM coverage WHERE service = ?1")?;
    let regions = query.query_map([service], |row| row.get(0))?;
    regions.collect()
}

/// What an earlier copy has of one service, and what it says about its calls. Of one region, or of
/// all.
struct Earlier {
    region: Option<String>,
    /// Service and call.
    worked: HashSet<[String; 2]>,
    /// The same with parent, and how much was found and how much was not.
    counts: HashMap<[String; 3], Counts>,
    /// Those of `counts` where something did not work.
    gaps: HashSet<[String; 3]>,
    /// The ID of every resource, with its service and the calls that said something about it. Also says
    /// how many items each call has, if it is a list.
    resources: BTreeMap<String, (String, HashMap<String, i64>)>,
    /// Type, name and call of every answer. Without its answer, a resource can have another ID.
    names: HashSet<[String; 3]>,
}

/// What a call found, and what it asked about without an answer.
#[derive(Clone, Copy, Default)]
struct Counts {
    found: u64,
    missing: u64,
}

impl Counts {
    fn add(&mut self, is_missing: bool, count: u64) {
        let total = if is_missing {
            &mut self.missing
        } else {
            &mut self.found
        };
        *total = total.saturating_add(count);
    }
}

impl Earlier {
    fn read(db: &Connection, service: &str, region: Option<&str>) -> rusqlite::Result<Self> {
        let mut earlier = Self {
            region: region.map(str::to_owned),
            worked: HashSet::new(),
            counts: HashMap::new(),
            gaps: HashSet::new(),
            resources: BTreeMap::new(),
            names: HashSet::new(),
        };
        let mut query = db.prepare(
            "SELECT r.id, r.service, c.key, iif(c.type = 'array', json_array_length(c.value), 0),
                 r.type, r.name
             FROM resources r LEFT JOIN json_each(r.config) c ON true
             WHERE r.service = ?1 AND (?2 IS NULL OR r.region = ?2
                 -- Another region where nobody asked, such as that of a bucket.
                 OR r.region NOT IN (SELECT region FROM coverage WHERE service = ?1))",
        )?;
        let mut rows = query.query(params![service, region])?;
        while let Some(row) = rows.next()? {
            let resource = earlier.resources.entry(row.get(0)?);
            let (_, calls) = resource.or_insert((row.get(1)?, HashMap::new()));
            if let Some(call) = row.get::<_, Option<String>>(2)? {
                let name: Option<String> = row.get(5)?;
                let name = [row.get(4)?, name.unwrap_or_default(), call.clone()];
                earlier.names.insert(name);
                calls.insert(call, row.get(3)?);
            }
        }
        let sql = "SELECT value FROM meta WHERE key = ?1";
        let few: Option<String> = db
            .query_row(sql, [FEW_MISSING], |row| row.get(0))
            .optional()?;
        // An earlier version did not write it. Then every partial call counts as a gap.
        let few: HashSet<[String; 4]> = few
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let mut query = db.prepare(
            "SELECT service, call, coalesce(parent, ''), status, count, reason, region FROM coverage
             WHERE service = ?1 AND (?2 IS NULL OR region = ?2)",
        )?;
        let mut rows = query.query(params![service, region])?;
        while let Some(row) = rows.next()? {
            let (service, call) = (row.get(0)?, row.get(1)?);
            let status: String = row.get(3)?;
            let is = |any: &[Status]| any.iter().any(|one| one.to_string() == status);
            // Left out on purpose, in every sync. That says nothing about the call.
            if is(&[Status::Skipped, Status::NotSupported, Status::LeftBehind]) {
                continue;
            }
            // Nobody made this call, so nobody knows whether it works.
            if row.get::<_, String>(5)? == NOTHING_TO_ASK {
                continue;
            }
            let count: i64 = row.get(4)?;
            let key = [service, call, row.get(2)?];
            let counts = earlier.counts.entry(key.clone()).or_default();
            let is_missing = is(&[Status::Denied, Status::Failed, Status::Blocked]);
            counts.add(is_missing, u64::try_from(count).unwrap_or(0));
            let [service, call, parent] = key.clone();
            let is_few = few.contains(&[service, call, parent, row.get(6)?]);
            if is(&[Status::Ok, Status::NotSet]) || is_few {
                let [service, call, _] = key;
                earlier.worked.insert([service, call]);
            } else {
                earlier.gaps.insert(key);
            }
        }
        Ok(earlier)
    }

    /// Whether AWS answered this call about one resource before. "Nothing is set" is an answer too.
    fn had_answer(&self, row: &CoverageRow, now: &HashMap<&str, &SafeResource>) -> bool {
        let [service, call, parent] = key_of(row);
        if self.resources.contains_key(&parent) {
            return self.worked.contains(&[service, call]) && !self.gaps.contains(&key_of(row));
        }
        now.get(parent.as_str()).is_some_and(|resource| {
            let name = [resource.kind().to_owned(), resource.name().to_owned(), call];
            self.names.contains(&name)
        })
    }

    /// Whether this failed call makes the new copy worse.
    ///
    /// A call that is never allowed must not block every sync after a resource is deleted. So for
    /// a gap that was there before, only resources that still exist count, and at least half of
    /// them must have lost their answer. A list cannot say whether a resource still exists. It
    /// counts if it finds less than half. The gap of a new resource never counts.
    ///
    /// For a call that worked before and is partial now, see `lost_any`.
    fn was_better(
        &self,
        row: &CoverageRow,
        now: &HashMap<&str, &SafeResource>,
        coverage: &[CoverageRow],
    ) -> bool {
        let same = key_of(row);
        if !self.gaps.contains(&same) {
            let [service, call, parent] = same;
            let is_new = !parent.is_empty() && !self.resources.contains_key(&parent);
            let call = [service, call];
            return !is_new
                && self.worked.contains(&call)
                && (row.status != Status::Partial
                    || row.reach == Reach::Most
                    || self.lost_any(&call, row, now));
        }
        let (mut lost, mut kept) = (0_usize, 0_usize);
        for (id, _) in self
            .resources
            .iter()
            .filter(|(_, (_, calls))| calls.contains_key(&row.call))
        {
            match now.get(id.as_str()).filter(|r| r.service() == row.service) {
                Some(resource) if resource.config().contains_key(&row.call) => kept += 1,
                Some(_) => lost += 1,
                None => {}
            }
        }
        if lost > 0 {
            return lost >= kept;
        }
        let before = self.counts.get(&same).copied().unwrap_or_default();
        let mut after = Counts::default();
        for other in coverage.iter().filter(|other| {
            key_of(other) == same
                && self
                    .region
                    .as_ref()
                    .is_none_or(|region| other.region == *region)
        }) {
            let is_missing = match other.status {
                Status::Skipped | Status::NotSupported | Status::LeftBehind => continue,
                Status::Denied | Status::Failed | Status::Blocked => true,
                Status::Ok | Status::NotSet | Status::Partial => false,
            };
            after.add(is_missing, u64::try_from(other.count).unwrap_or(u64::MAX));
        }
        // Only a call about known resources can say how many are missing.
        after.missing == 0 && after.found < before.found.div_ceil(2)
    }

    /// Whether anything is missing that this call found before. The call was cut short, or most of
    /// its items could not be read. So nobody knows whether a missing one was deleted.
    ///
    /// Without this, a page that never works would block every sync, although nothing is lost.
    fn lost_any(
        &self,
        [service, call]: &[String; 2],
        row: &CoverageRow,
        now: &HashMap<&str, &SafeResource>,
    ) -> bool {
        let mut is_known = false;
        for (id, (of, calls)) in &self.resources {
            let Some(before) = calls.get(call).filter(|_| of == service) else {
                continue;
            };
            is_known = true;
            let is_lost = match now.get(id.as_str()) {
                Some(resource) => match resource.config().get(call) {
                    Some(Value::Array(items)) => {
                        i64::try_from(items.len()).is_ok_and(|now| now < *before)
                    }
                    Some(_) => false,
                    None => true,
                },
                // Another call says which resources exist, and has a row of its own.
                None => row.reach != Reach::Join,
            };
            if is_lost {
                return true;
            }
        }
        // Not everything that a call finds ends up in a resource. Then only the number is left.
        let same = |[of, name, _]: &[String; 3]| of == service && name == call;
        let before = self.counts.iter().filter(|(key, _)| same(key));
        let before = before.fold(0, |sum: u64, (_, counts)| sum.saturating_add(counts.found));
        !is_known && u64::try_from(row.count).unwrap_or(u64::MAX) < before
    }
}

fn insert_coverage(db: &Connection, row: &CoverageRow) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO coverage VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            row.service,
            row.region,
            row.call,
            row.parent.as_ref().map(SafeText::as_str),
            row.status.to_string(),
            row.reason.as_str(),
            i64::try_from(row.count).unwrap_or(i64::MAX),
        ],
    )?;
    Ok(())
}
