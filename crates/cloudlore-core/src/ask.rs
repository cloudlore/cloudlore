//! Answers questions from a finished copy, for the commands that agents use. Only reads.
//!
//! All text from AWS goes through [`crate::markdown::value`] or [`text::json`], so that a name can never look
//! like a second line of our own text.

mod absent;
mod address;
mod by_name;
mod find;
mod footer;
mod last_use;
mod links;
mod maybe_users;
mod network;
mod own_access;
mod patterns;
mod permissions;
mod show;
mod sql;
mod statement;
mod store;
mod text;
mod types;
mod unused;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};
use thiserror::Error;

use crate::coverage::{FOUND_BY, Gap, Gaps, TYPES_READ, USE_NOT_READ, Unseen};
use crate::database::MARKED;
use crate::markdown::{code_span, cut, sentence, value};
use crate::snapshot::{DATABASE, MARKER, moved_away};

use by_name::{address, own_ids, short_name};
pub(crate) use text::list;
pub(crate) use types::Listed;

/// With more resources of one name, the agent has to choose.
const MAX_SAME_NAME: usize = 4;
const MAX_NAMES: usize = 60;
const MAX_LIST: usize = 300;
const MAX_LINES: usize = 60;
const MAX_DETAIL: usize = 600;
const MAX_VALUE: usize = 80;
/// Names behind one value of a setting.
const MAX_WHO: usize = 5;
/// With so few services in a copy, the reader has to know which.
pub(crate) const MAX_FEW: usize = 10;
/// The longest name that anyone can ask for. An ARN has up to 2,048.
const MAX_ASKED: usize = 2_048;
/// How long `open` waits for a sync that is just replacing the copy, and how often.
const MOVING: Duration = Duration::from_millis(20);
const MAX_TRIES: usize = 10;
/// For a query of the user.
const MAX_TIME: Duration = Duration::from_secs(20);
/// For every other answer. They need far less, unless somebody made a copy to keep them busy.
const MAX_ANSWER_TIME: Duration = Duration::from_secs(30);

const RESOURCE: &str = "SELECT id, service, type, name, region, arn, path FROM resources r";
/// Links that say what a policy allows or denies. They need more care than the others.
const POLICY_KINDS: &str = "('grants_access_to', 'grants_access_to_all_except', \
     'denies_access_to', 'denies_access_to_all_except')";

/// An entry in `meta`. Missing if the region was only the one of the user's setup.
pub const REGIONS_KNOWN: &str = "regions_known";

/// Why there is no answer.
#[derive(Debug, Error)]
pub enum AskError {
    /// The folder has no copy, or only a part of one.
    #[error(
        "{path} is not a copy made by cloudlore. Make one with `cloudlore sync`, or name its \
         folder with --from.",
        path = .0.display()
    )]
    NotACopy(PathBuf),
    /// A sync was killed right between moving the old copy away and the new one into place.
    #[error(
        "a sync that was stopped left the copy of {path} in {old}. The next `cloudlore sync` puts it \
         back first. Until then, ask that one with --from.",
        path = path.display(),
        old = old.display()
    )]
    MovedAway {
        /// Where the copy should be.
        path: PathBuf,
        /// Where it is.
        old: PathBuf,
    },
    /// SQLite could not read the copy, for example because the file is damaged.
    // The message of SQLite can quote the query, or a text from AWS.
    #[error(
        "cannot read the copy: {}. If that does not go away, it may be damaged, and `cloudlore sync` \
         makes a new one.",
        shown_error(.0)
    )]
    Database(#[from] rusqlite::Error),
    /// SQLite refused or could not run the query of the user.
    #[error("cannot run this query: {}", shown_error(.0))]
    Query(rusqlite::Error),
    /// The query of the user ran longer than [`Copy::sql`] allows.
    #[error("the query took longer than {} seconds", MAX_TIME.as_secs())]
    TooSlow,
    /// The thread that ends a slow answer did not start, so there is no answer at all.
    #[error("cannot limit how long the answer may take: {0}")]
    NoClock(io::Error),
    /// No name in AWS is that long, and looking for it would take minutes.
    #[error("a name can have at most {MAX_ASKED} characters")]
    LongName,
    /// The name to look for is empty.
    #[error("name a resource, such as queue/orders")]
    NoName,
}

/// The message can quote a text from AWS, for example as a path that is not valid.
pub(crate) fn shown_error(error: &rusqlite::Error) -> String {
    code_span(&cut(&error.to_string(), 600))
}

/// Fails if one of them is too long to look for.
fn check_length<'a>(mut names: impl Iterator<Item = &'a str>) -> Result<(), AskError> {
    if names.any(|name| name.chars().nth(MAX_ASKED).is_some()) {
        return Err(AskError::LongName);
    }
    Ok(())
}

/// Ends the program if an answer takes too long. SQLite can only stop between two steps of a query,
/// and one step can be a function that runs for hours. Stops when it is dropped.
pub(crate) struct Watch {
    _is_working: Sender<()>,
}

impl Watch {
    /// For an answer that is not a query of the user.
    pub(crate) fn answer() -> Result<Self, AskError> {
        let seconds = MAX_ANSWER_TIME.as_secs();
        Self::start(
            MAX_ANSWER_TIME,
            format!("the answer took longer than {seconds} seconds"),
        )
    }

    fn start(limit: Duration, message: String) -> Result<Self, AskError> {
        let (is_working, stopped) = mpsc::channel::<()>();
        let wait = move || {
            if stopped.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
                // Not `eprintln!`, which would stop this thread instead of the program if nobody
                // reads the message.
                let _ = writeln!(io::stderr(), "Error: {message}");
                process::exit(1);
            }
        };
        thread::Builder::new()
            .spawn(wait)
            .map_err(AskError::NoClock)?;
        Ok(Self {
            _is_working: is_working,
        })
    }
}

/// A copy on disk, opened for reading.
pub struct Copy {
    db: Connection,
    folder: PathBuf,
    /// By ID, for resources that share a name. See [`own_ids`].
    own_ids: HashMap<String, String>,
    gaps: Gaps,
    unseen: Unseen,
    /// See [`MARKED`].
    is_marked: bool,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Resource {
    service: String,
    kind: String,
    name: String,
    region: String,
    id: String,
    arn: Option<String>,
    path: String,
    /// Tells it apart from others of the same type and name.
    own_id: Option<String>,
}

impl Resource {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            service: row.get(1)?,
            kind: row.get(2)?,
            name: row.get(3)?,
            region: row.get(4)?,
            arn: row.get(5)?,
            path: row.get(6)?,
            own_id: None,
        })
    }

    /// `<service>/<type>/<name>`, which is also how to ask for it. If others have the same, its ID
    /// follows.
    fn label(&self) -> String {
        let kind = value(&format!("{}/{}", self.service, self.kind));
        format!("{kind}/{}", short_name(self))
    }

    fn is_aws_own(&self) -> bool {
        is_aws_own(&self.id)
    }

    fn full_kind(&self) -> String {
        format!("{}/{}", self.service, self.kind)
    }
}

fn is_aws_own(id: &str) -> bool {
    [":policy/aws-service-role/", ":role/aws-service-role/"]
        .iter()
        .any(|path| id.contains(path))
}

// Writing to a String cannot fail, so the results of `write!` are ignored below.
impl Copy {
    /// Opens the copy in `folder`, so that nothing can change it.
    pub fn open(folder: &Path) -> Result<Self, AskError> {
        let _watch = Watch::answer()?;
        let (mut tries, mut is_moving) = (0, false);
        let db = loop {
            let error = match Self::database(folder) {
                Ok(db) => break db,
                Err(error) => error,
            };
            // For a moment, a sync has moved the old copy away and not yet put the new one there. It
            // can also be done by now, so this looks again in any case.
            let old = moved_away(folder);
            is_moving |= old.is_some();
            if tries == if is_moving { MAX_TRIES } else { 2 } {
                return Err(match (error, old) {
                    (AskError::NotACopy(path), Some(old)) => AskError::MovedAway { path, old },
                    (error, _) => error,
                });
            }
            if old.is_some() {
                thread::sleep(MOVING);
            }
            tries += 1;
        };
        // A name that is not in the copy is an error, not a text.
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_DQS_DML, false)?;
        db.pragma_update(None, "query_only", true)?;
        let mut copy = Self::over(db, folder.to_owned())?;
        copy.own_ids = own_ids(&copy.resources("?1 = ''", "")?);
        Ok(copy)
    }

    fn database(folder: &Path) -> Result<Connection, AskError> {
        let file = folder.join(DATABASE);
        if !folder.join(MARKER).is_file() || !file.is_file() {
            return Err(AskError::NotACopy(folder.to_owned()));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Ok(Connection::open_with_flags(file, flags)?)
    }

    /// The commands that an answer names also need `--from` then.
    #[must_use]
    pub fn named(mut self, folder: Option<&Path>) -> Self {
        self.unseen.from = folder.map(|folder| format!(" --from {}", quoted(folder)));
        self
    }

    /// For a database that has everything but the answers.
    pub(crate) fn over(db: Connection, folder: PathBuf) -> rusqlite::Result<Self> {
        let mut copy = Self {
            db,
            folder,
            own_ids: HashMap::new(),
            gaps: Gaps::default(),
            unseen: Unseen::default(),
            is_marked: false,
        };
        copy.is_marked = copy.meta(MARKED)?.is_some();
        copy.gaps = Gaps::new(
            copy.meta(TYPES_READ)?.as_deref(),
            copy.meta(FOUND_BY)?.as_deref(),
        );
        copy.read_gaps()?;
        copy.unseen = Unseen::read(
            copy.meta(USE_NOT_READ)?.as_deref(),
            copy.meta("not_read")?.as_deref(),
            &copy.counts()?.into_keys().collect(),
            &copy.gaps,
            &Listed::read(
                copy.meta("not_found")?.as_deref(),
                copy.meta("not_found_types")?.as_deref(),
            ),
        );
        let sql = "SELECT NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'use_not_read')";
        copy.unseen.has_no_table = copy.db.query_row(sql, [], |row| row.get(0))?;
        Ok(copy)
    }

    /// A reason or a note of this copy. In one of an earlier version, names from AWS can be anywhere
    /// in it, and nobody can tell which words are theirs.
    pub(crate) fn own_text(&self, text: &str) -> String {
        if self.is_marked || text.is_empty() {
            sentence(text)
        } else {
            code_span(text)
        }
    }

    fn read_gaps(&mut self) -> rusqlite::Result<()> {
        let mut query = self.db.prepare(
            "SELECT DISTINCT service, region, parent, call, status, reason FROM coverage
             WHERE status IN ('denied', 'failed', 'partial', 'blocked')",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let gap = Gap {
                region: row.get(1)?,
                call: row.get(3)?,
                status: row.get(4)?,
                reason: self.own_text(&row.get::<_, String>(5)?),
            };
            let parent: Option<String> = row.get(2)?;
            let service: String = row.get(0)?;
            self.gaps.add(&service, parent.as_deref(), gap);
        }
        let mut query = self
            .db
            .prepare("SELECT DISTINCT service, region FROM coverage")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let (service, region): (String, String) = (row.get(0)?, row.get(1)?);
            self.gaps.asked(&service, &region);
        }
        Ok(())
    }

    /// Settings and links of resources.
    pub fn show(&self, names: &[String]) -> Result<String, AskError> {
        self.each(names, |resource| self.show_one(resource))
    }

    /// What uses resources, directly or not, and whose policies allow access to them.
    pub fn used_by(&self, names: &[String]) -> Result<String, AskError> {
        self.each(names, |resource| self.used_by_one(resource))
    }

    fn each(
        &self,
        names: &[String],
        answer: impl Fn(&Resource) -> Result<String, AskError>,
    ) -> Result<String, AskError> {
        let _watch = Watch::answer()?;
        check_length(names.iter().map(String::as_str))?;
        let mut text = String::new();
        let mut done = HashSet::new();
        let mut kinds = BTreeSet::new();
        for name in names {
            let mut found = self.resolve(name)?;
            let mut has_note = false;
            if found.is_empty()
                && let Some((other, note)) = self.other_name(name)?
            {
                text.push_str(&note);
                has_note = true;
                found = other;
            }
            if found.is_empty() && has_note {
                self.named_by(&mut text, name)?;
            } else if found.is_empty() {
                self.why_absent(&mut text, name, false)?;
                self.not_found(&mut text, name)?;
            } else if found.len() > MAX_SAME_NAME {
                let _ = writeln!(
                    text,
                    "{} resources are called {}. Ask for one of them:",
                    found.len(),
                    value(name)
                );
                list(&mut text, found.iter().map(address), MAX_LIST);
            } else {
                for resource in &found {
                    if done.insert(resource.id.clone()) {
                        text.push_str(&answer(resource)?);
                        kinds.insert(resource.full_kind());
                    }
                }
            }
            text.push('\n');
        }
        text.push_str(&self.unseen.lines(&kinds, false));
        text.push_str(&self.footer()?);
        Ok(text)
    }

    fn resources(&self, filter: &str, text: &str) -> rusqlite::Result<Vec<Resource>> {
        let sql = format!("{RESOURCE} WHERE {filter} ORDER BY service, type, name, id");
        let mut query = self.db.prepare(&sql)?;
        let rows = query.query_map([text], |row| self.with_own_id(row))?;
        rows.collect()
    }

    fn with_own_id(&self, row: &Row<'_>) -> rusqlite::Result<Resource> {
        let mut resource = Resource::read(row)?;
        resource.own_id = self.own_ids.get(&resource.id).cloned();
        Ok(resource)
    }

    fn by_id(&self, id: &str) -> Result<Option<Resource>, AskError> {
        let mut query = self
            .db
            .prepare_cached(&format!("{RESOURCE} WHERE id = ?1"))?;
        Ok(query
            .query_row([id], |row| self.with_own_id(row))
            .optional()?)
    }

    /// The regions of this copy, if it is of this account and somebody chose or found them.
    pub fn regions_of(&self, account: &str) -> Result<BTreeSet<String>, AskError> {
        let is_ours = self.meta("account")?.as_deref() == Some(account);
        if !is_ours || self.meta(REGIONS_KNOWN)?.is_none() {
            return Ok(BTreeSet::new());
        }
        let regions = self.meta("region")?.unwrap_or_default();
        let names = regions.split(',').filter(|name| !name.is_empty());
        Ok(names.map(str::to_owned).collect())
    }

    pub(crate) fn db(&self) -> &Connection {
        &self.db
    }

    pub(crate) fn meta(&self, key: &str) -> rusqlite::Result<Option<String>> {
        let sql = "SELECT value FROM meta WHERE key = ?1";
        self.db.query_row(sql, [key], |row| row.get(0)).optional()
    }

    /// The number of the account that this is a copy of.
    pub fn account(&self) -> Result<Option<String>, AskError> {
        Ok(self.meta("account")?)
    }

    /// How many resources each type has.
    fn counts(&self) -> rusqlite::Result<BTreeMap<String, i64>> {
        let sql = "SELECT service || '/' || type, count(*) FROM resources GROUP BY 1";
        let mut query = self.db.prepare(sql)?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    }

    /// The resources of the types that fit, if they also fit `filter`.
    fn of_types(
        &self,
        fits: impl Fn(&str) -> bool,
        filter: &str,
    ) -> Result<Vec<Resource>, AskError> {
        let mut kinds = self.counts()?;
        kinds.retain(|kind, _| fits(kind));
        let kinds: Vec<String> = kinds.into_keys().collect();
        let filter =
            format!("service || '/' || type IN (SELECT value FROM json_each(?1)) AND ({filter})");
        Ok(self.resources(&filter, &serde_json::json!(kinds).to_string())?)
    }
}

/// The instructions for agents. `folder` is where the copy of the account is.
pub fn skill(folder: &Path, account: Option<&str>) -> String {
    let account = match account {
        Some(id) => format!("the AWS account {}", value(id)),
        None => "an AWS account".to_owned(),
    };
    SKILL
        .replace("ACCOUNT", &account)
        .replace("FOLDER", &quoted(folder))
}

/// For a shell.
fn quoted(folder: &Path) -> String {
    format!("'{}'", folder.display().to_string().replace('\'', r"'\''"))
}

const SKILL: &str = include_str!("skill.md");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_cannot_break_out_of_the_command() {
        let text = skill(Path::new("/a b/it's $(x)"), None);
        assert!(text.contains(r"`--from '/a b/it'\''s $(x)'`"), "{text}");
    }
}
