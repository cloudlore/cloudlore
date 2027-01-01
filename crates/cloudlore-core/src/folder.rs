//! What is in the folder of a copy, and what of it cloudlore did not write. People and agents keep
//! notes there, and a sync must never delete those.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, DirEntry, File, Permissions};
use std::io::{self, Read as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::database::open_earlier;
use crate::markdown;
use crate::names::hash;
use crate::snapshot::{DATABASE, MARKER};

/// A hash of every text that cloudlore wrote, in lines of `<hash> <path>`, and of every link, see
/// [`link_line`].
pub(crate) const HASHES: &str = ".cloudlore-files";
/// Instead of a path. There can be far more links than texts, so their paths are only in the hash.
const LINK: &str = "->";
/// Says that the list has the links. An earlier version left them out.
pub(crate) const HAS_LINKS: &str = "0000000000000000 ->\n";
/// What the marker says while the folder is being filled, and when it is whole.
pub(crate) const UNFINISHED: &str = "Made by cloudlore. Not finished.\n";
pub(crate) const FINISHED: &str = "Made by cloudlore. A sync replaces this folder, and stops if it \
     has files that cloudlore did not write, or that someone changed.\n";
/// What it said in copies made before there were hashes, and before there was a difference.
const WITHOUT_HASHES: &str = "Made by cloudlore. A sync replaces this folder, and stops if it has \
     files that cloudlore did not write.\n";
const EARLIER: &str = "Made by cloudlore. Each sync replaces this folder.\n";
pub(crate) const GITIGNORE: &str = ".gitignore";
/// All that is in it.
pub(crate) const IGNORES: &str = "*\n";
/// The Finder makes these wherever someone looks. They only say how it shows a folder.
const NOISE: &str = ".DS_Store";
/// How the files start in which macOS keeps attributes, if the disk has no other place for them.
const ATTRIBUTES: [u8; 4] = [0, 5, 0x16, 7];
/// How many names an error has.
const MAX_NAMED: usize = 5;

/// The line in [`HASHES`] about a link at `path` that leads to `target`.
pub(crate) fn link_line(path: &str, target: &str) -> String {
    format!("{:016x} {LINK}\n", hash_of_link(path, target))
}

fn hash_of_link(path: &str, target: &str) -> u64 {
    hash(format!("{path}\n{target}").as_bytes())
}

#[derive(Default)]
pub(crate) struct Contents {
    /// What a sync may delete, with how each one looked before anyone read it.
    files: Vec<(PathBuf, Option<Stamp>)>,
    /// The same. Each one comes after the folder that holds it.
    folders: Vec<PathBuf>,
    /// What it may not, relative to the folder.
    foreign: Vec<String>,
    /// Whether a folder is where cloudlore makes a link.
    has_folder_for_link: bool,
}

/// Changes with every change of a file, also if its length and its own time stay the same. Holds the
/// length, the time of the last change in seconds and the rest of it, and the number of the file.
type Stamp = (u64, i64, i64, u64);

/// What a copy says about its files.
struct Record {
    /// The folders of all resources, and those that hold them.
    folders: Option<HashSet<String>>,
    texts: Texts,
}

/// How to tell whether someone changed a text that cloudlore wrote.
enum Texts {
    /// The sync that wrote them did not get to its end.
    Unfinished,
    /// By path. Without its hash, a text can be anyone's. The list is only asked about files at a
    /// place where cloudlore writes, so whatever it says, it cannot make others ours.
    Hashes(Hashes),
    /// An earlier version wrote no hashes. This is when the copy was whole.
    Since(SystemTime),
}

#[derive(Default)]
struct Hashes {
    texts: HashMap<String, u64>,
    /// Nothing if an earlier version wrote the list.
    links: Option<HashSet<u64>>,
}

/// How closely to look.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// Also reads every text. Needed before anything is deleted.
    Full,
    /// Only for files that someone added.
    Names,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Folder,
    File,
    Link,
    /// Such as a pipe. cloudlore makes none.
    Other,
}

/// Whether nothing is there that anyone could miss.
pub(crate) fn is_free(folder: &Path) -> io::Result<bool> {
    let info = match fs::symlink_metadata(folder) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        info => info?,
    };
    if !info.is_dir() {
        return Ok(false);
    }
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_name() != NOISE || kind(&entry)? != Kind::File {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Contents {
    /// Looks at everything in `root`, but never behind a link.
    pub(crate) fn of(root: &Path, look: Look) -> io::Result<Self> {
        let mut contents = Self::default();
        match fs::symlink_metadata(root) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(contents),
            info => info?,
        };
        let mut record = Record::of(root);
        if look == Look::Names {
            record.texts = Texts::Unfinished;
        }
        contents.look(root, "", &record)?;
        Ok(contents)
    }

    fn look(&mut self, folder: &Path, place: &str, record: &Record) -> io::Result<()> {
        self.folders.push(folder.to_owned());
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let kind = kind(&entry)?;
            let name = entry.file_name();
            // All names that cloudlore makes are plain text.
            let path = name.to_str().map(|name| format!("{place}{name}"));
            // Before the text is read, so that a later change shows.
            let before = stamp(&entry.path())?.filter(|_| kind == Kind::File);
            if kind == Kind::File && has_attributes(&entry)? {
                self.files.push((entry.path(), before));
                continue;
            }
            let Some(path) = path.filter(|path| record.has(path, kind, &entry)) else {
                let end = if kind == Kind::Folder { "/" } else { "" };
                let name = format!("{place}{}{end}", name.to_string_lossy());
                self.foreign.push(markdown::value(&name));
                let is_for_links = ["/links/", "/used-by/"]
                    .iter()
                    .any(|end| place.ends_with(end));
                self.has_folder_for_link |= kind == Kind::Folder && is_for_links;
                continue;
            };
            if kind == Kind::Folder {
                self.look(&entry.path(), &format!("{path}/"), record)?;
            } else if kind == Kind::File && record.is_changed(&path, &entry)? {
                self.foreign
                    .push(format!("{} (changed)", markdown::value(&path)));
            } else {
                // Only a text can have a note. Anyone who opens the database can change it.
                let before = before.filter(|_| is_text(&path));
                self.files.push((entry.path(), before));
            }
        }
        Ok(())
    }

    /// Names what cloudlore did not write, if there is anything.
    pub(crate) fn foreign(&self) -> Option<String> {
        let mut names: Vec<&str> = self.foreign.iter().map(String::as_str).collect();
        names.sort_unstable_by_key(|name| (name.matches('/').count(), *name));
        let more = names.len().saturating_sub(MAX_NAMED);
        names.truncate(MAX_NAMED);
        let mut shown = names.join(", ");
        if more > 0 {
            let _ = write!(shown, " and {more} more");
        }
        if self.has_folder_for_link {
            shown += " (`cp -r` can turn links into folders, `cp -R` keeps them)";
        }
        (!names.is_empty()).then_some(shown)
    }

    /// Deletes what was found, also if the user made it read-only. A file that came later stays,
    /// because its folder is then not empty, and that is an error.
    pub(crate) fn delete(&self) -> io::Result<()> {
        match self.try_delete() {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                for folder in &self.folders {
                    ignore_missing(fs::set_permissions(folder, Permissions::from_mode(0o700)))?;
                }
                self.try_delete()
            }
            result => result,
        }
    }

    /// If we are killed here, the next sync still has to know that the rest is ours, so the marker
    /// goes last. The database goes first, so that nobody takes the rest for a whole copy. As long
    /// as there is anything else, git must ignore it.
    fn try_delete(&self) -> io::Result<()> {
        let Some(root) = self.folders.first() else {
            return Ok(());
        };
        let last = [root.join(GITIGNORE), root.join(MARKER)];
        let first = root.join(DATABASE);
        let has = |path: &PathBuf| self.files.iter().any(|(file, _)| file == path);
        if has(&first) {
            ignore_missing(fs::remove_file(&first))?;
        }
        // Without the hashes, the next sync would take the rest of the texts for changed ones.
        let hashes = root.join(HASHES);
        let texts = self.files.iter();
        for (file, before) in texts.filter(|(file, _)| !last.contains(file) && *file != hashes) {
            // Someone who still had it open can have changed it since it was read.
            if before.is_some_and(|before| {
                stamp(file).is_ok_and(|now| now.is_some_and(|now| now != before))
            }) {
                return Err(io::Error::other(format!(
                    "someone changed {} just now",
                    markdown::value(&file.to_string_lossy())
                )));
            }
            ignore_missing(fs::remove_file(file))?;
        }
        if has(&hashes) {
            ignore_missing(fs::remove_file(&hashes))?;
        }
        for folder in self.folders.iter().skip(1).rev() {
            ignore_missing(fs::remove_dir(folder))?;
        }
        for file in last.iter().filter(|file| has(file)) {
            // Not if something came later, because then the marker says whose folder this is.
            let others = fs::read_dir(root)?.collect::<io::Result<Vec<_>>>()?;
            if others.iter().any(|entry| !last.contains(&entry.path())) {
                return Err(io::ErrorKind::DirectoryNotEmpty.into());
            }
            ignore_missing(fs::remove_file(file))?;
        }
        ignore_missing(fs::remove_dir(root))
    }
}

/// Whether this is where macOS keeps the attributes of the file or folder next to it. If that one is
/// not ours, it has its own line in the message.
fn has_attributes(entry: &DirEntry) -> io::Result<bool> {
    let name = entry.file_name();
    let Some(of) = name.to_str().and_then(|name| name.strip_prefix("._")) else {
        return Ok(false);
    };
    if fs::symlink_metadata(entry.path().with_file_name(of)).is_err() {
        return Ok(false);
    }
    let mut start = [0; ATTRIBUTES.len()];
    match File::open(entry.path()).and_then(|mut file| file.read_exact(&mut start)) {
        Ok(()) => Ok(start == ATTRIBUTES),
        // Too short, or nobody can tell whose it is.
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(false),
        Err(error) => Err(error),
    }
}

fn stamp(file: &Path) -> io::Result<Option<Stamp>> {
    match fs::symlink_metadata(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        info => info.map(|i| Some((i.len(), i.ctime(), i.ctime_nsec(), i.ino()))),
    }
}

/// Whether people could have put notes there.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "cloudlore made these names itself"
)]
fn is_text(path: &str) -> bool {
    path.ends_with(".md") || path.ends_with(".json") || path == GITIGNORE
}

/// Whether a folder has a marker and nothing else.
fn has_only_marker(root: &Path) -> bool {
    let is_expected = |entry: io::Result<DirEntry>| {
        entry.is_ok_and(|entry| {
            [MARKER, NOISE]
                .iter()
                .any(|name| entry.file_name() == *name)
        })
    };
    fs::read_dir(root).is_ok_and(|mut all| all.all(is_expected))
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn kind(entry: &DirEntry) -> io::Result<Kind> {
    let kind = entry.file_type()?;
    Ok(if kind.is_dir() {
        Kind::Folder
    } else if kind.is_file() {
        Kind::File
    } else if kind.is_symlink() {
        Kind::Link
    } else {
        Kind::Other
    })
}

impl Record {
    fn of(root: &Path) -> Self {
        let time = |name: &str| {
            let info = fs::symlink_metadata(root.join(name)).ok()?;
            info.modified().ok().filter(|_| info.is_file())
        };
        let read = |name: &str| time(name).and_then(|_| fs::read(root.join(name)).ok());
        let marker = read(MARKER).unwrap_or_default();
        let hashes = read(HASHES);
        // The database was the last file that the earliest ones got.
        let earlier = [(WITHOUT_HASHES, MARKER), (EARLIER, DATABASE)];
        let earlier = earlier
            .into_iter()
            .find(|(text, _)| marker == text.as_bytes());
        let since = earlier.and_then(|(_, last)| time(last));
        let is_unfinished = marker == UNFINISHED.as_bytes()
            // Killed before the first word was in it.
            || marker.is_empty() && has_only_marker(root);
        let texts = match since {
            Some(since) => Texts::Since(since),
            None if is_unfinished => Texts::Unfinished,
            // Also if the marker or the list is damaged.
            None => Texts::Hashes(hashes_in(&hashes.unwrap_or_default())),
        };
        let is_whole = !is_unfinished && time(DATABASE).is_some();
        Self {
            // Without a database that can be read, only the layout says what is ours.
            folders: is_whole
                .then(|| folders(&root.join(DATABASE)).ok())
                .flatten(),
            texts,
        }
    }

    /// Whether cloudlore puts something of this kind at this place.
    fn has(&self, path: &str, kind: Kind, entry: &DirEntry) -> bool {
        let parts: Vec<&str> = path.split('/').collect();
        if kind == Kind::File && parts.last() == Some(&NOISE) {
            return true;
        }
        match (&parts[..], kind) {
            (
                [DATABASE | MARKER | HASHES | GITIGNORE | "AGENTS.md" | "COVERAGE.md"],
                Kind::File,
            ) => true,
            // SQLite makes these if someone else opens the database. They belong to it.
            ([name], Kind::File) => name
                .strip_prefix(DATABASE)
                .is_some_and(|end| ["-journal", "-wal", "-shm"].contains(&end)),
            // `aws/<account>/<region>/<service>/<type>/<name>`
            (["aws", rest @ ..], Kind::Folder) if rest.len() <= 5 => self.knows(path),
            (
                ["aws", _, _, _, "index.md"] | ["aws", _, _, _, _, _, "summary.md" | "config.json"],
                Kind::File,
            )
            | (["aws", _, _, _, _, _, "links" | "used-by"], Kind::Folder) => true,
            (["aws", _, _, _, _, _, "links" | "used-by", _], Kind::Link) => {
                // From the folder of the link up to the root, then down to a resource.
                let target = fs::read_link(entry.path()).ok();
                let target = target.as_deref().and_then(Path::to_str);
                let is_listed = target.is_some_and(|to| self.may_be_our_link(path, to));
                let target = target.and_then(|to| to.strip_prefix(&"../".repeat(parts.len() - 1)));
                is_listed
                    && target.is_some_and(|to| {
                        let is_deep = to.starts_with("aws/") && to.split('/').count() == 6;
                        is_deep && !to.contains("/../") && self.knows(to)
                    })
            }
            _ => false,
        }
    }

    /// False for a link that someone else made, as far as the copy can tell.
    fn may_be_our_link(&self, path: &str, target: &str) -> bool {
        match &self.texts {
            Texts::Hashes(Hashes {
                links: Some(links), ..
            }) => links.contains(&hash_of_link(path, target)),
            _ => true,
        }
    }

    fn knows(&self, folder: &str) -> bool {
        let known = self.folders.as_ref();
        known.is_none_or(|known| known.contains(folder))
    }

    /// Whether a file at a place of ours has a text that is not ours. The database is no place for
    /// notes, and opening it can be enough to change it.
    fn is_changed(&self, path: &str, entry: &DirEntry) -> io::Result<bool> {
        if !is_text(path) {
            return Ok(false);
        }
        let read = || match fs::read(entry.path()) {
            // Then nobody can tell whose it is.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
            text => text.map(Some),
        };
        Ok(match &self.texts {
            Texts::Unfinished => false,
            Texts::Since(since) => entry.metadata()?.modified()? > *since,
            // Not in the list, which goes first when a copy is deleted.
            Texts::Hashes(_) if path == GITIGNORE => {
                read()?.is_none_or(|text| text != IGNORES.as_bytes())
            }
            Texts::Hashes(all) => {
                let Some(ours) = all.texts.get(path) else {
                    return Ok(true);
                };
                read()?.is_none_or(|text| hash(&text) != *ours)
            }
        })
    }
}

/// A line that cannot be read counts as missing.
fn hashes_in(list: &[u8]) -> Hashes {
    let list = String::from_utf8_lossy(list);
    let line = |line: &str| {
        let (hash, path) = line.split_once(' ')?;
        let hash = u64::from_str_radix(hash, 16)
            .ok()
            .filter(|_| hash.len() == 16)?;
        Some((path.to_owned(), hash))
    };
    let mut all = Hashes::default();
    for (path, hash) in list.lines().filter_map(line) {
        if path == LINK {
            all.links.get_or_insert_default().insert(hash);
        } else {
            all.texts.insert(path, hash);
        }
    }
    all
}

/// The folder of every resource in a copy, and the folders that hold them.
fn folders(database: &Path) -> rusqlite::Result<HashSet<String>> {
    let db = open_earlier(database)?;
    // This is written last. Without it, the database is not whole.
    let sql = "SELECT value FROM meta WHERE key = 'synced_at'";
    db.query_row(sql, [], |row| row.get::<_, String>(0))?;
    let mut query = db.prepare("SELECT path FROM resources")?;
    let mut rows = query.query([])?;
    let mut all = HashSet::new();
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let ends = path.match_indices('/').map(|(end, _)| end);
        // The innermost first. If that is there, so are those around it.
        for end in ends.rev() {
            if !all.insert(path[..end].to_owned()) {
                break;
            }
        }
        all.insert(path);
    }
    Ok(all)
}
