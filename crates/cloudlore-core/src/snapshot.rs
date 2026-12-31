//! One finished sync: everything it collected, and how that becomes the copy on the disk.

mod coverage_page;
mod earlier;
mod error;
mod notes;
mod output;
mod place;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::folder::{FINISHED, GITIGNORE, HASHES, IGNORES, Look};
use crate::names::hash;
use crate::{Changes, CoverageRow, FoundLink, SafeResource, Status, database, markdown, pages};

pub(crate) use earlier::is_refused;
pub use error::WriteError;
use error::at;
use notes::{gone_note, shrunk_note};
pub(crate) use notes::{not_found_in, not_found_note, not_read_in, places, strings_in};
pub use output::{Output, check_output_folder, is_copy, is_home, is_inside_copy};
use output::{check, flush, make_file, swap};
use place::{config_text, connect, make_resource_folder, place, write_links};

/// The service that lists the tags of all others.
pub(crate) const TAG_SERVICE: &str = "tag";
/// This call finds tags, and also what exists of types that cloudlore does not read. The tags can be
/// read in another way, so it is not a gap.
pub(crate) const NO_TAG_CALL: &str =
    ", except the one that lists everything with tags, so nobody checked what else there is";
pub(crate) const NO_TAG_CALL_EITHER: &str = " The call that lists everything with tags did not \
     work either, so nobody checked what else there is.";
/// How many calls an error names.
const MAX_LOST: usize = 5;
const NOT_COMPARED: &str = "The copy before this one could not be read, so nobody compared them.";
pub(crate) const DATABASE: &str = "cloudlore.db";
/// Marks a folder as ours. Without it, we never replace an existing folder.
pub(crate) const MARKER: &str = ".cloudlore";

/// Everything one sync collected, with secrets already hidden.
pub struct Snapshot {
    /// Writing fails if two have the same ID.
    pub resources: Vec<SafeResource>,
    /// Also the calls that were not made, with the reason.
    pub coverage: Vec<CoverageRow>,
    /// What the sync says about itself, such as `account` and `region`. Lists are JSON.
    pub meta: BTreeMap<String, String>,
    /// What is different from the copy that this one replaces.
    pub changes: Option<Changes>,
}

pub(crate) struct PlacedResource<'a> {
    pub(crate) resource: &'a SafeResource,
    /// Relative to the output folder.
    pub(crate) path: String,
}

pub(crate) struct PlacedLink<'a> {
    pub(crate) from: &'a PlacedResource<'a>,
    /// Empty when the other end was not collected.
    pub(crate) to: Option<&'a PlacedResource<'a>>,
    pub(crate) link: &'a FoundLink,
}

impl Snapshot {
    /// True when no call was denied, failed, blocked or cut short.
    pub fn is_complete(&self) -> bool {
        !self.coverage.iter().any(|row| row.status.is_gap())
    }

    /// Builds the new folder next to the old one, then swaps it in. If anything fails, the old
    /// folder stays as it was. Returns what stands out if one compares them.
    pub fn write(&self, output: &Output) -> Result<Option<String>, WriteError> {
        let Output { out, new, old, .. } = output;
        // It took a while to get here. `swap` reads all texts, before it deletes any.
        check(out, Look::Names)?;
        let note = if !is_copy(out) {
            None
        } else if let Some(lost) = self.check_not_worse(out)? {
            // A copy that nobody can read must not block every sync.
            let shrunk = database::shrunk(&out.join(DATABASE), self)
                .map_or_else(|_| Some(NOT_COMPARED.to_owned()), |all| shrunk_note(&all));
            let refused = gone_note("that AWS refuses", &lost.refused);
            let failed = gone_note("to calls that did not work", &lost.failed);
            let notes: Vec<_> = [shrunk, refused, failed].into_iter().flatten().collect();
            (!notes.is_empty()).then(|| notes.join(" "))
        } else {
            Some(NOT_COMPARED.to_owned())
        };
        self.fill(new, note.as_deref())?;
        swap(new, old, out)?;
        Ok(note)
    }

    fn fill(&self, root: &Path, compared: Option<&str>) -> Result<(), WriteError> {
        make_file(&root.join(GITIGNORE), IGNORES)?;
        let mut hashes = String::new();
        let mut write = |path: &str, text: &str| {
            let _ = writeln!(hashes, "{:016x} {path}", hash(text.as_bytes()));
            make_file(&root.join(path), text)
        };

        let resources = place(&self.resources);
        let links = connect(&resources);
        for placed in &resources {
            make_resource_folder(root, placed)?;
            write(
                &format!("{}/config.json", placed.path),
                &config_text(placed),
            )?;
        }
        write_links(root, &links)?;
        let synced_at = database::now()?;
        for page in pages::pages(self, &resources, &links, &synced_at) {
            write(&page.path, &page.text)?;
        }
        write("COVERAGE.md", &self.coverage_text(&links, compared))?;
        make_file(&root.join(HASHES), &hashes)?;

        let db = root.join(DATABASE);
        make_file(&db, "")?;
        database::write(&db, self, &resources, &links, compared, &synced_at)?;
        // After a power cut, the copy must not look whole if these are not. If another text is
        // damaged, its hash says so.
        flush(&root.join(HASHES))?;
        flush(&db)?;
        // Last, because only now the folder is whole.
        let marker = root.join(MARKER);
        fs::write(&marker, FINISHED).map_err(at(&marker))?;
        flush(&marker)
    }

    /// What to add to "Every planned call worked".
    pub(crate) fn no_tag_call(&self) -> &'static str {
        let is_bad = |row: &CoverageRow| row.service == "tag" && row.status != Status::Ok;
        if self.coverage.iter().any(is_bad) {
            NO_TAG_CALL
        } else {
            ""
        }
    }

    /// What to add after saying that other calls did not work.
    pub(crate) fn no_tag_call_either(&self) -> &'static str {
        if self.no_tag_call().is_empty() {
            ""
        } else {
            NO_TAG_CALL_EITHER
        }
    }

    /// A sentence that names the services that nobody asked for. Empty if there are none.
    pub(crate) fn left_out_note(&self) -> String {
        let all = strings_in(self.meta.get(database::NOT_ASKED).map(String::as_str));
        if all.is_empty() {
            return String::new();
        }
        let all: Vec<String> = all.iter().map(|name| markdown::value(name)).collect();
        format!(" `--only` left out these services: {}.", all.join(", "))
    }

    pub(crate) fn places(&self) -> String {
        let region = self.meta.get("region").map(String::as_str);
        places(region, self.coverage.iter().map(|row| row.region.as_str()))
    }
}
