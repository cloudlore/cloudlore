//! Resources, links, hiding secrets, coverage, output files, and answers from a finished copy.
//! Makes no network calls.
//!
//! Data arrives as a [`RawResource`]. Only [`Hider`] can turn that into a [`SafeResource`],
//! and the writers accept nothing else, so unhidden data cannot be written by mistake.

mod ask;
mod changes;
mod coverage;
mod database;
mod folder;
mod hide;
mod markdown;
mod names;
mod on_its_own;
mod pages;
mod path;
mod report;
mod resource;
mod snapshot;

pub use ask::{AskError, Copy, REGIONS_KNOWN, skill};
pub use changes::{BULK_TAGS, Changes, FieldRules, HIDING, KindRules, LiveIfNamed};
pub use coverage::{CoverageRow, NOTHING_TO_ASK, Reach, Status};
pub use hide::{HIDDEN, HideError, Hider, SafeResource, SafeText, SensitiveField, decode_base64};
pub use markdown::value as as_data;
pub use names::hash;
pub use path::{change_at, glob, values_at};
pub use resource::{FoundLink, RawResource};
pub use snapshot::{
    Output, Snapshot, WriteError, check_output_folder, is_copy, is_home, is_inside_copy,
};
