//! The texts that the tests go through, by where they came from.

mod first_audit;
mod fourth_audit;
mod ordinary;
mod second_audit;
mod sentences;
mod third_audit;

pub(crate) use first_audit::{MORE_SECRETS, REVIEWED, SECRETS};
pub(crate) use fourth_audit::{AUDITED_THRICE, NOT_ORDINARY_THRICE, ORDINARY_THRICE};
pub(crate) use ordinary::{NOT_ORDINARY, ORDINARY, ORDINARY_TWICE};
pub(crate) use second_audit::{AUDITED, AUDITED_TWICE, REVIEWED_TWICE};
pub(crate) use sentences::{IN_SENTENCES, ORDINARY_SENTENCES};
pub(crate) use third_audit::REVIEWED_THRICE;

/// All texts that have a secret in them.
pub(crate) fn every_secret() -> impl Iterator<Item = &'static str> {
    [
        SECRETS,
        MORE_SECRETS,
        REVIEWED,
        AUDITED,
        AUDITED_TWICE,
        REVIEWED_TWICE,
        IN_SENTENCES,
        REVIEWED_THRICE,
        AUDITED_THRICE,
    ]
    .into_iter()
    .flatten()
    .copied()
}
