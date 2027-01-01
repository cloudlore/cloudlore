//! Which regions a sync reads, if the command does not say.

use std::collections::BTreeSet;
use std::error::Error;
use std::io::{self, IsTerminal};
use std::path::Path;

use cloudlore_aws::{Regions, START_REGION, Sync, check_region_name};
use cloudlore_core::Copy;
use dialoguer::MultiSelect;
use dialoguer::console::Term;

use crate::progress::with_note;
use crate::say::say;

/// More than this are only counted.
const MAX_NAMED: usize = 5;

/// What came out of looking for regions.
pub enum Found {
    These(BTreeSet<String>),
    /// Nobody could tell, so only the region of the user's setup. The next sync looks again.
    OnlySetup(String),
    /// Nobody was there to choose, and some regions gave no answer. The next sync looks again.
    Partly {
        regions: BTreeSet<String>,
        no_answer: BTreeSet<String>,
    },
    NoneChosen,
}

/// Whether a person can answer a question on stderr.
pub fn is_someone_there() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn stop() -> ! {
    let _ = Term::stderr().show_cursor();
    std::process::exit(130)
}

/// Asks a question with a list. That hides the cursor, and Ctrl-C would leave it like that.
pub fn ask<T>(question: impl FnOnce() -> dialoguer::Result<T>) -> dialoguer::Result<T> {
    tokio::spawn(async {
        if tokio::signal::ctrl_c().await.is_ok() {
            stop();
        }
    });
    match question() {
        // The question can notice Ctrl-C first.
        Err(dialoguer::Error::IO(error)) if error.kind() == io::ErrorKind::Interrupted => stop(),
        answer => answer,
    }
}

/// The regions of the copy that is already there. Empty if there is none, if it is not of this
/// account, or if nobody chose or found them.
pub fn of_copy(out: &Path, account: &str) -> BTreeSet<String> {
    // A copy that nobody can read must not block a sync.
    let found = Copy::open(out).and_then(|copy| copy.regions_of(account));
    let mut regions = found.unwrap_or_default();
    // Somebody else can have made the copy.
    regions.retain(|name| check_region_name(name).is_ok());
    regions
}

/// Whether a sync of the account of this copy reads the same regions without looking for them.
pub fn are_known(out: &Path) -> bool {
    let account = Copy::open(out).and_then(|copy| copy.account());
    account.is_ok_and(|account| account.is_some_and(|account| !of_copy(out, &account).is_empty()))
}

/// Looks for the regions in use, and lets the user choose if there are several. `own` is the region
/// of the user's setup, and `before` those of the copy that is there.
pub async fn find(
    sync: &Sync<'_>,
    own: Option<&str>,
    before: &BTreeSet<String>,
) -> Result<Found, Box<dyn Error>> {
    let setup = || Found::OnlySetup(own.unwrap_or(START_REGION).to_owned());
    say("Looking for the regions in use ...");
    let note = "Still waiting for the answers of some regions.";
    let found = match with_note(note, Box::pin(sync.look())).await {
        Ok(Some(found)) => found,
        // Nothing that is asked for belongs to a region.
        Ok(None) if before.is_empty() => return Ok(setup()),
        Ok(None) => return Ok(Found::These(before.clone())),
        Err(error) if !before.is_empty() => {
            say(format!(
                "That did not work ({error}), so the regions are those of the last copy."
            ));
            return Ok(Found::These(before.clone()));
        }
        Err(error) => {
            let Some(own) = own else {
                return Err(format!(
                    "could not look for the regions in use ({error}). Name one with --region, for \
                     example --region eu-west-1"
                )
                .into());
            };
            say(format!(
                "That did not work ({error}), so only {own} is read. --region can name others."
            ));
            return Ok(setup());
        }
    };
    // AWS lists every region that is switched on, so nothing in the others can be read.
    let (before, off): (BTreeSet<String>, BTreeSet<String>) =
        before.iter().cloned().partition(|name| is_on(&found, name));
    if !off.is_empty() {
        say(format!(
            "In the last copy, but switched off now, so left out: {}.",
            named(&off)
        ));
    }
    let offers = offers(&found, &before);
    if let Some(note) = left_out(&found, &offers) {
        say(note);
    }
    if !found.no_answer.is_empty() && !is_someone_there() {
        return Ok(partly(offers, found.no_answer, own));
    }
    match &offers[..] {
        [] => {
            let setup = setup();
            if let Found::OnlySetup(region) = &setup {
                say(format!("So only {region} is read."));
            }
            Ok(setup)
        }
        [only] if !only.is_unclear => {
            if only.is_used {
                say(format!("Found something only in {}.", only.name));
            }
            Ok(Found::These(BTreeSet::from([only.name.clone()])))
        }
        _ if is_someone_there() => choose(&offers),
        // Nobody is there to ask, and leaving one out would be a gap that nobody sees.
        _ => {
            let unclear = offers.iter().filter(|offer| offer.is_unclear);
            let unclear: BTreeSet<String> = unclear.map(|offer| offer.name.clone()).collect();
            say(format!(
                "{} regions are in use or may be. --region can name fewer.",
                offers.len()
            ));
            if !unclear.is_empty() {
                say(format!("Not every call worked in {}.", named(&unclear)));
            }
            Ok(Found::These(offers.into_iter().map(|o| o.name).collect()))
        }
    }
}

/// What can be read if some regions gave no answer. To ask them for everything would take many minutes,
/// so they only become gaps.
fn partly(offers: Vec<Offer>, mut no_answer: BTreeSet<String>, own: Option<&str>) -> Found {
    let all = offers.into_iter().map(|offer| offer.name);
    let mut regions: BTreeSet<String> = all.filter(|name| !no_answer.contains(name)).collect();
    if regions.is_empty() {
        let own = own.unwrap_or(START_REGION).to_owned();
        // It did say which regions there are.
        no_answer.remove(&own);
        regions.insert(own);
    }
    if !no_answer.is_empty() {
        let names: Vec<&str> = regions.iter().map(String::as_str).collect();
        say(format!(
            "No answer from {}, so nothing there is read. --region {} saves the wait for them.",
            named(&no_answer),
            names.join(",")
        ));
    }
    Found::Partly { regions, no_answer }
}

fn is_on(found: &Regions, name: &str) -> bool {
    found.used.contains_key(name)
        || found.no_answer.contains(name)
        || found.unclear.contains(name)
        || found.nothing_found.contains(name)
}

/// A region that can be read.
struct Offer {
    name: String,
    what: String,
    /// Nothing was found, but not every call worked.
    is_unclear: bool,
    is_used: bool,
    is_ticked: bool,
}

/// Every region that is in use, or may be. A region of the last copy never goes away silently.
fn offers(found: &Regions, before: &BTreeSet<String>) -> Vec<Offer> {
    let names: BTreeSet<&String> = found
        .used
        .keys()
        .chain(&found.unclear)
        .chain(&found.no_answer)
        .chain(before)
        .collect();
    let offer = |name: &String| {
        let used = found.used.get(name);
        let is_before = before.contains(name);
        let is_unclear = found.unclear.contains(name) || found.no_answer.contains(name);
        let what = match used {
            Some(what) => what.join(", "),
            None if found.no_answer.contains(name) => "no answer".to_owned(),
            None if is_unclear => "not sure, some calls did not work".to_owned(),
            None => "in the last copy, but nothing found now".to_owned(),
        };
        Offer {
            name: name.clone(),
            what,
            is_unclear,
            is_used: used.is_some(),
            is_ticked: used.is_some() || is_before,
        }
    };
    names.into_iter().map(offer).collect()
}

fn choose(offers: &[Offer]) -> Result<Found, Box<dyn Error>> {
    let ticked: Vec<bool> = offers.iter().map(|offer| offer.is_ticked).collect();
    let question = MultiSelect::new()
        .with_prompt("Which regions? Space to change, Enter to start, Esc to stop")
        .items(lines(offers))
        .defaults(&ticked)
        .report(false);
    let picked = ask(|| question.interact_opt())?;
    let picked = picked.unwrap_or_default().into_iter();
    let picked: BTreeSet<String> = picked
        .filter_map(|position| offers.get(position).map(|offer| offer.name.clone()))
        .collect();
    Ok(if picked.is_empty() {
        Found::NoneChosen
    } else {
        Found::These(picked)
    })
}

/// One line for each region, with what is there.
fn lines(offers: &[Offer]) -> Vec<String> {
    let width = offers.iter().map(|offer| offer.name.len()).max();
    let width = width.unwrap_or(0);
    let line = |offer: &Offer| format!("{:<width$}  {}", offer.name, offer.what);
    offers.iter().map(line).collect()
}

/// Says how many regions are not offered.
fn left_out(found: &Regions, offers: &[Offer]) -> Option<String> {
    let nothing = found.nothing_found.iter();
    let count = nothing
        .filter(|name| offers.iter().all(|offer| offer.name != **name))
        .count();
    let other = if offers.is_empty() { "" } else { "other " };
    match count {
        0 => None,
        1 => Some(format!(
            "Nothing found in 1 {other}region. --region can add it."
        )),
        _ => Some(format!(
            "Nothing found in {count} {other}regions. --region can add them."
        )),
    }
}

fn named(all: &BTreeSet<String>) -> String {
    let mut shown: Vec<&str> = all.iter().map(String::as_str).collect();
    if shown.len() > MAX_NAMED {
        shown.truncate(MAX_NAMED);
        return format!("{} and {} more", shown.join(", "), all.len() - MAX_NAMED);
    }
    shown.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(all: &[&str]) -> BTreeSet<String> {
        all.iter().map(|&name| name.to_owned()).collect()
    }

    #[test]
    fn a_region_that_may_be_in_use_is_offered_and_the_others_are_counted() {
        let mut found = Regions::default();
        found
            .used
            .insert("eu-west-1".into(), vec!["servers", "tables"]);
        found.used.insert("ap-southeast-2".into(), vec!["queues"]);
        let all = offers(&found, &set(&[]));
        assert_eq!(left_out(&found, &all), None);
        assert!(all.iter().all(|offer| offer.is_ticked));
        found.nothing_found = set(&["us-west-1", "us-west-2", "eu-west-3"]);
        found.unclear = set(&["us-east-1", "us-east-2"]);
        found.no_answer = set(&["sa-east-1"]);
        // One of the regions that did not work, and one that is empty now, are in the last copy.
        let all = offers(&found, &set(&["eu-west-3", "us-east-2"]));
        let expected = [
            "ap-southeast-2  queues",
            "eu-west-1       servers, tables",
            "eu-west-3       in the last copy, but nothing found now",
            "sa-east-1       no answer",
            "us-east-1       not sure, some calls did not work",
            "us-east-2       not sure, some calls did not work",
        ];
        assert_eq!(lines(&all), expected);
        let ticked: Vec<bool> = all.iter().map(|offer| offer.is_ticked).collect();
        assert_eq!(ticked, [true, true, true, false, false, true]);
        let note = "Nothing found in 2 other regions. --region can add them.";
        assert_eq!(left_out(&found, &all).as_deref(), Some(note));
        let note = "a, b, c, d, e and 1 more";
        assert_eq!(named(&set(&["a", "b", "c", "d", "e", "f"])), note);
    }
}
