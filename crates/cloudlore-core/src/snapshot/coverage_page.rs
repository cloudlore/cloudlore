//! The page `COVERAGE.md`: what was asked, and what is missing.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{PlacedLink, Snapshot, not_found_in, not_read_in};
use crate::coverage::NOT_COLLECTED;
use crate::{CoverageRow, Status, markdown};

impl Snapshot {
    pub(super) fn coverage_text(&self, links: &[PlacedLink<'_>], compared: Option<&str>) -> String {
        let mut text = self.coverage_intro(compared);
        self.add_not_read(&mut text);
        self.add_not_found(&mut text);
        let (skipped, made): (Vec<_>, Vec<_>) = self
            .coverage
            .iter()
            .partition(|row| row.status == Status::NotSupported);
        add_calls(&mut text, &made);
        add_skipped(&mut text, &skipped);
        add_open_links(&mut text, links);
        text
    }

    /// Whether every call worked, where the sync looked, and what else to know about all of it.
    fn coverage_intro(&self, compared: Option<&str>) -> String {
        let mut text = String::from("# Coverage\n\n");
        let worked = format!("Every planned call worked{}.\n", self.no_tag_call());
        let gaps = format!(
            "**This copy is incomplete.** Do not conclude that something is unused or missing.{}\n",
            self.no_tag_call_either()
        );
        text.push_str(if self.is_complete() { &worked } else { &gaps });
        let _ = writeln!(
            text,
            "\nOnly the services listed here were checked, in {}. Other services and regions, and \
             types that cloudlore does not read, are unknown.",
            self.places()
        );
        let left_out = self.left_out_note();
        for note in [Some(left_out.trim()), compared].into_iter().flatten() {
            if !note.is_empty() {
                let _ = writeln!(text, "\n{}", markdown::sentence(note));
            }
        }
        text
    }

    fn add_not_read(&self, text: &mut String) {
        let not_read = not_read_in(self.meta.get("not_read").map(String::as_str));
        if !not_read.is_empty() {
            text.push_str(
                "\n## Also there, but not read\n\nAWS lists these, but cloudlore does not read their \
                 types. AWS only lists resources that have or had tags, so there can be more.\n\n\
                 | Type | Count |\n|---|---|\n",
            );
            for (kind, count) in not_read {
                let _ = writeln!(text, "| {} | {count} |", markdown::value(&kind));
            }
        }
    }

    fn add_not_found(&self, text: &mut String) {
        let not_found = not_found_in(self.meta.get("not_found").map(String::as_str));
        if !not_found.is_empty() {
            text.push_str(
                "\n## Listed by AWS, but not in this copy\n\ncloudlore reads the types of these. They \
                 may be deleted recently, or cloudlore missed them. AWS only lists resources that \
                 have or had tags, so there can be more.\n\n",
            );
            for arn in not_found {
                let _ = writeln!(text, "- {}", markdown::value(&arn));
            }
        }
    }
}

fn add_calls(text: &mut String, made: &[&CoverageRow]) {
    text.push_str(
        "\n## Calls\n\n| Service | Region | Call | Resource | Status | Count | Reason |\n|---|---|---|---|---|---|---|\n",
    );
    for row in made {
        // Writing to a String cannot fail.
        let _ = writeln!(
            text,
            "| {} | {} | {} | {} | {} | {} | {} |",
            markdown::value(&row.service),
            markdown::value(&row.region),
            markdown::value(&row.call),
            markdown::value(row.parent.as_ref().map_or("", |parent| parent.as_str())),
            row.status,
            row.count,
            markdown::sentence(row.reason.as_str()),
        );
    }
}

/// The calls that no sync makes, by reason. First those that would show more of the account.
fn add_skipped(text: &mut String, skipped: &[&CoverageRow]) {
    let mut open: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    let mut left_out = open.clone();
    for row in skipped {
        let reason = row.reason.as_str();
        let table = if reason.starts_with(NOT_COLLECTED) {
            &mut open
        } else {
            &mut left_out
        };
        let calls = table.entry((&row.service, reason)).or_default();
        // Every region says the same.
        if !calls.contains(&row.call.as_str()) {
            calls.push(&row.call);
        }
    }
    for (title, note, reasons) in [
        (
            "Not collected",
            "These calls can show more of the account than this copy has.\n\n",
            open,
        ),
        ("Read calls that cloudlore leaves out", "", left_out),
    ] {
        if reasons.is_empty() {
            continue;
        }
        let _ = writeln!(
            text,
            "\n## {title}\n\n{note}| Service | Why | Calls |\n|---|---|---|"
        );
        for ((service, reason), calls) in reasons {
            let calls = calls.join(", ");
            let _ = writeln!(
                text,
                "| {} | {} | {} |",
                markdown::value(service),
                markdown::sentence(reason),
                markdown::sentence(&calls)
            );
        }
    }
}

/// The links whose other end is not in the copy.
fn add_open_links(text: &mut String, links: &[PlacedLink<'_>]) {
    let (open, missing): (Vec<_>, Vec<_>) = links
        .iter()
        .filter(|link| link.to.is_none())
        .partition(|link| link.link.is_pattern() || link.link.by_wildcard);
    for (title, note, links) in [
        ("Links to things that were not collected", "", missing),
        (
            "Links with a wildcard or a variable",
            "They match nothing here, or too much to list, or several resources here have the name. Resources that they cover do not \
             show them under `used-by`.\n\n",
            open,
        ),
    ] {
        if links.is_empty() {
            continue;
        }
        let _ = write!(
            text,
            "\n## {title}\n\n{note}| From | Kind | To |\n|---|---|---|\n"
        );
        for placed in links {
            let _ = writeln!(
                text,
                "| {} | {} | {} |",
                markdown::value(placed.from.resource.id()),
                markdown::value(&placed.link.kind),
                markdown::value(&placed.link.to_ref),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reach;
    use crate::snapshot::tests::snapshot;

    /// A call that would show more is not the same as one that has nothing to show.
    #[test]
    fn what_is_not_collected_yet_has_its_own_table() {
        let row = |call: &str, reason: &'static str| CoverageRow {
            service: "sqs".into(),
            region: "us-east-1".into(),
            call: call.into(),
            reach: Reach::One,
            parent: None,
            status: Status::NotSupported,
            reason: reason.into(),
            count: 0,
        };
        let mut snapshot = snapshot(0);
        assert!(!snapshot.coverage_text(&[], None).contains("Not collected"));
        snapshot.coverage = vec![
            row("ListKeys", "Not collected yet. Keys are not shown."),
            row("ListOffers", "Lists what AWS offers."),
        ];
        let text = snapshot.coverage_text(&[], None);
        let (_, rest) = text.split_once("\n## Not collected\n").unwrap();
        let (open, rest) = rest
            .split_once("\n## Read calls that cloudlore leaves out\n")
            .unwrap();
        assert!(
            open.contains("| Not collected yet. Keys are not shown. | ListKeys |"),
            "{open}"
        );
        assert!(!open.contains("ListOffers"), "{open}");
        assert!(
            rest.contains("| ListOffers |") && !rest.contains("ListKeys"),
            "{rest}"
        );
    }
}
