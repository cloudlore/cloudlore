//! Checks what the plan says about the service itself: its address, its name in signatures and the
//! format of its requests. With a mistake here, every call fails or goes to the wrong place.

use std::collections::BTreeSet;

use super::files::Plan;
use crate::model::{Format, Model};

pub fn problems(model: &Model, plan: &Plan) -> Vec<String> {
    let protocol = &plan.protocol;
    let root = &model.root;
    let mut found = Vec::new();
    let mut same = |what: &str, own: &str, expected: Option<&str>| {
        if let Some(expected) = expected.filter(|expected| *expected != own) {
            found.push(format!(
                "{what} is `{own}`, but the model says `{expected}`"
            ));
        }
    };
    same(
        "signing_name",
        &plan.signing_name,
        root.signing_name.as_deref(),
    );
    same("host", &plan.host, root.host.as_deref());
    let is_global = root.host.as_ref().map(|host| !host.contains("{region}"));
    same(
        "global",
        &plan.global.to_string(),
        is_global.map(|global| global.to_string()).as_deref(),
    );
    let (format, version, target) = match model.format {
        Format::AwsJson => ("aws_json", root.json_version, Some(root.target.as_str())),
        Format::AwsQuery => ("aws_query", root.version.as_deref(), None),
        Format::Ec2Query => ("ec2_query", root.version.as_deref(), None),
        Format::RestJson => ("rest_json", None, None),
        Format::RestXml => ("rest_xml", None, None),
    };
    same("format", &protocol.format, Some(format));
    let own = protocol.version.as_deref().unwrap_or("missing");
    same("version", own, version);
    let own = protocol.target.as_deref().unwrap_or("missing");
    same("target", own, target);
    found
}

/// A second plan is for what the service keeps in one place for all regions. The rest has to be the same:
/// the other checks look at both together, so they do not see what only one of them lacks.
pub fn part_problems(whole: &Plan, part: &Plan) -> Vec<String> {
    let host = whole.host.replace("{region}", "us-east-1");
    let target = |plan: &Plan| {
        let protocol = &plan.protocol;
        (
            protocol.format.clone(),
            protocol.version.clone(),
            protocol.target.clone(),
        )
    };
    let settings = [
        ("host", part.host == host),
        ("global", part.global),
        ("signing_name", part.signing_name == whole.signing_name),
        ("protocol", target(part) == target(whole)),
    ];
    let wrong = settings.into_iter().filter(|(_, is_right)| !is_right);
    let wrong =
        wrong.map(|(what, _)| format!("{what} does not fit the first plan of this service"));
    // What each call reads, and whether that has the tags.
    let reads = |plan: &Plan| -> BTreeSet<(String, String, bool)> {
        let entries = plan.entries().flat_map(|entry| {
            let finds = entry.finds().iter();
            finds.map(|find| (entry.call.clone(), find.kind.clone(), find.tags.is_some()))
        });
        entries.collect()
    };
    let (ours, theirs) = (reads(part), reads(whole));
    let differ = ours.symmetric_difference(&theirs);
    let differ = differ.map(|(call, kind, _)| {
        format!("{call} for `{kind}` is not the same as in the first plan of this service")
    });
    wrong.chain(differ).collect()
}

/// Without these, the check above has nothing to compare.
pub fn warnings(model: &Model) -> Vec<String> {
    let root = &model.root;
    [
        ("signing name", root.signing_name.is_none()),
        ("address", root.host.is_none()),
        ("version", root.version.is_none()),
    ]
    .into_iter()
    .filter(|(_, is_missing)| *is_missing)
    .map(|(what, _)| format!("the model does not say its {what}, so nobody checks the plan's"))
    .collect()
}
