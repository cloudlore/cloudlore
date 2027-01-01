//! What several tests of the copy need, and how long a large one takes.

mod user_files;

use std::ffi::OsString;
use std::path::PathBuf;

use serde_json::Map;

use super::*;
use crate::folder::Contents;
use crate::{Hider, RawResource};

pub(super) fn snapshot(copies: usize) -> Snapshot {
    let raw = || RawResource {
        account: "000000000000".into(),
        region: "us-east-1".into(),
        service: "sqs".into(),
        kind: "queue".into(),
        name: "jobs".into(),
        arn: None,
        unique_id: None,
        config: Map::new(),
        tags_path: None,
        links: Vec::new(),
        summary: Vec::new(),
    };
    let raw = (0..copies).map(|_| raw()).collect();
    Snapshot {
        resources: Hider::new(Vec::new()).unwrap().resources(raw),
        coverage: Vec::new(),
        meta: BTreeMap::new(),
        changes: None,
    }
}

pub(super) fn home(name: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("cloudlore-{name}-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    home
}

pub(super) fn write(copies: usize, out: &Path) -> Result<(), WriteError> {
    snapshot(copies).write(&Output::open(out)?).map(|_| ())
}

pub(super) fn names(folder: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// Queues that each have a link to another one.
fn linked(pairs: &[(&str, &str)]) -> Snapshot {
    snapshot_of(queues(pairs))
}

fn queues(pairs: &[(&str, &str)]) -> Vec<RawResource> {
    let queue = |(name, to): &(&str, &str)| RawResource {
        account: "0".into(),
        region: "r".into(),
        service: "sqs".into(),
        kind: "queue".into(),
        name: (*name).into(),
        arn: Some((*name).into()),
        unique_id: None,
        config: Map::new(),
        tags_path: None,
        links: vec![FoundLink {
            kind: "mentions".into(),
            to_ref: (*to).into(),
            source_field: String::new(),
            detail: String::new(),
            by_wildcard: false,
        }],
        summary: Vec::new(),
    };
    pairs.iter().map(queue).collect()
}

fn snapshot_of(resources: Vec<RawResource>) -> Snapshot {
    let mut all = snapshot(1);
    all.resources = Hider::new(Vec::new()).unwrap().resources(resources);
    all
}

pub(super) fn foreign(result: Result<(), WriteError>) -> String {
    match result {
        Err(WriteError::Foreign { names, .. }) => names,
        other => panic!("{other:?}"),
    }
}

/// Run by `scripts/check-speed.sh`. The limit is far above the usual time, for slow machines.
#[test]
#[ignore = "measures speed"]
fn a_large_copy_is_checked_quickly() {
    let home = home("large");
    let out = home.join("out");
    let all: Vec<String> = (0..20_000).map(|n| format!("queue-{n}")).collect();
    let next = all.iter().cycle().skip(1);
    let pairs: Vec<(&str, &str)> = all.iter().zip(next).map(|(a, b)| (&**a, &**b)).collect();
    let start = std::time::Instant::now();
    let output = Output::open(&out).unwrap();
    linked(&pairs).write(&output).unwrap();
    println!("20,000 resources written: {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let contents = Contents::of(&out, Look::Full).unwrap();
    let checked = start.elapsed();
    println!("the same checked for files of the user: {checked:?}");
    assert!(checked.as_secs() < 20);
    let start = std::time::Instant::now();
    Contents::of(&out, Look::Names).unwrap();
    println!("the same without reading the texts: {:?}", start.elapsed());
    assert_eq!(contents.foreign(), None);
    let start = std::time::Instant::now();
    contents.delete().unwrap();
    println!("the same deleted: {:?}", start.elapsed());

    // The servers of one group can all have its name, and one security group. Each gets a number.
    let pairs: Vec<(&str, &str)> = all.iter().map(|name| (&**name, "sg")).collect();
    let mut raw = queues(&pairs);
    for one in &mut raw {
        one.name = "web".into();
    }
    raw.extend(queues(&[("sg", "queue-0")]));
    let start = std::time::Instant::now();
    let output = Output::open(&home.join("same")).unwrap();
    snapshot_of(raw).write(&output).unwrap();
    let written = start.elapsed();
    println!("20,000 resources with the same name and one shared link written: {written:?}");
    assert!(written.as_secs() < 60);
    fs::remove_dir_all(&home).unwrap();
}
