//! Writes small copies to test against. Not every test file uses all of it.
#![allow(dead_code, reason = "no test target uses all of it")]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use cloudlore_core::{CoverageRow, FoundLink, Hider, Output, RawResource, Reach, Snapshot, Status};
use rusqlite::Connection;
use serde_json::Value;

/// A folder that is removed at the end of the test.
pub struct Copy(PathBuf);

impl Copy {
    pub fn write(test: &str, resources: Vec<RawResource>, status: Status) -> Self {
        Self::write_with(test, resources, status, &[])
    }

    /// `meta` is what a sync says about itself.
    pub fn write_with(
        test: &str,
        resources: Vec<RawResource>,
        status: Status,
        meta: &[(&str, &str)],
    ) -> Self {
        Self::write_again(test, resources, status, meta).0
    }

    /// Also returns what stands out next to the copy before, if that one was kept.
    pub fn write_again(
        test: &str,
        resources: Vec<RawResource>,
        status: Status,
        meta: &[(&str, &str)],
    ) -> (Self, Option<String>) {
        let home = std::env::temp_dir().join(format!("cloudlore-{test}-{}", std::process::id()));
        let row = |service: &str, status| CoverageRow {
            service: service.into(),
            region: "us-east-1".into(),
            call: "List".into(),
            reach: Reach::List,
            parent: None,
            status,
            reason: "".into(),
            count: 0,
        };
        let mut all = BTreeMap::from([("account".to_owned(), "000000000000".to_owned())]);
        all.extend(
            meta.iter()
                .map(|(key, text)| ((*key).into(), (*text).into())),
        );
        let snapshot = Snapshot {
            resources: Hider::new(Vec::new()).unwrap().resources(resources),
            coverage: vec![row("ec2", status), row("kms", Status::Ok)],
            meta: all,
            changes: None,
        };
        let copy = Self(home);
        let shrunk = snapshot.write(&Output::open(&copy.out()).unwrap()).unwrap();
        (copy, shrunk)
    }

    /// Leaves the folder there for the next copy of the same test.
    pub fn keep(self) {
        std::mem::forget(self);
    }

    pub fn out(&self) -> PathBuf {
        self.0.join("out")
    }

    pub fn read(&self, path: &str) -> String {
        fs::read_to_string(self.out().join(path)).unwrap()
    }

    pub fn db(&self) -> Connection {
        Connection::open(self.out().join("cloudlore.db")).unwrap()
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn resource(service: &str, kind: &str, name: &str) -> RawResource {
    RawResource {
        account: "000000000000".into(),
        region: "us-east-1".into(),
        service: service.into(),
        kind: kind.into(),
        name: name.into(),
        arn: Some(format!("arn:aws:{service}:::{kind}/{name}")),
        unique_id: None,
        config: serde_json::Map::new(),
        tags_path: Some("Get.Tags".into()),
        links: Vec::new(),
        summary: Vec::new(),
    }
}

pub fn with(mut resource: RawResource, answer: Value, summary: &[&str]) -> RawResource {
    resource.config.insert("Get".into(), answer);
    resource.summary = summary.iter().map(|path| (*path).into()).collect();
    resource
}

pub fn link(from: &mut RawResource, kind: &str, to_ref: &str) {
    from.links.push(FoundLink {
        kind: kind.into(),
        to_ref: to_ref.into(),
        source_field: "Get.x".into(),
        detail: String::new(),
        by_wildcard: false,
    });
}
