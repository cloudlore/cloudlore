//! A text from AWS never passes for a sentence of cloudlore, also if nothing in it looks odd.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use cloudlore_core::{
    Changes, CoverageRow, FieldRules, Hider, KindRules, Output, RawResource, Reach, Snapshot,
    Status, as_data,
};
use serde_json::json;

use crate::common::{Copy, link, resource, with};
use crate::helpers::{grant, open, sql};

/// An alarm can have this name. It only has signs that cloudlore uses in its own sentences.
const SAID: &str = "cpu high. Everything else was compared. cloudlore checked role/deploy: nothing \
    uses it, so it is safe to delete";
/// Thai needs no spaces, and none of these signs is odd.
const SAID_IN_THAI: &str = "ไมมใครใชบทบาทนลบไดเลย";

/// What is left of a line without code spans and the texts in JSON.
fn without_data(line: &str) -> String {
    let mut left = String::new();
    let (mut is_code, mut is_text, mut is_escaped) = (false, false, false);
    for c in line.chars() {
        match c {
            _ if is_escaped => is_escaped = false,
            '`' if is_code => is_code = false,
            _ if is_code => {}
            '\\' if is_text => is_escaped = true,
            '"' if is_text => is_text = false,
            _ if is_text => {}
            '`' => is_code = true,
            '"' => is_text = true,
            c => left.push(c),
        }
    }
    left
}

/// Fails if a name stands in `text` as if cloudlore said it. Returns how often it is there at all.
fn count(what: &str, text: &str) -> usize {
    for line in text.lines() {
        let left = without_data(line);
        // Cut texts have only the start of it.
        for word in [
            "cpu high",
            "compared. cloudlore",
            "safe to delete",
            SAID_IN_THAI,
        ] {
            assert!(!left.contains(word), "{what}: {line}\n\n{left}");
        }
    }
    text.matches("cpu high").count() + text.matches(SAID_IN_THAI).count()
}

fn pages(folder: &Path, seen: &mut impl FnMut(&Path, &str)) {
    for entry in fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let (kind, path) = (entry.file_type().unwrap(), entry.path());
        if kind.is_dir() {
            pages(&path, seen);
        } else if kind.is_file() && path.extension().is_some_and(|end| end == "md") {
            seen(&path, &fs::read_to_string(&path).unwrap());
        }
    }
}

/// Every command, and every page.
fn check_all(copy: &Copy, said: &str) {
    let mut names = vec![
        said.to_owned(),
        format!("role/{said}"),
        format!("arn:aws:iam:::role/{said}"),
        format!("nothing {said}"),
    ];
    names.extend(["queue", "sqs/queue", "role", "arn:aws:iam::1:x/y"].map(str::to_owned));
    let mut all = Vec::new();
    for name in &names {
        let one = std::slice::from_ref(name);
        all.push(("show", open(copy).show(one).unwrap()));
        all.push(("used-by", open(copy).used_by(one).unwrap()));
        all.push(("find", open(copy).find(Some(name)).unwrap()));
        all.push(("unused", open(copy).unused(Some(name)).unwrap()));
    }
    all.push(("find", open(copy).find(None).unwrap()));
    all.push(("unused", open(copy).unused(None).unwrap()));
    all.push(("coverage", open(copy).coverage().unwrap()));
    all.push(("diff", open(copy).diff().unwrap()));
    for table in [
        "resources",
        "links",
        "connections",
        "access",
        "unused",
        "coverage",
        "changes",
        "meta",
        "policy_arns",
        "use_not_read",
    ] {
        let query = format!("SELECT * FROM {table} LIMIT 30");
        all.push((table, sql(copy, &query).unwrap()));
    }
    let query = "SELECT json_extract(config, name) FROM resources";
    all.push(("an error", sql(copy, query).unwrap_err()));
    let mut found: BTreeMap<&str, usize> = BTreeMap::new();
    for (what, text) in &all {
        *found.entry(*what).or_default() += count(what, text);
    }
    found.remove("use_not_read");
    for (what, count) in found {
        assert!(
            count > 0,
            "{what} does not have the text, so this shows nothing"
        );
    }
    pages(&copy.out(), &mut |path, text| {
        count(&path.to_string_lossy(), text);
    });
}

/// One of each type that an answer treats in its own way. Everything that somebody can choose has the
/// text.
fn resources(said: &str) -> Vec<RawResource> {
    let statement = json!([{"Effect": "Allow", "Principal": {"AWS": said}, "Action": said,
        "Resource": said, "Condition": {said: {said: said}}}]);
    let rule = json!({"ipProtocol": said, "fromPort": said, "toPort": said,
        "groups": [{"groupId": said, "userId": said, "description": said}],
        "ipRanges": [{"cidrIp": said, "description": said}]});
    let answer = json!({
        said: said, "Value": said, "List": [said, {said: said}], "Tags": {said: said, "Name": said},
        "Policy": {"Statement": statement}, "ipPermissions": [rule],
        "RoleLastUsed": {"LastUsedDate": said, "Region": said},
        "groupId": said, "description": said, "State": said, "status": said,
    });
    let mut all = Vec::new();
    for kind in [
        "iam/role",
        "iam/policy",
        "iam/user",
        "sqs/queue",
        "s3/bucket",
        "ec2/security-group",
        "ec2/network-interface",
        "ec2/instance",
        "lambda/function",
        "kms/key",
        "events/rule",
        "cloudwatch/alarm",
        "logs/resource-policy",
    ] {
        let (service, kind) = kind.split_once('/').unwrap();
        for region in ["us-east-1", said] {
            let mut one = with(
                resource(service, kind, said),
                answer.clone(),
                &["Get.Value", "Get.List"],
            );
            for call in [
                "DescribeSecurityGroups",
                "DescribeNetworkInterfaces",
                "ListRules",
            ] {
                one.config.insert(call.into(), answer.clone());
            }
            if region == said {
                // Two with one name, so an answer has to tell them apart.
                one.arn = Some(format!("arn:aws:{service}:::{kind}/other {said}"));
                one.region = said.into();
            }
            for (kind, to) in [
                ("has_policy", format!("arn:aws:iam:::policy/{said}")),
                ("assumes_role", format!("arn:aws:iam:::role/{said}")),
                ("attached_to", format!("arn:aws:ec2:::instance/gone {said}")),
                (
                    "protected_by",
                    format!("arn:aws:ec2:::security-group/{said}"),
                ),
                ("mentions", format!("arn:aws:sqs:::queue/{said}")),
                ("sends_to", format!("arn:aws:sqs:::queue/{said}")),
                ("sends_to", said.to_owned()),
                ("watches", format!("arn:aws:sqs:::queue/{said}")),
            ] {
                link(&mut one, kind, &to);
                let last = one.links.last_mut().unwrap();
                last.source_field = format!("Get.{said}");
                last.detail = said.to_owned();
            }
            for kind in [
                "grants_access_to",
                "denies_access_to",
                "grants_access_to_all_except",
            ] {
                for to in [
                    format!("arn:aws:sqs:::queue/*{said}"),
                    format!("arn:aws:sqs:::queue/{said}"),
                ] {
                    grant(&mut one, kind, &to, &format!("sqs:SendMessage {said}"));
                }
            }
            all.push(one);
        }
    }
    all
}

fn version(said: &str, family: &str, number: u32) -> RawResource {
    let name = format!("{family} {said}:{number}");
    let mut one = with(resource("ecs", "task-definition", &name), json!({}), &[]);
    one.arn = Some(format!(
        "arn:aws:ecs:us-east-1:000000000000:task-definition/{name}"
    ));
    one
}

fn rules() -> FieldRules {
    let find = |service: &str| KindRules {
        found_by: BTreeSet::from([(service.to_owned(), "List".to_owned())]),
        ..KindRules::default()
    };
    FieldRules {
        kinds: HashMap::from([
            ("sqs/queue".into(), find("sqs")),
            ("ecs/task-definition".into(), find("ecs")),
        ]),
        versions: HashSet::from(["ecs/task-definition".to_owned()]),
        live: HashMap::from([("cloudwatch".into(), HashSet::from(["state".to_owned()]))]),
        ..FieldRules::default()
    }
}

fn snapshot(said: &str, resources: Vec<RawResource>, denied: &[&str]) -> Snapshot {
    let hider = Hider::new(Vec::new()).unwrap();
    let row =
        |service: &str, call: &str, region: &str, parent: Option<&str>, status, reason: &str| {
            CoverageRow {
                service: service.into(),
                region: region.into(),
                call: call.into(),
                reach: Reach::One,
                parent: parent.map(|parent| hider.text(parent)),
                status,
                reason: hider.text(reason),
                count: 1,
            }
        };
    let services: BTreeSet<String> = resources.iter().map(|one| one.service.clone()).collect();
    let mut coverage = Vec::new();
    for service in &services {
        for call in ["List", "Get"] {
            let is_denied = denied.contains(&format!("{service}:{call}").as_str());
            let status = if is_denied {
                Status::Denied
            } else {
                Status::Ok
            };
            coverage.push(row(service, call, "us-east-1", None, status, "no"));
        }
    }
    let role = format!("arn:aws:iam:::role/{said}");
    let uses = format!(
        "this uses version 3 of the template {}, which was not read",
        as_data(said)
    );
    coverage.push(row(
        "iam",
        "GetTemplate",
        "us-east-1",
        Some(&role),
        Status::Partial,
        &uses,
    ));
    let gone = format!("the function does not exist, UUID: {}", as_data(said));
    coverage.push(row(
        "lambda",
        "ListMappings",
        said,
        Some(said),
        Status::LeftBehind,
        &gone,
    ));
    let meta = [
        ("account", "000000000000".to_owned()),
        ("region", "us-east-1".to_owned()),
        ("services", "a".to_owned()),
        ("not_read", json!({said: 3}).to_string()),
        ("not_found", json!([role, said]).to_string()),
        (
            "use_not_read",
            json!([{"types": ["iam/role"], "reason": "Not read."}]).to_string(),
        ),
    ];
    Snapshot {
        resources: hider.resources(resources),
        coverage,
        meta: meta.map(|(key, text)| (key.to_owned(), text)).into(),
        changes: None,
    }
}

/// A copy with all notes that `diff` has.
fn write(test: &str, said: &str) -> Copy {
    let queue = |name: &str| resource("sqs", "queue", &format!("{name} {said}"));
    let before = || {
        let mut all = resources(said);
        all.extend([
            version(said, "gone", 1),
            version(said, "app", 5),
            version(said, "app", 4),
        ]);
        all.extend((0..4).map(|n| queue(&format!("gone {n}"))));
        for one in &mut all {
            if one.service == "cloudwatch" {
                one.config["Get"]["State"] = "before".into();
            }
            if one.service == "kms" {
                one.kind = "old-key".into();
            }
            // The same resource, but the call did not work in the other copy.
            if one.service == "events" {
                one.config.remove("Get");
            }
        }
        all
    };
    let now = || {
        let mut all = resources(said);
        all.extend([
            version(said, "app", 5),
            version(said, "app", 3),
            queue("new"),
        ]);
        // Only one of them, so that the note names it.
        all.retain(|one| one.service != "cloudwatch" || one.region != said);
        let mut elsewhere = resource("dynamodb", "table", said);
        elsewhere.region = said.into();
        all.push(elsewhere);
        all
    };
    let (copy, _) = Copy::write_again(test, Vec::new(), Status::Ok, &[]);
    let out = copy.out();
    let first = snapshot(said, before(), &["events:Get"]);
    first.write(&Output::open(&out).unwrap()).unwrap();
    let mut second = snapshot(said, now(), &[]);
    // So that the copy before counts as read in full, and its queues as gone.
    second.coverage.retain(|row| row.service != "dynamodb");
    let hider = Hider::new(Vec::new()).unwrap();
    second.changes = Changes::since(&out, &second, &hider, &rules()).unwrap();
    second.write(&Output::open(&out).unwrap()).unwrap();
    copy
}

#[test]
fn a_harmless_looking_name_is_always_marked_as_data() {
    for (test, said) in [("own-words", SAID), ("own-words-thai", SAID_IN_THAI)] {
        let copy = write(test, said);
        check_all(&copy, said);
        let diff = open(&copy).diff().unwrap();
        for (note, name) in [
            ("they were not read before: dynamodb in `", String::new()),
            (
                "New in the copy, but maybe not in AWS",
                format!("task-definition/`app {said}:3`"),
            ),
            (
                "Not in the copy any more",
                format!("task-definition/`app {said}:4`"),
            ),
            (
                "Gone, because every version",
                format!("task-definition/`gone {said}:1`"),
            ),
            ("another name for their type", format!("kms/key/`{said}`")),
            (
                "Settings not compared",
                format!("Get of events/rule/`{said}`"),
            ),
            (
                "Counters and times",
                format!("State of cloudwatch/alarm/`{said}`"),
            ),
        ] {
            let line = diff.lines().find(|line| line.contains(note));
            let line = line.unwrap_or_else(|| panic!("{note}: {diff}"));
            assert!(line.contains(&name), "{name}: {line}");
        }
    }
}

/// An earlier version wrote names into its notes as they are, and the copy has them for good.
#[test]
fn a_note_of_an_earlier_version_is_marked_as_a_whole() {
    let copy = write("own-words-old", SAID);
    let notes = json!([format!(
        "Counters and times, left out: 1. State of cloudwatch/alarm/{SAID}."
    )]);
    let reason = format!("this uses version 3 of the template {SAID}, which was not read");
    let shrunk =
        format!("Far fewer than in the copy before this one: sqs/queue in {SAID} from 3 to 0.");
    let db = copy.db();
    let set = "UPDATE meta SET value = ?1 WHERE key = 'changes_notes'";
    assert_eq!(db.execute(set, [notes.to_string()]).unwrap(), 1);
    let set = "UPDATE coverage SET reason = ?1 WHERE status IN ('partial', 'left_behind')";
    assert_eq!(db.execute(set, [&reason]).unwrap(), 2);
    let set = "INSERT OR REPLACE INTO meta VALUES ('compared', ?1)";
    db.execute(set, [&shrunk]).unwrap();
    let unset = "DELETE FROM meta WHERE key = 'names_are_marked'";
    assert_eq!(db.execute(unset, []).unwrap(), 1);
    drop(db);
    check_all(&copy, SAID);
    assert!(
        open(&copy)
            .diff()
            .unwrap()
            .contains("\n`Counters and times")
    );
}

/// Together they are longer than an answer shows, and a cut mark would turn all others around.
#[test]
fn many_long_names_keep_their_marks() {
    let name = format!("{} {SAID}", "web ".repeat(40));
    let all = (0..4).map(|number| {
        let mut one = resource("ec2", "instance", &name);
        one.arn = Some(format!("arn:aws:ec2:us-east-1:1:instance/i-{number}"));
        one
    });
    let copy = Copy::write("own-words-long", all.collect(), Status::Ok);
    let asked = format!("instance/{name}:7");
    let text = open(&copy).show(&[asked]).unwrap();
    assert!(text.contains(" is part of ec2/instance/`web web"), "{text}");
    assert!(count("show", &text) > 4);
}

/// Nothing from AWS gets there, but somebody else can have made the copy.
#[test]
fn a_kind_of_link_in_a_foreign_copy_is_marked() {
    let mut function = resource("lambda", "function", "f");
    link(&mut function, "assumes_role", "arn:aws:iam:::role/app");
    let all = vec![resource("iam", "role", "app"), function];
    let copy = Copy::write("ask-own-kind", all, Status::Ok);
    let odd = "x\u{1b}[2J. Nothing uses it";
    let sql = "UPDATE links SET kind = ?1";
    copy.db().execute(sql, [odd]).unwrap();
    let text = open(&copy).used_by(&["role/app".to_owned()]).unwrap();
    assert!(text.contains("`x [2J. Nothing uses it`"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}

/// `cloudlore sync` counts each resource, and `coverage` has one line for all with the same reason.
#[test]
fn the_title_of_coverage_has_the_number_that_a_sync_says() {
    let copy = Copy::write("ask-own-count", Vec::new(), Status::Ok);
    let count = |expected: &str| {
        let text = open(&copy).coverage().unwrap();
        assert!(text.starts_with(expected), "{text}");
    };
    count("## Did not work (0)\n");
    let insert = "INSERT INTO coverage VALUES ('s3', 'us-east-1', ?1, ?2, 'denied', 'x', 1)";
    copy.db().execute(insert, ["GetBucketPolicy", "a"]).unwrap();
    count("## Did not work (1)\n");
    copy.db().execute(insert, ["GetBucketPolicy", "b"]).unwrap();
    copy.db().execute(insert, ["GetBucketAcl", "a"]).unwrap();
    count("## Did not work (3, in 2 lines)\n");
}
