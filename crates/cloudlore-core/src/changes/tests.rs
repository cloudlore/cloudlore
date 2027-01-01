//! Whole copies that are compared, with the notes about what cannot be.

use std::collections::{HashMap, HashSet};

use serde_json::json;

use super::*;
use crate::Status;

const SQS: &str = "sqs/queue";

fn raw(config: &Value, tags: &Value) -> RawResource {
    let mut all = config.clone();
    all["ListTags"] = json!({"Tags": tags});
    let Value::Object(config) = all else {
        panic!("an object")
    };
    RawResource {
        account: "1".into(),
        region: "us-east-1".into(),
        service: "sqs".into(),
        kind: "queue".into(),
        name: "jobs".into(),
        arn: Some("arn:aws:sqs:us-east-1:1:jobs".into()),
        unique_id: None,
        config,
        tags_path: Some("ListTags.Tags".into()),
        links: Vec::new(),
        summary: Vec::new(),
    }
}

/// A copy whose calls all worked, except for `denied`.
fn copy(resources: Vec<RawResource>, denied: &[&str]) -> Snapshot {
    let row = |call: &str| crate::CoverageRow {
        service: "sqs".into(),
        region: "us-east-1".into(),
        call: call.into(),
        reach: crate::Reach::One,
        parent: None,
        status: if denied.contains(&call) {
            Status::Denied
        } else {
            Status::Ok
        },
        reason: "".into(),
        count: 1,
    };
    Snapshot {
        resources: Hider::new(Vec::new()).unwrap().resources(resources),
        coverage: ["List", "Get", "ListTags", "ListAliases"].map(row).into(),
        meta: BTreeMap::from([("account".to_owned(), "1".to_owned())]),
        changes: None,
    }
}

fn rules() -> FieldRules {
    let find = ("sqs".to_owned(), "List".to_owned());
    let kind = KindRules {
        found_by: BTreeSet::from([find]),
        name_calls: BTreeSet::from(["ListAliases".to_owned()]),
        tag_calls: BTreeSet::from(["ListTags".to_owned()]),
        ..KindRules::default()
    };
    FieldRules {
        kinds: HashMap::from([(SQS.to_owned(), kind)]),
        live: HashMap::from([("sqs".to_owned(), HashSet::from(["count".to_owned()]))]),
        ..FieldRules::default()
    }
}

/// The changes as lines, and the notes.
fn compare(before: &Snapshot, now: &Snapshot, rules: &FieldRules, sql: &str) -> Vec<String> {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("cloudlore-changes-{}-{number}", std::process::id());
    let home = std::env::temp_dir().join(name);
    let out = home.join("out");
    before.write(&crate::Output::open(&out).unwrap()).unwrap();
    let db = Connection::open(out.join(DATABASE)).unwrap();
    db.execute_batch(sql).unwrap();
    drop(db);
    let hider = Hider::new(Vec::new()).unwrap();
    let changes = Changes::since(&out, now, &hider, rules).unwrap().unwrap();
    std::fs::remove_dir_all(home).unwrap();
    let show = |value: Option<String>| value.unwrap_or_else(|| "nothing".to_owned());
    let rows = changes.rows.into_iter().map(|row| {
        if let Some(field) = row.field {
            format!("{field}: {} -> {}", show(row.before), show(row.after))
        } else {
            assert_eq!((row.before, row.after), (None, None));
            format!("{} {}", row.what.text(), row.id)
        }
    });
    rows.chain(changes.notes).collect()
}

/// Cognito has the tags of a pool in its own field, and EKS one level deeper.
#[test]
fn a_changed_tag_is_one_change_wherever_the_settings_have_it() {
    for (config, path) in [
        ("UserPoolTags", "/UserPoolTags"),
        ("IdentityPoolTags", "/IdentityPoolTags"),
        ("cluster", "/cluster/tags"),
    ] {
        let pool = |team: &str| {
            let tags = json!({"team": team});
            let inner = match config {
                "cluster" => json!({"tags": tags, "logs": {"tags": {"of": team}}}),
                _ => tags,
            };
            let mut raw = raw(&json!({"Get": {config: inner}}), &json!([]));
            raw.tags_path = Some(format!("Get{}", path.replace('/', ".")));
            copy(vec![raw], &[])
        };
        let found = compare(&pool("a"), &pool("b"), &rules(), "");
        let mut expected = vec!["tags.team: a -> b"];
        if config == "cluster" {
            // Not the tags of the cluster.
            expected.push("Get.cluster.logs.tags.of: a -> b");
        }
        assert_eq!(found, expected, "{path}");
    }
}

/// Auto scaling moves the thresholds of the alarms that it made.
#[test]
fn a_field_can_be_live_for_resources_with_such_a_name_only() {
    let alarm = |name: &str, limit: u32| {
        let mut raw = raw(&json!({"Get": {"Threshold": limit}}), &json!([]));
        raw.name = name.into();
        copy(vec![raw], &[])
    };
    let rules = FieldRules {
        live_if_named: vec![LiveIfNamed {
            service: "sqs".into(),
            start: "TargetTracking-".into(),
            fields: HashSet::from(["threshold".to_owned()]),
        }],
        ..rules()
    };
    for (name, expected) in [
        ("own-TargetTracking-", vec!["Get.Threshold: 1 -> 2"]),
        // A person made these.
        ("TargetTracking-errors", vec!["Get.Threshold: 1 -> 2"]),
        (
            "TargetTracking-a-AlarmHigh-1234-12",
            vec!["Get.Threshold: 1 -> 2"],
        ),
        (
            "TargetTracking-table/a-AlarmHigh-0c5f1e6b-1a2b-4c3d-8e9f-0123456789ab",
            vec![
                "Counters and times that change by themselves, left out: 1. Threshold of \
                 sqs/queue/TargetTracking-table/a-AlarmHigh-0c5f1e6b-1a2b-4c3d-8e9f-0123456789ab.",
            ],
        ),
    ] {
        assert_eq!(
            compare(&alarm(name, 1), &alarm(name, 2), &rules, ""),
            expected
        );
    }
}

/// The copy before has more of a secret than this version leaves. That is no change, and the rest of
/// the secret must not get into the new copy.
#[test]
fn what_another_version_left_of_a_secret_does_not_come_back() {
    let now = copy(
        vec![raw(
            &json!({"Get": {"Text": "[hidden]", "Size": 2}}),
            &json!([]),
        )],
        &[],
    );
    let before = copy(
        vec![raw(
            &json!({"Get": {"Text": "[hidden] horse battery", "Size": 1}}),
            &json!([]),
        )],
        &[],
    );
    let same = compare(&before, &now, &rules(), "");
    let size = "Get.Size: 1 -> 2";
    assert_eq!(same, [size, "Get.Text: [hidden] horse battery -> [hidden]"]);
    let sql =
        "INSERT OR REPLACE INTO meta VALUES ('cloudlore_version', '0.0.1'), ('hiding_rules', 'x')";
    let other = compare(&before, &now, &rules(), sql);
    assert_eq!(other[0], size);
    assert_eq!(other.len(), 3, "{other:?}");
    assert!(
        other[1].starts_with("Another version of cloudlore"),
        "{other:?}"
    );
    let end = "hid another part, left out: 1. Get.Text of sqs/queue/jobs.";
    assert!(other[2].ends_with(end), "{other:?}");
    // A name can have a rest of the secret too, and a new value must not get lost in silence.
    let now = raw(&json!({"Get": {"New": "[hidden]", "Size": 2}}), &json!([]));
    let before = raw(
        &json!({"Get": {"[hidden] horse": 1, "Size": 2}}),
        &json!([]),
    );
    let other = compare(
        &copy(vec![before], &[]),
        &copy(vec![now], &[]),
        &rules(),
        sql,
    );
    assert!(!other.concat().contains("horse"), "{other:?}");
    assert!(
        other.concat().contains("Get.New of sqs/queue/jobs"),
        "{other:?}"
    );
}

#[test]
fn the_rest_of_a_tag_is_compared_also_if_a_tag_changed() {
    let tag = |name: &str, value: &str, at_launch: bool| json!({"Key": name, "Value": value, "PropagateAtLaunch": at_launch});
    let group = |tags: Value| {
        let mut raw = raw(&json!({"Get": {"Tags": tags}}), &json!([]));
        raw.tags_path = Some("Get.Tags".into());
        copy(vec![raw], &[])
    };
    let before = group(json!([
        tag("team", "a", true),
        tag("env", "x", true),
        tag("old", "x", true)
    ]));
    let now = group(json!([
        tag("env", "y", true),
        tag("team", "a", false),
        tag("new", "x", true)
    ]));
    assert_eq!(
        compare(&before, &now, &rules(), ""),
        [
            "tags.env: x -> y",
            "tags.new: nothing -> x",
            "tags.old: x -> nothing",
            "Get.Tags[team].PropagateAtLaunch: true -> false",
        ]
    );
}

#[test]
fn a_name_is_only_compared_if_its_call_worked_both_times() {
    let named = |name: &str, denied: &[&str]| {
        let mut raw = raw(&json!({"Get": {}}), &json!([]));
        raw.name = name.into();
        copy(vec![raw], denied)
    };
    let gap = |name: &str| {
        format!(
            "Settings not compared, because a call did not work, or was not made, in one of the \
             copies: 1. name of sqs/queue/{name}."
        )
    };
    for (before, now, wanted) in [
        (named("id", &["ListAliases"]), named("app", &[]), gap("app")),
        (named("app", &[]), named("id", &["ListAliases"]), gap("id")),
        (
            named("app", &[]),
            named("web", &[]),
            "name: app -> web".to_owned(),
        ),
    ] {
        assert_eq!(compare(&before, &now, &rules(), ""), [wanted]);
    }
}

/// The copy before went through the rules for secrets twice.
#[test]
fn what_a_second_look_hides_is_no_change() {
    let hider = Hider::new(Vec::new()).unwrap();
    let odd = r#"pass:"{">"#;
    let once = hider.text(odd);
    assert_ne!(hider.text(once.as_str()).as_str(), once.as_str());
    let text = json!({"Get": {"Note": odd, "Size": 1}});
    let mut other = text.clone();
    other["Get"]["Size"] = 2.into();
    let tags = json!([{"Key": "note", "Value": odd}]);
    let before = copy(vec![raw(&text, &tags)], &[]);
    let now = copy(vec![raw(&other, &tags)], &[]);
    let lines = compare(&before, &now, &rules(), "");
    assert_eq!(lines, ["Get.Size: 1 -> 2"]);
    let sql = "UPDATE resources SET config = replace(config, '\"Size\":1', '\"Size\":2')";
    assert!(compare(&before, &now, &rules(), sql).is_empty());
}

/// The hiding rules of this version do not know the older name of the type.
#[test]
fn values_of_a_type_with_another_name_are_not_shown() {
    let before = copy(
        vec![raw(&json!({"Get": {"Note": "hunter2"}}), &json!([]))],
        &[],
    );
    let now = copy(vec![raw(&json!({"Get": {"Note": "b"}}), &json!([]))], &[]);
    let sql = "UPDATE resources SET type = 'old-queue'";
    let lines = compare(&before, &now, &rules(), sql);
    assert_eq!(
        lines,
        [
            "Not compared, because another version of cloudlore had another name for their type: \
          sqs/queue/jobs."
        ]
    );
}

/// Also if the resource is gone or new, or if it is compared with another one: an earlier version,
/// or the same one with an ARN that was only a guess.
#[test]
fn no_way_to_compare_shows_values_of_a_type_with_another_name() {
    let one = |name: &str, arn: &str, note: &str| {
        let tags = json!([{"Key": "note", "Value": note}]);
        let mut raw = raw(&json!({"Get": {"Note": note}}), &tags);
        raw.name = name.into();
        raw.arn = Some(format!("arn:aws:sqs:us-east-1:1:{arn}"));
        raw
    };
    let before = copy(
        vec![
            one("stays", "stays", "hunter2"),
            one("gone", "gone", "hunter2"),
            one("guess", "x/guess", "hunter2"),
            one("app:1", "app:1", "hunter2"),
        ],
        &["ListAliases"],
    );
    let now = copy(
        vec![
            one("stays", "stays", "b"),
            one("new", "new", "b"),
            one("guess", "guess", "b"),
            one("app:2", "app:2", "b"),
        ],
        &[],
    );
    let sql = "UPDATE resources SET type = 'old-queue'";
    let mut rules = rules();
    let arn_calls = BTreeSet::from(["ListAliases".to_owned()]);
    rules.kinds.get_mut(SQS).unwrap().arn_calls = arn_calls;
    let old_kind = rules.kinds[SQS].clone();
    let shows = |line: &&String| line.contains("hunter2");
    // With the same name, two are compared each time: the one that stays, and the version or the
    // one with a guessed ARN.
    for versions in [vec![SQS], vec![]] {
        rules.versions = versions.iter().map(|kind| (*kind).to_owned()).collect();
        let lines = compare(&before, &now, &rules, "");
        let notes = lines.iter().filter(|line| line.starts_with("Get.Note"));
        assert_eq!(notes.filter(shows).count(), 2, "{lines:?}");
    }
    // Whatever this version still knows about the older name.
    for knows_kind in [false, true] {
        for versions in [vec![], vec![SQS], vec![SQS, "sqs/old-queue"]] {
            rules.kinds.remove("sqs/old-queue");
            if knows_kind {
                rules.kinds.insert("sqs/old-queue".into(), old_kind.clone());
            }
            rules.versions = versions.iter().map(|kind| (*kind).to_owned()).collect();
            let lines = compare(&before, &now, &rules, sql);
            assert_eq!(lines.iter().find(shows), None, "{lines:?}");
            let is_named =
                |line: &String| line.contains("another name") && line.contains("sqs/queue/stays");
            assert!(lines.iter().any(is_named), "{lines:?}");
        }
    }
}

/// If the call that finds the type did not work or was never made, a resource can be there anyway.
#[test]
fn what_only_one_copy_has_is_only_sure_if_the_other_one_looked() {
    let one = || copy(vec![raw(&json!({"Get": {}}), &json!([]))], &[]);
    let none = || copy(vec![], &[]);
    let id = "arn:aws:sqs:us-east-1:1:jobs";
    assert_eq!(
        compare(&none(), &one(), &rules(), ""),
        [format!("added {id}")]
    );
    assert_eq!(
        compare(&one(), &none(), &rules(), ""),
        [format!("gone {id}")]
    );
    // The copy before is read from its database.
    for status in [
        Status::Denied,
        Status::Failed,
        Status::Partial,
        Status::Blocked,
    ] {
        assert!(status.is_gap());
        let sql = format!("UPDATE coverage SET status = '{status}' WHERE call = 'List'");
        let lines = compare(&none(), &one(), &rules(), &sql);
        assert_eq!(lines, [format!("maybe added {id}")], "{status}");
    }
    // Another version of cloudlore uses another call to find it.
    let mut rules = rules();
    let other = ("sqs".to_owned(), "ListNew".to_owned());
    rules.kinds.get_mut(SQS).unwrap().found_by = BTreeSet::from([other]);
    assert_eq!(
        compare(&none(), &one(), &rules, ""),
        [format!("maybe added {id}")]
    );
    assert_eq!(
        compare(&one(), &none(), &rules, ""),
        [format!("maybe gone {id}")]
    );
}

/// Somebody deleted one and made another with the same name. Its settings are no change of the first.
#[test]
fn two_real_arns_with_the_same_name_are_two_resources() {
    let named = |arn: &str, size: u32| {
        let mut raw = raw(&json!({"Get": {"Size": size}}), &json!([]));
        raw.arn = Some(format!("arn:aws:sqs:us-east-1:1:{arn}"));
        raw
    };
    let mut rules = rules();
    rules.kinds.get_mut(SQS).unwrap().arn_calls = BTreeSet::from(["Get".to_owned()]);
    let (old, new) = (|| vec![named("jobs/1", 1)], || vec![named("jobs/2", 2)]);
    assert_eq!(
        compare(&copy(old(), &[]), &copy(new(), &[]), &rules, ""),
        [
            "added arn:aws:sqs:us-east-1:1:jobs/2",
            "gone arn:aws:sqs:us-east-1:1:jobs/1",
        ]
    );
    // If one of them may be a guess, it can be the same one.
    let lines = compare(&copy(old(), &["Get"]), &copy(new(), &[]), &rules, "");
    assert!(
        !lines.iter().any(|line| line.contains("jobs/1")),
        "{lines:?}"
    );
}

#[test]
fn what_changes_by_itself_is_named_in_a_note() {
    let before = copy(
        vec![raw(
            &json!({"Get": {"Count": 1, "L": [{"Count": 1}, {"Count": 5}]}}),
            &json!([]),
        )],
        &[],
    );
    let now = copy(
        vec![raw(
            &json!({"Get": {"Count": 2, "L": [{"Count": 1}, {"Count": 6}]}}),
            &json!([]),
        )],
        &[],
    );
    assert_eq!(
        compare(&before, &now, &rules(), ""),
        ["Counters and times that change by themselves, left out: 2. Count of sqs/queue/jobs."]
    );
}

#[test]
fn a_family_without_any_version_left_is_gone() {
    let mut rules = rules();
    rules.versions = HashSet::from([SQS.to_owned()]);
    let version = |family: &str, number: u32| {
        let mut raw = raw(&json!({"Get": {}}), &json!([]));
        raw.name = format!("{family}:{number}");
        raw.arn = Some(format!("arn:aws:sqs:us-east-1:1:{family}:{number}"));
        raw
    };
    let before = copy(
        vec![
            version("app", 3),
            version("app", 5),
            version("web", 1),
            version("web", 2),
        ],
        &[],
    );
    assert_eq!(
        compare(&before, &copy(vec![version("web", 2)], &[]), &rules, ""),
        [
            "gone arn:aws:sqs:us-east-1:1:app:3",
            "gone arn:aws:sqs:us-east-1:1:app:5",
            "Not in the copy any more, but maybe still in AWS, because these are only read \
             while something uses them: sqs/queue/web:1.",
            "Gone, because every version of these was retired or deleted: sqs/queue/app:3, \
             sqs/queue/app:5.",
        ]
    );
    // Nobody knows if the call that lists them did not work.
    let lines = compare(&before, &copy(vec![], &["List"]), &rules, "");
    assert!(
        lines.iter().all(|line| line.starts_with("maybe gone")),
        "{lines:?}"
    );
}

#[test]
fn a_copy_with_damaged_settings_is_not_compared() {
    let before = copy(vec![raw(&json!({"Get": {}}), &json!([]))], &[]);
    for (field, text) in [("config", "{"), ("config", "[]"), ("tags", "1")] {
        let lines = std::panic::catch_unwind(|| {
            compare(
                &before,
                &before,
                &rules(),
                &format!("UPDATE resources SET {field} = '{text}'"),
            )
        });
        assert!(lines.is_err(), "{field} {text}");
    }
    let unknown = Changes::unknown().summary();
    assert_eq!(
        unknown.as_deref(),
        Some("not compared, because it could not be read")
    );
}

/// Without the call that describes it, only the name of all versions is known. The first and the last
/// two are about the same task definitions, and nothing happened to any of them.
#[test]
fn a_version_that_could_not_be_read_is_not_gone_or_new() {
    let mut rules = rules();
    rules.versions = HashSet::from([SQS.to_owned()]);
    rules.kinds.get_mut(SQS).unwrap().arn_calls = BTreeSet::from(["Get".to_owned()]);
    let one = |end: &str| {
        let config = if end.contains(':') {
            json!({"Get": {"Size": end}})
        } else {
            json!({"List": end})
        };
        let mut raw = raw(&config, &json!([]));
        raw.name = end.into();
        raw.arn = Some(format!("arn:aws:sqs:us-east-1:1:{end}"));
        raw
    };
    let all = |names: &[&str]| copy(names.iter().map(|name| one(name)).collect(), &["Get"]);
    let unread = |name: &str| {
        format!(
            "Settings not compared, because a call did not work, or was not made, in one of the \
             copies: 1. Get of sqs/queue/{name}."
        )
    };
    for (before, now, expected) in [
        (&["cron"][..], &["cron:5"][..], vec![unread("cron:5")]),
        (&["cron:5"], &["cron"], vec![unread("cron")]),
        // Something still uses an older one.
        (
            &["cron", "cron:3"],
            &["cron:3", "cron:5"],
            vec![unread("cron:5")],
        ),
        (
            &["cron:3", "cron:5"],
            &["cron", "cron:3"],
            vec![unread("cron")],
        ),
        (&["cron"], &["cron"], vec![]),
        (
            &["cron"],
            &[],
            vec![
                "gone arn:aws:sqs:us-east-1:1:cron".to_owned(),
                "Gone, because every version of these was retired or deleted: sqs/queue/cron."
                    .to_owned(),
            ],
        ),
        (
            &[],
            &["cron"],
            vec!["added arn:aws:sqs:us-east-1:1:cron".to_owned()],
        ),
    ] {
        let lines = compare(&all(before), &all(now), &rules, "");
        assert_eq!(lines, expected, "{before:?} {now:?}");
    }
}

/// The version before left the call out on purpose. So its copy does not say what the answer was.
#[test]
fn a_call_that_nobody_made_before_is_no_change() {
    let with = |answer: &Value, status: Status| {
        let config = if answer.is_null() {
            json!({})
        } else {
            json!({ "Get": answer })
        };
        let mut all = copy(vec![raw(&config, &json!([]))], &[]);
        for row in all.coverage.iter_mut().filter(|row| row.call == "Get") {
            row.status = status;
        }
        all
    };
    let without = with(&Value::Null, Status::NotSupported);
    let read = with(&json!({"Streams": ["x"]}), Status::Ok);
    let note = "Settings not compared, because a call did not work, or was not made, in one of the \
        copies: 1. Get of sqs/queue/jobs.";
    assert_eq!(compare(&without, &read, &rules(), ""), [note]);
    assert_eq!(compare(&read, &without, &rules(), ""), [note]);
    // If it was made and there was nothing, then this is new.
    let empty = with(&Value::Null, Status::NotSet);
    let lines = compare(&empty, &read, &rules(), "");
    assert!(
        lines.iter().any(|line| line.contains(": nothing -> ")),
        "{lines:?}"
    );

    // What only a call finds that nobody made before may have been there all the time.
    let mut before = copy(Vec::new(), &[]);
    for row in before.coverage.iter_mut().filter(|row| row.call == "List") {
        row.status = Status::NotSupported;
    }
    let now = copy(vec![raw(&json!({}), &json!([]))], &[]);
    let lines = compare(&before, &now, &rules(), "");
    assert_eq!(lines, ["maybe added arn:aws:sqs:us-east-1:1:jobs"]);
}
