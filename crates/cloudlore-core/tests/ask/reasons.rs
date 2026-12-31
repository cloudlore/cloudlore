//! What cloudlore did not look at, or cannot know.

use cloudlore_core::Status;
use serde_json::json;

use crate::common::{Copy, resource};
use crate::helpers::{FUNCTION_VERSIONS, hides_use, open, show, sql, used_by};

#[test]
fn each_answer_gives_the_reasons_that_fit_the_type() {
    let all = vec![
        resource("iam", "role", "r"),
        resource("kms", "key", "k"),
        resource("sqs", "queue", "q"),
    ];
    let meta = hides_use();
    let copy = Copy::write_with("ask-hides", all, Status::Ok, &[("use_not_read", &meta)]);
    let line = format!("\nNot read: {FUNCTION_VERSIONS}\n");
    for text in [
        used_by(&copy, "role/r"),
        show(&copy, "role/r"),
        open(&copy).unused(Some("role")).unwrap(),
    ] {
        assert!(format!("\n{text}").contains(&line), "{text}");
        assert!(!text.contains("Snapshots"), "{text}");
    }
    let doubt = "Used by: nothing found, but not all use of this type is read, see below\n";
    for text in [used_by(&copy, "role/r"), show(&copy, "role/r")] {
        assert!(text.contains(doubt), "{text}");
    }
    // Nothing hides the use of a queue.
    for text in [
        used_by(&copy, "queue/q"),
        show(&copy, "queue/q"),
        open(&copy).unused(Some("queue")).unwrap(),
    ] {
        assert!(!text.contains("Not read"), "{text}");
    }
    assert!(used_by(&copy, "queue/q").contains("Used by: nothing found\n"));
    // Each reason once, with the types that it is about.
    let both = ["role/r", "queue/q", "key/k"].map(str::to_owned);
    let text = open(&copy).used_by(&both).unwrap();
    assert!(
        text.contains(&format!("\nNot read, for iam/role: {FUNCTION_VERSIONS}\n")),
        "{text}"
    );
    assert!(
        text.contains("\nNot read, for kms/key: Snapshots are not read.\n"),
        "{text}"
    );
    let view = "SELECT name, not_read FROM unused ORDER BY name";
    let view = sql(&copy, view).unwrap();
    assert!(
        view.contains("\nk | `Snapshots are not read.`\nq | null\nr | "),
        "{view}"
    );
    assert!(view.contains("Published versions"), "{view}");
}

/// The plans have more than fifty reasons for a role. Nobody wants to pay for all of them each time.
#[test]
fn many_reasons_are_counted_and_not_all_shown() {
    let reason = |n: usize| format!("Not collected yet. Thing {n:03} {}.", "x".repeat(100));
    let mut reasons: Vec<_> = (0..50)
        .map(|n| json!({ "types": ["iam/role"], "reason": reason(n) }))
        .collect();
    // What is left out of something that is in the copy says more than what nobody read at all.
    reasons.push(json!({ "types": ["iam/role", "kms/key"], "reason": FUNCTION_VERSIONS }));
    let meta = json!(reasons).to_string();
    let all = vec![resource("iam", "role", "r"), resource("kms", "key", "k")];
    let copy = Copy::write_with(
        "ask-many-reasons",
        all,
        Status::Ok,
        &[("use_not_read", &meta)],
    );
    let text = used_by(&copy, "role/r");
    let (versions, _) = FUNCTION_VERSIONS.split_once(". ").unwrap();
    assert!(
        text.contains(&format!(
            "\nNot read: {versions}. ...\nNot read: {}\n",
            reason(0).strip_prefix("Not collected yet. ").unwrap()
        )),
        "{text}"
    );
    let more = " more reasons for iam/role: `cloudlore sql \"SELECT reason FROM use_not_read WHERE type \
            IN ('iam/role', '*')\"`\n";
    assert!(text.contains(more), "{text}");
    assert!(text.len() < 2000, "{text}");
    let text = open(&copy).unused(None).unwrap();
    // This one also has to return what is cut above, which is about both types.
    let both = "47 more reasons for iam/role: `cloudlore sql \"SELECT reason, group_concat(type, \
                ', ') AS types FROM use_not_read WHERE type IN ('iam/role', 'kms/key', '*') ";
    assert!(text.contains(both), "{text}");
    assert!(text.len() < 2500, "{text}");
    let index = copy.read("aws/000000000000/us-east-1/iam/index.md");
    assert!(index.contains(more) && index.len() < 2000, "{index}");
    let text = sql(&copy, "SELECT name, not_read FROM unused ORDER BY name").unwrap();
    assert!(
        text.contains("\nr | `51 reasons, see the table use_not_read`\n"),
        "{text}"
    );
    let text = sql(&copy, "SELECT type, reason FROM use_not_read").unwrap();
    assert!(text.contains("\n52 rows\n"), "{text}");
}

/// The form that copies had before, and one that nobody can read.
#[test]
fn a_reason_without_types_is_about_all_of_them() {
    for (number, (meta, expected)) in [
        (
            r#"["Versions are not read."]"#,
            "Not read: Versions are not read.\n",
        ),
        (
            "{broken",
            "Not read: This copy says that some use was not read",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let all = vec![resource("sqs", "queue", "q")];
        let copy = Copy::write_with(
            &format!("ask-hides-old-{number}"),
            all,
            Status::Ok,
            &[("use_not_read", meta)],
        );
        for text in [
            used_by(&copy, "q"),
            show(&copy, "q"),
            open(&copy).unused(None).unwrap(),
        ] {
            assert!(text.contains(expected), "{text}");
        }
        let view = sql(&copy, "SELECT name FROM unused WHERE not_read IS NULL").unwrap();
        assert!(view.contains("\n0 rows"), "{view}");
        assert!(view.contains("Not all use is read for any type."), "{view}");
    }
}

#[test]
fn nothing_found_never_stands_alone_in_a_copy_with_gaps() {
    let all = || vec![resource("sqs", "queue", "q")];
    let gaps = Copy::write("ask-alone-gaps", all(), Status::Denied);
    let left_out = [("services_not_read", r#"["iam"]"#)];
    let only = Copy::write_with("ask-alone-only", all(), Status::Ok, &left_out);
    for (copy, why) in [
        (&gaps, "this copy is INCOMPLETE"),
        (&only, "some services were not read"),
    ] {
        for text in [used_by(copy, "q"), show(copy, "q")] {
            let line = format!("Used by: nothing found, but {why}, see below\n");
            assert!(text.contains(&line), "{text}");
        }
        let text = open(copy).unused(None).unwrap();
        let first = text.lines().next().unwrap();
        assert!(first.to_lowercase().contains(&why.to_lowercase()), "{text}");
        assert!(first.starts_with("Do not call these unused"), "{text}");
        let view = sql(copy, "SELECT not_read FROM unused").unwrap();
        assert!(!view.contains("\nnull\n"), "{view}");
    }
}

/// `iam:ListPolicies` failed, for example.
#[test]
fn no_policy_never_stands_alone_if_policies_are_missing() {
    let all = vec![resource("sqs", "queue", "q"), resource("iam", "role", "r")];
    let copy = Copy::write("ask-no-policy", all, Status::Ok);
    let row = "INSERT INTO coverage VALUES ('iam', 'global', 'Get', NULL, 'partial', '', 0)";
    copy.db().execute(row, []).unwrap();
    let text = used_by(&copy, "q");
    assert!(
        text.contains("No policy that was read allows access to it, but some were not.\n"),
        "{text}"
    );
}

/// An earlier version wrote the reasons, but had no table for them.
#[test]
fn the_way_to_more_reasons_works_in_an_older_copy() {
    let reasons: Vec<_> = (0..20)
        .map(|n| json!({ "types": ["iam/role"], "reason": format!("{n} {}", "x".repeat(100)) }))
        .collect();
    let meta = json!(reasons).to_string();
    let all = vec![resource("iam", "role", "r")];
    let copy = Copy::write_with("ask-older", all, Status::Ok, &[("use_not_read", &meta)]);
    for is_old in [false, true] {
        if is_old {
            let drop = "DROP VIEW unused; DROP TABLE use_not_read;";
            copy.db().execute_batch(drop).unwrap();
        }
        let text = used_by(&copy, "role/r");
        let more = text.lines().find(|line| line.starts_with("And "));
        let query = more.unwrap().split('"').nth(1).unwrap();
        let text = sql(&copy, query).unwrap();
        assert!(text.contains("19 x") && text.contains("20 rows"), "{text}");
    }
}

/// Reasons about something in the copy say more than those about a service that is not there.
#[test]
fn reasons_about_what_is_here_come_first_and_all_limits_of_it_show() {
    let one = |service: &str, is_limit: bool, n: usize| {
        json!({ "service": service, "is_limit": is_limit, "types": ["iam/role"],
            "reason": format!("{service} {is_limit} {n} {}", "x".repeat(150)) })
    };
    let mut all: Vec<_> = (0..4).map(|n| one("absent", true, n)).collect();
    all.extend((0..4).map(|n| one("lambda", true, n)));
    all.push(one("eks", true, 0));
    all.extend((0..100).map(|n| one("lambda", false, n)));
    let table = |all: &[serde_json::Value]| json!(all).to_string();
    let here = || {
        vec![
            resource("iam", "role", "r"),
            resource("lambda", "function", "f"),
            resource("eks", "cluster", "c"),
        ]
    };
    let meta = table(&all);
    let copy = Copy::write_with("ask-weight", here(), Status::Ok, &[("use_not_read", &meta)]);
    for text in [
        used_by(&copy, "role/r"),
        show(&copy, "role/r"),
        open(&copy).unused(Some("role")).unwrap(),
        copy.read("aws/000000000000/us-east-1/iam/index.md"),
    ] {
        for expected in ["lambda true 0", "lambda true 3", "eks true 0"] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("absent"), "{text}");
        assert!(!text.contains("lambda false"), "{text}");
        assert!(
            text.contains("And 104 more reasons for iam/role: "),
            "{text}"
        );
    }
    let text = used_by(&copy, "role/r");
    let more = text.lines().find(|line| line.starts_with("And ")).unwrap();
    let query = more.split('"').nth(1).unwrap();
    assert_eq!(
        query,
        "SELECT reason FROM use_not_read WHERE type IN ('iam/role', '*')"
    );
    assert!(sql(&copy, query).unwrap().contains("\n109 rows"));
}

/// What the account has and the copy lacks is the likeliest use of all. After that, some things are
/// far more common than others.
#[test]
fn the_likeliest_reasons_come_first() {
    let one = |more: serde_json::Value, text: &str| {
        let mut one = json!({ "service": "ec2", "is_limit": false, "types": ["kms/key"],
            "reason": format!("Not collected yet. {text} are not shown. {}", "They can. ".repeat(20)) });
        let more = more.as_object().unwrap().clone();
        one.as_object_mut().unwrap().extend(more);
        one
    };
    let mut all: Vec<_> = (0..9)
        .map(|n| one(json!({}), &format!("Things {n}")))
        .collect();
    all.push(one(json!({ "is_limit": true }), "Versions"));
    all.push(one(json!({ "often": true }), "Proxies"));
    all.push(one(json!({ "about": ["ec2/snapshot"] }), "Snapshots"));
    // One that cannot be, because the copy says that there are none.
    all.push(one(
        json!({ "is_limit": true, "about": ["sfn/machine"] }),
        "Machines",
    ));
    let here = || vec![resource("kms", "key", "k"), resource("ec2", "vpc", "v")];
    let text = json!(all).to_string();
    let types = r#"{"sfn/machine": ["ListMachines"], "kms/key": ["ListKeys"]}"#;
    let found_by = r#"{"sfn/machine": ["sfn:ListMachines"], "kms/key": ["kms:ListKeys"]}"#;
    let meta = [
        ("use_not_read", text.as_str()),
        ("not_read", r#"{"ec2/snapshot": 40}"#),
        ("types_read", types),
        ("found_by", found_by),
    ];
    let copy = Copy::write_with("ask-likeliest", here(), Status::Ok, &meta);
    let lines = |text: &str| -> Vec<String> {
        let lines = text.lines().map(|line| line.replace(", for kms/key", ""));
        lines
            .filter(|line| line.starts_with("Not read: "))
            .collect()
    };
    let expected = ["Snapshots", "Versions", "Proxies"];
    let expected = expected.map(|what| format!("Not read: {what} are not shown. ..."));
    let text = used_by(&copy, "key/k");
    assert_eq!(lines(&text)[..3], expected, "{text}");
    assert!(!text.contains("Machines"), "{text}");
    let index = copy.read("aws/000000000000/us-east-1/kms/index.md");
    assert_eq!(lines(&index)[..3], expected, "{index}");
    let table = sql(&copy, "SELECT reason FROM use_not_read").unwrap();
    assert!(table.contains("\n12 rows"), "{table}");
    // Unless the list of them failed. Then there may be some.
    let row = "INSERT INTO coverage VALUES
        ('sfn', 'us-east-1', 'ListMachines', NULL, 'denied', 'AccessDenied', 0)";
    copy.db().execute(row, []).unwrap();
    let text = used_by(&copy, "key/k");
    assert!(text.contains("Not read: Machines are not shown."), "{text}");
}

/// The copy has none, and the call that lists them worked. But AWS names one, so there are some.
#[test]
fn a_reason_stays_if_aws_lists_what_it_is_about() {
    let reason = json!([{ "service": "eks", "is_limit": false, "types": ["kms/key"],
        "about": ["eks/cluster"], "reason": "What runs inside a cluster is not read." }]);
    let reason = reason.to_string();
    let types = r#"{"eks/cluster": ["ListClusters"], "kms/key": ["ListKeys"]}"#;
    let found_by = r#"{"eks/cluster": ["eks:ListClusters"], "kms/key": ["kms:ListKeys"]}"#;
    let arn = r#"["arn:aws:eks:us-east-1:000000000000:cluster/shop"]"#;
    for (name, listed, is_shown) in [
        ("ask-listed-none", None, false),
        (
            "ask-listed-type",
            Some(("not_found_types", r#"{"eks/cluster": 1}"#)),
            true,
        ),
        // An earlier version only wrote the ARNs.
        ("ask-listed-arn", Some(("not_found", arn)), true),
    ] {
        let mut meta = vec![
            ("use_not_read", reason.as_str()),
            ("types_read", types),
            ("found_by", found_by),
        ];
        meta.extend(listed);
        let copy = Copy::write_with(name, vec![resource("kms", "key", "k")], Status::Ok, &meta);
        let index = copy.read("aws/000000000000/us-east-1/kms/index.md");
        for text in [used_by(&copy, "key/k"), index] {
            assert_eq!(
                text.contains("What runs inside a cluster"),
                is_shown,
                "{text}"
            );
        }
    }
}

/// Agents pay for each word of every answer. The start says what was not read, and the query the rest.
#[test]
fn long_lists_only_show_the_start_of_each_reason() {
    let one = |n: usize| {
        let more = "It can have a role. ".repeat(8);
        json!({ "service": "iam", "is_limit": true, "types": ["iam/role"],
            "reason": format!("Thing {n} is not read, e.g. version 1.2. {}", more.trim_end()) })
    };
    let answer = |name: &str, all: &[serde_json::Value]| {
        let meta = [("use_not_read", json!(all).to_string())];
        let meta = [(meta[0].0, meta[0].1.as_str())];
        let copy = Copy::write_with(name, vec![resource("iam", "role", "r")], Status::Ok, &meta);
        let text = used_by(&copy, "role/r");
        let query = text.lines().find(|line| line.contains("`cloudlore sql"));
        let full = query.map(|line| sql(&copy, line.split('"').nth(1).unwrap()).unwrap());
        (text, full)
    };
    let many: Vec<_> = (0..5).map(one).collect();
    let (text, full) = answer("ask-long-reasons", &many);
    for n in 0..5 {
        let line = format!("\nNot read: Thing {n} is not read, e.g. version 1.2. ...\n");
        assert!(text.contains(&line), "{text}");
    }
    assert!(!text.contains("It can have"), "{text}");
    assert!(text.contains("\nIn full: `cloudlore sql "), "{text}");
    let full = full.unwrap();
    assert_eq!(
        full.matches("It can have a role. It can").count(),
        20,
        "{full}"
    );
    // The query also has the reasons that were cut and are about another type than the rest.
    let mut mixed = vec![one(0)];
    let more = |n| json!({ "types": ["iam/role"], "reason": format!("{n} {}", "x".repeat(300)) });
    mixed[0]["types"] = json!(["kms/key"]);
    mixed.extend((0..5).map(more));
    let meta = json!(mixed).to_string();
    let here = vec![resource("iam", "role", "r"), resource("kms", "key", "k")];
    let copy = Copy::write_with("ask-mixed", here, Status::Ok, &[("use_not_read", &meta)]);
    let text = open(&copy).unused(None).unwrap();
    assert!(
        text.contains("Thing 0 is not read, e.g. version 1.2. ...\n"),
        "{text}"
    );
    let query = text.lines().find(|line| line.starts_with("And ")).unwrap();
    let full = sql(&copy, query.split('"').nth(1).unwrap()).unwrap();
    assert!(full.contains("It can have a role."), "{query}\n{full}");
    // A short list is shown whole.
    let (text, full) = answer("ask-short-reasons", &many[..1]);
    assert!(
        text.contains("It can have a role.\n") && full.is_none(),
        "{text}"
    );
}

/// One row for each type would be cut after 200.
#[test]
fn the_query_for_more_reasons_returns_all_of_them() {
    let types = ["iam/role", "iam/user", "sqs/queue", "kms/key", "sns/topic"];
    let all: Vec<_> = (0..150)
        .map(|n| json!({ "types": types, "reason": format!("{n} {}", "x".repeat(90)) }))
        .collect();
    let meta = json!(all).to_string();
    let here = types.map(|kind| {
        let (service, kind) = kind.split_once('/').unwrap();
        resource(service, kind, "x")
    });
    let copy = Copy::write_with(
        "ask-all-rows",
        here.into(),
        Status::Ok,
        &[("use_not_read", &meta)],
    );
    let two = ["queue/x".to_owned(), "topic/x".to_owned()];
    for text in [
        open(&copy).unused(None).unwrap(),
        open(&copy).used_by(&two).unwrap(),
    ] {
        let more = text.lines().find(|line| line.starts_with("And ")).unwrap();
        let answer = sql(&copy, more.split('"').nth(1).unwrap()).unwrap();
        assert!(answer.contains("\n150 rows"), "{more}: {answer}");
        assert!(answer.contains("sns/topic"), "{answer}");
    }
}
