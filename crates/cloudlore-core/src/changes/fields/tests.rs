//! Two answers about one resource, and the lines that say what changed.

use serde_json::json;

use super::*;
use crate::markdown::cut_at_difference;

fn fields(before: &Value, after: &Value) -> Vec<String> {
    let show = |value: Option<String>| value.unwrap_or_else(|| "nothing".to_owned());
    let lines = shown(before, after).into_iter();
    lines
        .map(|(path, old, new)| format!("{path}: {} -> {}", show(old), show(new)))
        .collect()
}

fn answer(value: &Value) -> Option<&Value> {
    (!value.is_null()).then_some(value)
}

fn shown(before: &Value, after: &Value) -> Vec<Field> {
    let live = HashSet::from(["count".to_owned()]);
    let ordered = HashSet::from(["command".to_owned()]);
    let mut fields = Fields {
        live: vec![&live],
        ordered: &ordered,
        tags: None,
        found: Vec::new(),
        live_count: 0,
        live_names: BTreeSet::new(),
        skips_hidden: false,
        hidden: Vec::new(),
    };
    // `null` stands for a call that has no answer in this copy.
    fields.compare("Get", answer(before), answer(after));
    fields.found
}

#[test]
fn only_what_is_different_is_named() {
    for (before, after, expected) in [
        (
            json!({"A": 1, "B": 2}),
            json!({"A": 1, "B": 3}),
            &["Get.B: 2 -> 3"][..],
        ),
        (
            json!({"A": 1}),
            json!({"C": true}),
            &["Get.A: 1 -> nothing", "Get.C: nothing -> true"],
        ),
        // It changes by itself.
        (json!({"Count": 1}), json!({"Count": 2}), &[]),
        // AWS returns some lists in any order. That matters for a command.
        (json!({"L": ["a", "b"]}), json!({"L": ["b", "a"]}), &[]),
        (
            json!({"Command": ["a", "b"]}),
            json!({"Command": ["b", "a"]}),
            &[r#"Get.Command: ["a","b"] -> ["b","a"]"#],
        ),
        (
            json!({"L": ["a", "a"]}),
            json!({"L": ["a"]}),
            &["Get.L[]: a -> nothing"],
        ),
        (
            json!({"L": [{"Id": "x", "V": 1}, {"Id": "y", "V": 1}]}),
            json!({"L": [{"Id": "y", "V": 2}, {"Id": "x", "V": 1}, {"Id": "z"}]}),
            &["Get.L[y].V: 1 -> 2", r#"Get.L[z]: nothing -> {"Id":"z"}"#],
        ),
        // The common items moved, and one is new.
        (
            json!({"Command": ["a", "b"]}),
            json!({"Command": ["b", "a", "c"]}),
            &[
                r#"Get.Command: ["a","b"] -> ["b","a","c"]"#,
                "Get.Command[]: nothing -> c",
            ],
        ),
        // Only the order inside an item is different.
        (
            json!({"L": [{"Port": 1, "To": ["a", "b"]}, {"Port": 2}]}),
            json!({"L": [{"Port": 1, "To": ["b", "a"]}, {"Port": 2}]}),
            &[],
        ),
        (
            json!({"L": [{"Port": 1, "Command": ["a", "b"]}]}),
            json!({"L": [{"Port": 1, "Command": ["b", "a"]}]}),
            &[r#"Get.L[].Command: ["a","b"] -> ["b","a"]"#],
        ),
        // Nothing tells these apart.
        (
            json!({"L": [{"Port": 1}, {"Port": 2}]}),
            json!({"L": [{"Port": 1}, {"Port": 3}]}),
            &["Get.L[].Port: 2 -> 3"],
        ),
        (
            json!({"L": [{"Port": 1}, {"Port": 2}]}),
            json!({"L": [{"Port": 3}, {"Port": 4}]}),
            &[
                r#"Get.L[]: {"Port":1} -> nothing"#,
                r#"Get.L[]: {"Port":2} -> nothing"#,
                r#"Get.L[]: nothing -> {"Port":3}"#,
                r#"Get.L[]: nothing -> {"Port":4}"#,
            ],
        ),
        // Another type of value with the same text, and words that `diff` uses itself.
        (json!({"A": 5}), json!({"A": "5"}), &[r#"Get.A: 5 -> "5""#]),
        (
            json!({"A": null}),
            json!({"A": "null"}),
            &[r#"Get.A: null -> "null""#],
        ),
        (
            json!({}),
            json!({"A": "nothing"}),
            &[r#"Get.A: nothing -> "nothing""#],
        ),
        (
            json!({"A": ""}),
            json!({"A": "empty"}),
            &[r#"Get.A:  -> "empty""#],
        ),
        // What changes by itself is left out of the items of a list too.
        (
            json!({"L": [{"T": {"Id": "a"}, "Count": 1}, {"T": {"Id": "b"}, "Count": 1}]}),
            json!({"L": [{"T": {"Id": "b"}, "Count": 2}, {"T": {"Id": "a"}, "Count": 1}]}),
            &[],
        ),
        (
            json!({"L": [{"T": "a", "Count": 1}, {"T": "b", "Count": 1}]}),
            json!({"L": [{"T": "a", "Count": 2}, {"T": "c", "Count": 2}]}),
            &["Get.L[].T: b -> c"],
        ),
        (
            json!({"L": [{"Port": 1}]}),
            json!({"L": [{"Port": 3}]}),
            &["Get.L[].Port: 1 -> 3"],
        ),
        (json!({"L": ""}), json!({"L": [1]}), &["Get.L:  -> [1]"]),
    ] {
        assert_eq!(fields(&before, &after), expected);
    }
}

/// The copy before is gone, so without this, nobody could tell which port is open now.
#[test]
fn what_stayed_the_same_says_which_item_changed() {
    let rule = |port: u16, from: &str| {
        json!({"ipProtocol": "tcp", "fromPort": port, "toPort": port,
            "ipRanges": [{"cidrIp": from}], "note": "", "secret": HIDDEN})
    };
    let rules =
        |from| json!({"L": [rule(443, "10.0.0.0/8"), rule(80, "10.0.0.0/8"), rule(22, from)]});
    assert_eq!(
        fields(&rules("10.0.0.0/8"), &rules("0.0.0.0/0")),
        ["Get.L[fromPort=22 toPort=22 ipProtocol=tcp].ipRanges[].cidrIp: 10.0.0.0/8 -> 0.0.0.0/0"]
    );
    let record = |name: &str, kind: &str, ttl: u32| json!({"Name": name, "Type": kind, "TTL": ttl});
    let zone =
        |ttl| json!({"L": [record("a.", "NS", 1), record("a.", "SOA", 2), record("a.", "A", ttl)]});
    assert_eq!(
        fields(&zone(300), &zone(60)),
        ["Get.L[Type=A Name=a.].TTL: 300 -> 60"]
    );
}

/// XML does not say what is a list.
#[test]
fn one_item_and_none_are_lists_too() {
    let rule = |port: u16| json!({"port": port, "text": "x".repeat(200)});
    let rules = |ports: &[u16]| match ports {
        [] => json!({"L": ""}),
        [port] => json!({"L": rule(*port)}),
        ports => json!({"L": ports.iter().map(|port| rule(*port)).collect::<Vec<_>>()}),
    };
    let all: &[u16] = &[1, 2, 3, 4, 5, 6, 7, 8];
    for (before, after, count) in [
        (all, &[][..], 8),
        (&[], all, 8),
        (&[1], all, 7),
        (all, &[8], 7),
    ] {
        let found = fields(&rules(before), &rules(after));
        assert_eq!(found.len(), count, "{found:?}");
        for port in all
            .iter()
            .filter(|port| before.contains(port) != after.contains(port))
        {
            let port = format!("\"port\":{port},");
            assert!(
                found.iter().any(|line| line.contains(&port)),
                "{port} {found:?}"
            );
        }
    }
    // The same item, only written in another way.
    assert_eq!(
        fields(&rules(&[1]), &json!({"L": [rule(1)]})),
        Vec::<String>::new()
    );
}

#[test]
fn an_item_whose_id_changed_too_shows_all_that_changed() {
    let one = |origin: &str, policy: &str, methods: &[&str]| {
        json!({"TargetOriginId": origin, "Policy": policy, "Methods": methods,
            "PathPattern": "/admin/*", "Compress": true, "SmoothStreaming": false})
    };
    let other = one("z", "x", &["GET"]);
    let list = |item: Value| json!({"L": [other, item]});
    assert_eq!(
        fields(
            &list(one("a", "https-only", &["GET"])),
            &list(one("b", "allow-all", &["GET", "PUT"]))
        ),
        [
            "Get.L[a].Methods[]: nothing -> PUT",
            "Get.L[a].Policy: https-only -> allow-all",
            "Get.L[a].TargetOriginId: a -> b",
        ]
    );
    // These have nothing in common.
    let two = |id: &str| json!({"L": [{"Id": "x", "V": 1}, {"Id": id, "V": id}]});
    assert_eq!(fields(&two("a"), &two("b")).len(), 2);
}

/// Whoever adds one bad entry among others must not get it past `diff`.
#[test]
fn each_item_shows_if_there_was_no_list_before() {
    let rule = |path: &str| json!({"PathPattern": path, "Policy": "allow-all"});
    let rules = json!({"Items": {"Rule": [rule("/a"), rule("/b"), rule("/admin")]}});
    let shown = |path: &str| format!(r#"{{"PathPattern":"{path}","Policy":"allow-all"}}"#);
    let at = |path: &str| format!("Get.R.Items.Rule[]: nothing -> {}", shown(path));
    let (none, all) = (json!({"R": {}}), json!({"R": rules}));
    assert_eq!(fields(&none, &all), [at("/a"), at("/b"), at("/admin")]);
    let gone = fields(&all, &none);
    assert_eq!(gone.len(), 3, "{gone:?}");
    assert!(gone[2].contains("/admin"), "{gone:?}");
    // With more settings next to the list, those stay in one line.
    let policy = json!({"P": {"Version": "1", "Id": "x", "Statement": [rule("/a"), rule("/b")]}});
    assert_eq!(
        fields(&json!({}), &policy),
        [
            r#"Get.P: nothing -> {"Id":"x","Version":"1"}"#.to_owned(),
            format!("Get.P.Statement[]: nothing -> {}", shown("/a")),
            format!("Get.P.Statement[]: nothing -> {}", shown("/b")),
        ]
    );
    // An empty list shows, and a long one does not push out what follows it.
    let long: Vec<u32> = (0..500).collect();
    for (list, wanted) in [(json!([]), "[]"), (json!(long), "[0")] {
        let found = fields(&json!({}), &json!({"L": list, "Z": {"x": 1, "L": list}}));
        assert_eq!(
            found.len(),
            if wanted == "[]" { 2 } else { 501 },
            "{found:?}"
        );
        let last = found.last().unwrap();
        assert!(
            last.starts_with("Get.Z: ") && last.contains(wanted),
            "{last}"
        );
    }
    // Tags that were compared already do not show again with the rest of a new answer.
    let answer = json!({"Tags": [{"Key": "a"}, {"Key": "b"}], "X": 1});
    let live = HashSet::new();
    let mut found = Fields {
        live: vec![&live],
        ordered: &live,
        tags: Some((&Value::Null, &Value::Null)),
        found: Vec::new(),
        live_count: 0,
        live_names: BTreeSet::new(),
        skips_hidden: false,
        hidden: Vec::new(),
    };
    found.compare("Get", None, Some(&answer));
    let new = Some(r#"{"X":1}"#.to_owned());
    assert_eq!(found.found, [("Get".to_owned(), None, new)]);
    // The same if the whole answer is new or gone.
    assert_eq!(fields(&Value::Null, &policy).len(), 3);
    assert_eq!(fields(&policy, &Value::Null).len(), 3);
    // A policy can have one text or a list of them.
    let one = |action: Value| json!({"Statement": {"Action": action, "Effect": "Allow"}});
    let many = json!(["s3:Get*", "s3:List*", "iam:PassRole"]);
    assert_eq!(
        fields(&one("s3:Get*".into()), &one(many.clone())),
        [
            "Get.Statement.Action[]: nothing -> s3:List*",
            "Get.Statement.Action[]: nothing -> iam:PassRole",
        ]
    );
    assert_eq!(
        fields(&one(many), &one("s3:Put*".into())),
        [
            "Get.Statement.Action[]: s3:Get* -> nothing",
            "Get.Statement.Action[]: s3:List* -> nothing",
            "Get.Statement.Action[]: iam:PassRole -> nothing",
            "Get.Statement.Action[]: nothing -> s3:Put*",
        ]
    );
}

#[test]
fn long_lists_do_not_take_long() {
    let zone = |ttl: u32| {
        let record = |n: u32| json!({"Name": format!("{}.x.", n / 2), "TTL": ttl, "Type": if n % 2 == 0 { "A" } else { "TXT" }});
        json!({"L": (0..10_000).map(record).collect::<Vec<_>>()})
    };
    let started = std::time::Instant::now();
    let found = fields(&zone(300), &zone(60));
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    assert!(found.len() >= 10_000, "{}", found.len());
}

/// Two statements with many actions, as in a real policy.
#[test]
fn a_change_far_into_a_long_item_shows() {
    let actions: Vec<String> = (0..40).map(|n| format!("s3:Action{n}")).collect();
    let statement = |sid: Option<&str>, to: &str| {
        let mut all = json!({"Action": actions, "Effect": "Allow", "Resource": to});
        if let Some(sid) = sid {
            all["Sid"] = sid.into();
        }
        all
    };
    let other = statement(None, "arn:aws:s3:::other");
    let one = |to: &str| json!({"Statement": [other, statement(None, to)]});
    assert_eq!(
        fields(&one("arn:aws:s3:::one"), &one("*")),
        [
            "Get.Statement[Action=s3:Action0 and 39 more Effect=Allow].Resource: \
             arn:aws:s3:::one -> *"
        ]
    );
    let two = |a: &str, b: &str| json!({"L": [other, statement(None, a), statement(None, b)]});
    assert_eq!(
        fields(&two("a", "b"), &two("c", "d")),
        [
            "Get.L[Action=s3:Action0 and 39 more Effect=Allow].Resource: a -> c",
            "Get.L[Action=s3:Action0 and 39 more Effect=Allow].Resource: b -> d"
        ]
    );
    // Only the name of the statement is new.
    let named = |sid| json!({"L": [statement(Some(sid), "a"), statement(Some("z"), "b")]});
    assert_eq!(fields(&named("x"), &named("y")), ["Get.L[x].Sid: x -> y"]);
}

/// The copy before is gone, so this is all that anybody sees of the statement.
#[test]
fn a_long_item_shows_its_short_fields_first() {
    let actions: Vec<String> = (0..40).map(|n| format!("s3:Action{n}")).collect();
    let other = json!({"Action": "s3:Get", "Effect": "Allow", "Resource": "*"});
    let long = json!({
        "Action": actions, "Effect": "Allow", "Resource": "arn:aws:s3:::jobs/*",
        "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
    });
    let shown = r#"{"Effect":"Allow","Resource":"arn:aws:s3:::jobs/*","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":["s3:Action0","s3:Action1","and 38 more"]}"#;
    let (one, two) = (json!({"L": [other]}), json!({"L": [other, long]}));
    assert_eq!(fields(&two, &one), [format!("Get.L[]: {shown} -> nothing")]);
    assert_eq!(fields(&one, &two), [format!("Get.L[]: nothing -> {shown}")]);
    // What `diff` shows of it has all but the actions.
    assert!(cut(shown, SHOWN).contains("111122223333:root"));
    // The same inside of a whole policy, and for a list of long texts.
    let policy = json!({"Policy": {"Version": "2012-10-17", "Statement": [long]}});
    let whole = format!(r#"{{"Version":"2012-10-17","Statement":[{shown}]}}"#);
    assert_eq!(
        fields(&policy, &json!({})),
        [format!("Get.Policy: {whole} -> nothing")]
    );
    // Two that only differ in what is left out still show how.
    let mut more = long;
    more["Action"][39] = "s3:Delete".into();
    assert_eq!(
        fields(&two, &json!({"L": [other, more, "x"]})),
        [
            "Get.L[Resource=arn:aws:s3:::jobs/* Effect=Allow].Action[]: s3:Action39 -> s3:Delete",
            "Get.L[]: nothing -> x"
        ]
    );
}

/// However long the values are, and whatever is in them.
#[test]
fn different_values_never_have_the_same_text() {
    let long = "x".repeat(500);
    for (old, new) in [
        (format!("{long}a"), format!("{long}b")),
        (format!("{long}a{long}"), format!("{long}b{long}")),
        (long.clone(), format!("{long}{long}")),
        ("a\nb".to_owned(), "a b".to_owned()),
        ("a`b".to_owned(), "a'b".to_owned()),
        ("a\u{200b}b".to_owned(), "a\u{200c}b".to_owned()),
        ("a\u{200b}b".to_owned(), "a\u{fffd}b".to_owned()),
        (format!("{long}`{long}"), format!("{long}'{long}")),
        ("a`".to_owned(), "a\\u0060".to_owned()),
    ] {
        let lines = shown(&json!({"A": old}), &json!({"A": new}));
        let [(_, Some(old), Some(new))] = &lines[..] else {
            panic!("one change")
        };
        // As `diff` shows them.
        let (old, new) = cut_at_difference(old, new, SHOWN);
        assert_ne!(value(&old), value(&new));
    }
}
