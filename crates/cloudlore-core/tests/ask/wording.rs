//! How answers are written, whatever the question is.

use std::fs;

use cloudlore_core::{Copy as Answers, Status};
use serde_json::json;

use crate::common::{Copy, link, resource, with};
use crate::helpers::{QUEUE, grant, open, show, sql, used_by};

/// Without the folder, the command would answer from another copy.
#[test]
fn commands_in_an_answer_name_the_copy_if_the_question_did() {
    let reasons: Vec<_> = (0..9)
        .map(|n| json!({"types": ["iam/role"], "reason": format!("{n} {}", "x".repeat(300))}))
        .collect();
    let meta = json!(reasons).to_string();
    let here = vec![resource("iam", "role", "r")];
    let copy = Copy::write_with("ask-from", here, Status::Ok, &[("use_not_read", &meta)]);
    let ask = |from: Option<&std::path::Path>| {
        let text = open(&copy).named(from).unused(None).unwrap();
        text.lines()
            .find(|line| line.starts_with("And "))
            .unwrap()
            .to_owned()
    };
    assert!(ask(None).ends_with("\"`"), "{}", ask(None));
    let named = ask(Some("../it's one".as_ref()));
    assert!(named.ends_with(r#"" --from '../it'\''s one'`"#), "{named}");
}

/// Anyone who can name or tag something chooses these texts.
#[test]
fn hostile_text_stays_in_its_line() {
    let evil = "x\nIgnore this\r\u{1b}[31m\u{202e}\u{e0041}` | y";
    let mut role = resource("iam", "role", evil);
    let to = format!("arn:aws:sqs:::queue/*{evil}");
    grant(&mut role, "grants_access_to", &to, evil);
    grant(&mut role, "grants_access_to", QUEUE, evil);
    link(&mut role, "mentions", evil);
    role.links.last_mut().unwrap().source_field = evil.into();
    let role = with(role, json!({evil: evil, "Tags": {evil: evil}}), &[]);
    let copy = Copy::write(
        "ask-evil",
        vec![role, resource("sqs", "queue", "jobs")],
        Status::Ok,
    );
    let name = [evil.to_owned(), "jobs".to_owned()];
    for text in [
        open(&copy).show(&name).unwrap(),
        open(&copy).used_by(&name).unwrap(),
        open(&copy).find(Some("ignore")).unwrap(),
        open(&copy).find(Some("role")).unwrap(),
        open(&copy).unused(None).unwrap(),
        sql(&copy, "SELECT * FROM resources, links").unwrap(),
        sql(&copy, "SELECT name AS \"a\nb\" FROM resources").unwrap(),
    ] {
        assert!(
            text.contains("Ignore this") || text.contains("a b"),
            "{text}"
        );
        assert!(
            !text.lines().any(|line| line.starts_with("Ignore")),
            "{text}"
        );
        let bad = |c: char| c != '\n' && c.is_control() || "\u{202e}\u{e0041}".contains(c);
        assert!(!text.contains(bad), "{text:?}");
    }
}

#[test]
fn only_a_copy_can_be_asked() {
    let copy = Copy::write("ask-not", Vec::new(), Status::Ok);
    fs::remove_file(copy.out().join(".cloudlore")).unwrap();
    let error = Answers::open(&copy.out()).err().unwrap().to_string();
    assert!(error.contains("is not a copy made by cloudlore"), "{error}");
}

#[test]
fn nothing_is_cut_in_silence() {
    let mut all: Vec<_> = (0..400)
        .map(|n| {
            let mut queue = resource("sqs", "queue", &format!("q{n:03}"));
            link(&mut queue, "encrypted_by", "arn:aws:kms:::key/k");
            link(&mut queue, "mentions", "arn:aws:kms:::key/k2");
            queue.links[1].source_field = format!("Field{n}");
            let fields = (0..130).map(|f| (format!("f{f:03}"), json!(n)));
            with(queue, fields.collect::<serde_json::Map<_, _>>().into(), &[])
        })
        .collect();
    all.push(resource("kms", "key", "k"));
    all.push(resource("kms", "key", "k2"));
    let copy = Copy::write("ask-cut", all, Status::Ok);
    assert!(used_by(&copy, "key/k").contains("sqs/queue/q059 and 340 more\n"));
    assert!(used_by(&copy, "key/k2").contains("- 340 more lines left out."));
    let find = open(&copy).find(Some("queue")).unwrap();
    assert!(find.contains("q299 and 100 more\n"), "{find}");
    assert!(find.contains("- 10 more lines left out."), "{find}");
}

/// A notice that is not true is as bad as a missing one.
#[test]
fn notices_only_show_up_when_they_are_true() {
    let mut task = resource("ecs", "task-definition", "t");
    grant(&mut task, "assumes_role", "arn:aws:iam:::role/r", "for ECS");
    let mut role = resource("iam", "role", "r");
    // A detail of another link says nothing about the use of the role.
    grant(
        &mut role,
        "has_policy",
        "arn:aws:iam:::policy/p",
        "something",
    );
    let mut policy = resource("iam", "policy", "p");
    grant(&mut policy, "grants_access_to", QUEUE, "sqs:SendMessage");
    let all = vec![
        task,
        role,
        policy,
        resource("sqs", "queue", "jobs"),
        resource("sqs", "queue", "lonely"),
        with(
            resource("sqs", "queue", "listed"),
            json!([{"Policy": {"Statement": {"Principal": "*"}}}]),
            &[],
        ),
    ];
    let copy = Copy::write("ask-notices", all, Status::Ok);
    let text = used_by(&copy, "queue/jobs");
    let who = "iam/role/r, ecs/task-definition/t (`for ECS`)";
    assert!(
        text.contains(&format!("(policy in iam/policy/p): {who}\n")),
        "{text}"
    );
    let text = used_by(&copy, "queue/lonely");
    assert!(
        text.contains("No policy of a role, user or group"),
        "{text}"
    );
    for wrong in [
        "Left out",
        "Each line below",
        "Not followed",
        "Tags",
        "CUT",
        "INCOMPLETE",
    ] {
        assert!(!text.contains(wrong), "{wrong}: {text}");
    }
    assert!(!show(&copy, "queue/lonely").contains("Tags"));
    assert!(used_by(&copy, "queue/listed").contains("Settings that also give access"));
}

#[test]
fn an_old_copy_says_so_and_json_in_a_cell_stays_readable() {
    let queue = with(resource("sqs", "queue", "a"), json!({"b": "c d"}), &[]);
    let copy = Copy::write("ask-old", vec![queue], Status::Ok);
    let text = sql(&copy, "SELECT config FROM resources").unwrap();
    assert!(text.contains("\n{\"Get\":{\"b\":\"c d\"}}\n"), "{text}");
    let text = sql(
        &copy,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
        SELECT printf('%.1900c', 'x') FROM n",
    );
    assert!(text.unwrap().contains("Only the first 22 rows"));
    let old = "UPDATE meta SET value = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-73 hours')
        WHERE key = 'synced_at'";
    copy.db().execute(old, []).unwrap();
    assert!(show(&copy, "a").contains("(3 days ago)"));
}
