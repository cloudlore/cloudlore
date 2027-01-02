//! What AWS marks as sensitive has to be hidden, kept with a reason, or denied by the policy.

use super::*;

fn with_sensitive(text: &str) -> Vec<String> {
    with_rules(|rules| rules.sensitive = toml::from_str(text).unwrap())
}

#[test]
fn sensitive_fields_must_be_hidden_or_kept() {
    let get = "[[hide]]\ntype = 'thing'\nfield = 'GetThing.Env'\n";
    let start = "AWS marks ListThings.Env as sensitive for type `thing`, but rules/sensitive";
    assert_eq!(
        with_sensitive(get),
        [format!("{start} does not hide or keep it")]
    );
    let part = format!("{get}[[hide]]\ntype = 'thing'\nfield = 'ListThings.Env.Value'\n");
    assert_eq!(
        with_sensitive(&part),
        [format!(
            "{start} only hides a part of it. The rest needs a [[keep]]"
        )]
    );
    let keep = "[[keep]]\nfield = 'ListThings.Env'\nreason = 'names are not secret'\n";
    assert!(with_sensitive(&format!("{part}{keep}")).is_empty());
    assert!(with_sensitive(&format!("{get}{keep}")).is_empty());
}

#[test]
fn a_rule_for_another_type_hides_nothing() {
    let other = HIDE.replacen("thing", "other", 1);
    let found = with_sensitive(&other);
    assert!(
        found
            .iter()
            .any(|p| p.starts_with("AWS marks ListThings.Env")),
        "{found:?}"
    );
}

/// The same field one level deeper would stay in the copy.
#[test]
fn a_hide_rule_reaches_every_level_of_a_type_inside_itself() {
    let hide = |field: &str| {
        with_sensitive(&format!(
            "{HIDE}[[hide]]\ntype = 'thing'\nfield = '{field}'"
        ))
    };
    let nothing: [&str; 0] = [];
    for good in ["GetThing.Test", "GetThing.Test.**.Text"] {
        assert_eq!(hide(good), nothing, "{good}");
    }
    for bad in [
        "GetThing.Test.Text",
        "GetThing.Test.Not.Text",
        "GetThing.Test.All.Text",
    ] {
        let why = "`Test` can have another one inside, so this needs `**`";
        assert_eq!(hide(bad), [format!("sensitive: hide {bad}: {why}")]);
    }
}

#[test]
fn hide_and_keep_must_exist() {
    let hide = |field: &str| {
        with_sensitive(&format!(
            "{HIDE}[[hide]]\ntype = 'thing'\nfield = '{field}'"
        ))
    };
    assert!(hide("ListThings.Doc").is_empty());
    assert_eq!(
        hide("ListThings.Docs"),
        ["sensitive: hide ListThings.Docs: `Things` has no `Docs`"]
    );
    assert_eq!(
        hide("ListThings.Doc.Statement[Effect=Allow]"),
        [
            "sensitive: hide ListThings.Doc.Statement[Effect=Allow]: a filter does not work here, so this would never match"
        ]
    );
    let keep = format!("{HIDE}[[keep]]\nfield = 'ListThings.Envs'\nreason = 'x'");
    assert_eq!(
        with_sensitive(&keep),
        ["sensitive: keep ListThings.Envs: `Things` has no `Envs`"]
    );
}

#[test]
fn sensitive_map_keys_need_more_than_hidden_values() {
    let model = from_json(
        "x",
        json!({"shapes": {
            "x#Svc": {"type": "service"},
            "x#GetIt": {"type": "operation", "output": {"target": "x#Out"}},
            "x#Out": {"type": "structure", "members": {"Env": {"target": "x#Env"}}},
            "x#Env": {"type": "map",
                "key": {"target": "x#Secret"}, "value": {"target": "x#Secret"}},
            "x#Secret": {"type": "string", "traits": {"smithy.api#sensitive": {}}}
        }}),
    );
    let mut rules = Rules {
        plan: toml::from_str("[[detail]]\ncall = 'GetIt'\ntype = 'a'").unwrap(),
        ..Rules::default()
    };
    let mut count = |text: &str| {
        rules.sensitive = toml::from_str(text).unwrap();
        sensitive::problems(&model, &rules).len()
    };
    let values = "[[hide]]\ntype = 'a'\nfield = 'GetIt.Env.*'";
    assert_eq!(count(values), 1);
    assert_eq!(
        count(&format!("{values}\n[[keep]]\nfield = 'GetIt.Env'")),
        0
    );
    assert_eq!(count("[[hide]]\ntype = 'a'\nfield = 'GetIt.Env'"), 0);
}

#[test]
fn the_policy_must_deny_unused_calls_that_return_secrets() {
    let mut model = service("awsJson1_1");
    model.iam_prefix = "x".into();
    let found = |deny: &str, used: &[&str]| {
        let text = format!(
            r#"{{"Statement": [
                {{"Effect": "Allow", "Action": ["x:*"], "Resource": "*"}},
                {{"Effect": "Deny", "Action": ["{deny}"], "Resource": "*"}}
            ]}}"#
        );
        let policy = Policy::parse(&[text.as_str()]).unwrap();
        open_secrets(&model, &policy, &used.iter().copied().collect())
    };
    let problem = |call: &str, path: &str| {
        format!(
            "policy/allow.json allows {call}, which returns {path}, and AWS marks that as sensitive"
        )
    };
    let all = found("x:Other", &[]);
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all.contains(&problem("GetThing", "Env")), "{all:?}");
    assert_eq!(found("x:List*", &[]), [problem("GetThing", "Env")]);
    // What cloudlore uses has its own rules for hiding.
    assert!(found("x:List*", &["GetThing"]).is_empty());
    assert!(found("x:*", &[]).is_empty());
}

/// The answer is stored under the other name, so a rule for the call does not reach it.
#[test]
fn an_answer_with_another_name_is_hidden_under_that_name() {
    let second = "\n[[detail]]\ncall = \"GetThing\"\nsave_as = \"Again\"\ntype = \"thing\"\n\
                  bind = { ThingId = \"ThingId\" }\n";
    let problems = |more: &str| {
        let mut rules = rules(&format!("{}{second}", plan()));
        rules.sensitive = toml::from_str(&format!("{HIDE}{more}")).unwrap();
        check(&service("awsJson1_1"), &rules)
    };
    assert_eq!(
        problems(""),
        [
            "AWS marks Again.Env as sensitive for type `thing`, but rules/sensitive does not hide or \
          keep it"
        ]
    );
    let nothing: [&str; 0] = [];
    assert_eq!(
        problems("[[hide]]\ntype = \"thing\"\nfield = \"Again.Env\"\n"),
        nothing
    );
}
