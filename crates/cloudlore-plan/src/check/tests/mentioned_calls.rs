//! Which calls a plan names: all of the model, each once, and only allowed ones.

use super::*;

#[test]
fn every_call_needs_an_allowlist_entry_with_the_same_route() {
    let check = |allowed: &str| {
        with_rules(|rules| rules.allowlist = Some(toml::from_str(allowed).unwrap()))
    };
    assert_eq!(
        check("[[call]]\nname = 'x:ListThings'"),
        ["GetThing is not in rules/allowlist"]
    );
    assert_eq!(
        check(&format!("{ALLOWED}\nhttp = 'GET /'")),
        ["GetThing: http is `GET /` in rules/allowlist, but `missing` in the plan"]
    );
}

fn check_calls(plan: &str) -> Vec<String> {
    let model = from_json(
        "x",
        json!({"shapes": {
            "x#Svc": {"type": "service"},
            "x#ListA": {"type": "operation"},
            "x#GetB": {"type": "operation"},
            "x#DeleteC": {"type": "operation"}
        }}),
    );
    calls(&model, &toml::from_str(plan).unwrap())
}

#[test]
fn a_complete_plan_passes() {
    let plan = "name = 'x'\n[[list]]\ncall = 'ListA'\nnew = { a = 1 }\n[[skip]]\ncall = 'GetB'";
    assert!(check_calls(plan).is_empty());
}

#[test]
fn missing_and_unknown_calls_are_problems() {
    assert_eq!(
        check_calls("[[join]]\ncall = 'ListA'\n[[detail]]\ncall = 'GetGone'"),
        [
            "GetB is in the model, but not in the plan",
            "GetGone is in the plan, but not in the model"
        ]
    );
}

#[test]
fn a_call_cannot_be_used_and_skipped() {
    let plan = "[[list]]\ncall = 'ListA'\n[[skip]]\ncall = 'ListA'\n[[skip]]\ncall = 'GetB'";
    assert_eq!(
        check_calls(plan),
        ["ListA is used, and also listed under [[skip]]"]
    );
}

#[test]
fn an_entry_without_a_call_is_a_problem() {
    let plan = "[[list]]\ncall = 'ListA'\n[[skip]]\nreason = 'no'\n[[skip]]\ncall = 'GetB'";
    assert_eq!(check_calls(plan), ["[[skip]] number 1 has no call"]);
}

#[test]
fn a_second_answer_needs_its_own_name() {
    let check = |more: &str| {
        let one = "[[detail]]\ncall = 'GetThing'\ntype = 'a'\n";
        inputs::overwritten(&toml::from_str(&format!("{one}{one}{more}")).unwrap())
    };
    assert_eq!(
        check(""),
        ["GetThing: it is there twice, and needs save_as"]
    );
    assert!(check("save_as = 'Other'").is_empty());
    let join = "[[join]]\ncall = 'GetThing'\ntype = 'a'\n".repeat(2);
    assert_eq!(
        inputs::overwritten(&toml::from_str(&join).unwrap()).len(),
        1
    );
}

#[test]
fn unknown_sections_are_problems() {
    let found = check_calls("[[skip]]\ncall = 'ListA'\n[[skip]]\ncall = 'GetB'\n[[limits]]\na = 1");
    assert_eq!(found, ["`limits` is not a section of a plan"]);
}
