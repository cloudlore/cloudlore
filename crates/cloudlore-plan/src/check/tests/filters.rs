//! Fixed inputs: what they leave out, and whether AWS takes their values.

use super::*;

/// A service with the kinds of inputs that the checks of values look at.
fn filters() -> Model {
    let input = |target: &str, text: &str| {
        json!({"target": target,
            "traits": {"smithy.api#documentation": text}})
    };
    from_json(
        "x",
        json!({"shapes": {
            "x#Svc": {"type": "service"},
            "x#ListClusters": {"type": "operation", "output": {"target": "x#Clusters"}},
            "x#Clusters": {"type": "structure", "members": {
                "clusterArns": {"target": "smithy.api#String"}}},
            "x#ListServices": {"type": "operation", "input": {"target": "x#In"}},
            "x#DescribeServices": {"type": "operation", "input": {"target": "x#Batch"}},
            "x#Batch": {"type": "structure", "members": {
                "names": input("x#Names", "A list of <code>up to 10</code> services.")}},
            "x#In": {"type": "structure", "members": {
                "cluster": {"target": "smithy.api#String"},
                "colour": input("smithy.api#String", "By\n  default, only <b>red</b> ones."),
                "size": input("smithy.api#String", "By default, all sizes are included in the response."),
                "kinds": {"target": "x#Kinds"},
                "filter": {"target": "x#Filter"},
                "count": {"target": "smithy.api#Integer",
                    "traits": {"smithy.api#range": {"min": 5, "max": 100}}},
                "deep": {"target": "smithy.api#Boolean"}}},
            "x#ListOld": {"type": "operation", "input": {"target": "x#Old"}},
            "x#Old": {"type": "structure", "members": {
                "maxResults": {"target": "smithy.api#Integer"},
                "includeOld": {"target": "smithy.api#Boolean"},
                "showNew": {"target": "smithy.api#Boolean"}}},
            "x#Names": {"type": "list", "member": {"target": "smithy.api#String"}},
            "x#Kinds": {"type": "list", "member": {"target": "x#Kind"}},
            "x#Filter": {"type": "structure", "members": {"kind": {"target": "x#Kind"}}},
            "x#Kind": {"type": "enum", "members": {
                "BIG": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "big"}},
                "SMALL": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "small"}}}}
        }}),
    )
}

/// `cluster` and `colour` are always sent, unless a test is about them.
const SENT: &str = "[[list]]\ncall = 'ListServices'\nbind = { cluster = '.' }\n";

fn left_out(plan: &str, fixes: &str) -> Vec<String> {
    let mut rules = rules(plan);
    rules.fixes = toml::from_str(fixes).unwrap();
    left_out::problems(&filters(), &rules)
}

fn values(input: &str) -> Vec<String> {
    values::problems(&filters(), &rules(&format!("{SENT}input = {{ {input} }}")))
}

/// For tests where `colour` comes from the resource.
const BOUND: &str =
    "[[input]]\ncall = 'x:ListServices'\ninput = 'colour'\nbinds = '.'\nreason = 'Fine.'\n";
const COLOUR: &str = "[[input]]\ncall = 'x:ListServices'\ninput = 'colour'\nreason = 'Fine.'\n";

/// The usual entry, with these fixed inputs.
fn with(input: &str) -> String {
    format!("{SENT}input = {{ {input} }}\n")
}

#[test]
fn an_input_that_may_leave_something_out_has_to_be_sent_or_explained() {
    assert_eq!(
        left_out(SENT, ""),
        [
            "ListServices: colour is not sent, and AWS may leave something out without it. \
             Send it, or explain it in rules/fixes/inputs.toml"
        ]
    );
    assert!(left_out(SENT, COLOUR).is_empty());
    let bound = SENT.replace("cluster = '.'", "cluster = '.', colour = '.'");
    assert!(left_out(&bound, BOUND).is_empty());
    let filter = "ListServices: colour comes from `.`, and as a filter it can leave everything \
                  out. Explain it with `binds` in rules/fixes/inputs.toml";
    assert_eq!(left_out(&bound, ""), [filter]);
    let other = BOUND.replace("'.'", "'name'");
    assert_eq!(left_out(&bound, &other), [filter]);
    assert_eq!(left_out(SENT, BOUND).len(), 1);
    assert_eq!(
        left_out("", COLOUR),
        ["rules/fixes/inputs.toml explains ListServices, which the plan does not call"]
    );
}

#[test]
fn an_input_that_names_a_parent_has_to_be_sent_or_explained() {
    let plan = SENT.replace("cluster", "colour");
    assert_eq!(
        left_out(&plan, BOUND),
        [
            "ListServices: cluster is not sent, and AWS may leave something out without it. \
             It takes an ID from ListClusters. Send it, or explain it in rules/fixes/inputs.toml"
        ]
    );
    let fix = COLOUR.replace("colour", "cluster");
    assert!(left_out(&plan, &format!("{BOUND}{fix}")).is_empty());
}

#[test]
fn a_fixed_input_has_to_be_the_one_in_the_explanation() {
    let red = format!("{COLOUR}sends = ['red']");
    assert_eq!(
        left_out(&with("colour = 'red'"), ""),
        [
            "ListServices: colour is always \"red\", which can leave something out. \
             Explain it in rules/fixes/inputs.toml"
        ]
    );
    assert!(left_out(&with("colour = 'red'"), &red).is_empty());
    assert_eq!(
        left_out(&with("colour = 'blue'"), &red),
        [
            "ListServices: colour is \"blue\", and rules/fixes/inputs.toml does not say so",
            "ListServices: colour has to be sent as \"red\", see rules/fixes/inputs.toml"
        ]
    );
    // No word in the description says that this one matters.
    let filter =
        with("filter = { kind = 'big' }").replace("cluster = '.'", "cluster = '.', colour = '.'");
    assert_eq!(left_out(&filter, BOUND).len(), 1);
}

#[test]
fn page_sizes_and_asking_for_more_need_no_explanation() {
    let check = |input: &str| {
        left_out(
            &format!("[[list]]\ncall = 'ListOld'\ninput = {{ {input} }}"),
            "",
        )
    };
    let shown = "ListOld: showNew is always true, which can leave something out. \
                 Explain it in rules/fixes/inputs.toml";
    assert_eq!(
        check("includeOld = true, showNew = true, maxResults = 5"),
        [shown]
    );
    // Neither is a number or a yes, so nobody knows what it does.
    assert_eq!(
        check("includeOld = 'some', showNew = true, maxResults = '5'").len(),
        3
    );
    // Asking for `false` is the same as not asking.
    let found = check("includeOld = false, showNew = false");
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].contains("includeOld is not sent"), "{found:?}");
    assert!(found[1].contains("showNew is not sent"), "{found:?}");
}

#[test]
fn each_call_is_checked_for_itself() {
    let red = format!("{COLOUR}sends = ['red']\n");
    let twice = |first: &str, second: &str| format!("{first}{second}");
    let (sent, bare) = (with("colour = 'red'"), SENT.to_string());
    assert_eq!(
        left_out(&twice(&sent, &bare), &red),
        ["ListServices: colour has to be sent every time, see rules/fixes/inputs.toml"]
    );
    assert_eq!(
        left_out(&twice(&sent, &with("colour = 'blue'")), &red).len(),
        1
    );
    let both = format!("{red}also_without = true");
    assert!(left_out(&twice(&sent, &bare), &both).is_empty());
    assert_eq!(
        left_out(&sent, &both),
        ["ListServices: the call has to be made without colour too, see rules/fixes/inputs.toml"]
    );
    assert_eq!(left_out(&bare, &both).len(), 1);
}

#[test]
fn a_known_gap_has_to_be_in_the_plan() {
    let fix = format!("{COLOUR}leaves_out = 'blue'");
    let missing = "ListServices: without colour something is left out, so the plan needs a \
                   [[limit]] or leaves_out with `blue`";
    let limit = |text: &str| format!("{SENT}[[limit]]\ncall = 'ListServices'\nreason = '{text}'");
    assert_eq!(left_out(SENT, &fix), [missing]);
    assert_eq!(left_out(&limit("TODO"), &fix), [missing]);
    assert!(left_out(&limit("No blue ones."), &fix).is_empty());
    assert!(left_out(&format!("{SENT}leaves_out = 'The blue ones.'"), &fix).is_empty());
}

#[test]
fn choices_that_are_not_asked_for_are_in_the_explanation() {
    let bound = SENT.replace("cluster = '.'", "cluster = '.', colour = '.'");
    let check = |value: &str, more: &str| {
        let fix = COLOUR.replace("colour", "kinds");
        left_out(
            &format!("{bound}input = {{ kinds = {value} }}"),
            &format!("{BOUND}{fix}sends = [{value}]\n{more}"),
        )
    };
    assert_eq!(
        check("['big']", ""),
        ["ListServices: kinds leaves out small, but rules/fixes/inputs.toml says nothing"]
    );
    assert!(check("['big']", "skips = ['small']").is_empty());
    assert!(check("['big', 'small']", "").is_empty());
    assert_eq!(check("['big', 'small']", "skips = ['small']").len(), 1);
}

#[test]
fn reasons_and_limits_have_to_say_something() {
    assert_eq!(
        left_out(
            &format!("{SENT}[[limit]]\ncall = 'ListOther'\nreason = 'Yes.'"),
            COLOUR
        ),
        ["[[limit]] is about ListOther, which the plan does not call"]
    );
    let check = |plan: &str| left_out::reasons(&toml::from_str(plan).unwrap());
    for section in ["limit", "skip", "no_detail"] {
        assert_eq!(
            check(&format!(
                "[[{section}]]\ncall = 'ListServices'\nreason = ' '"
            )),
            [format!("[[{section}]] ListServices: the reason is empty")]
        );
    }
    assert_eq!(
        check(&format!("{SENT}type = 'a'\nleaves_out = ''")),
        ["leaves_out of type `a` is empty"]
    );
}

#[test]
fn explanations_are_about_inputs_that_exist() {
    let check = |fixes: &str| left_out::unknown(&toml::from_str(fixes).unwrap(), &[filters()]);
    let one = |call: &str, input: &str, reason: &str| {
        check(&format!(
            "[[input]]\ncall = '{call}'\ninput = '{input}'\nreason = '{reason}'"
        ))
    };
    assert!(one("x:ListServices", "colour", "Fine.").is_empty());
    for (call, input) in [("x:ListServices", "color"), ("x:ListNothing", "colour")] {
        assert_eq!(
            one(call, input, "Fine."),
            [format!(
                "rules/fixes/inputs.toml: {call}, {input}: the models do not have it"
            )]
        );
    }
    assert_eq!(one("x:ListServices", "colour", "").len(), 1);
    for section in [
        "[[arn]]\ntype = 'x/a'",
        "[[no_tags]]\ntype = 'x/a'",
        "[[not_set]]\ncode = 'A'\ncall = 'x:GetA'",
    ] {
        assert!(check(&format!("{section}\nreason = 'A'")).is_empty());
        assert_eq!(check(&format!("{section}\nreason = ''")).len(), 1);
        let other = section.replace("'x", "'y");
        assert!(check(&format!("{other}\nreason = 'A'"))[0].contains("there is no such service"));
    }
    let twice = "[[input]]\ncall = 'x:ListServices'\ninput = 'colour'\nreason = 'A'\n".repeat(2);
    assert_eq!(
        check(&twice),
        ["rules/fixes/inputs.toml: x:ListServices, colour is there twice"]
    );
}

#[test]
fn values_have_to_fit_the_model() {
    for good in [
        "count = 5",
        "count = 100",
        "deep = true",
        "kinds = ['big']",
        "filter = { kind = 'small' }",
    ] {
        assert!(values(good).is_empty(), "{good}");
    }
    for (wrong, expected) in [
        (
            "count = 4",
            "input count: the number 4 is not between 5 and 100",
        ),
        (
            "count = 101",
            "input count: the number 101 is not between 5 and 100",
        ),
        (
            "count = '5'",
            "input count: it is a string, but the model says integer",
        ),
        (
            "deep = 'yes'",
            "input deep: it is a string, but the model says boolean",
        ),
        (
            "kinds = ['BIG']",
            "input kinds: AWS does not know the value BIG",
        ),
        (
            "kinds = 'big'",
            "input kinds: it is a string, but the model says list",
        ),
        (
            "filter = { kinds = 'big' }",
            "input filter.kinds: there is no such field",
        ),
        (
            "filter = { kind = 'huge' }",
            "input filter.kind: AWS does not know the value huge",
        ),
    ] {
        assert_eq!(values(wrong), [format!("ListServices: {expected}")]);
    }
}

#[test]
fn a_batch_is_not_larger_than_aws_takes() {
    let check = |size: i64| {
        let batch = format!("batch = {{ input = 'names', path = '.', size = {size} }}");
        let plan = format!("[[detail]]\ncall = 'DescribeServices'\n{batch}");
        values::problems(&filters(), &rules(&plan))
    };
    assert!(check(1).is_empty() && check(10).is_empty());
    assert_eq!(
        check(11),
        ["DescribeServices: the batch size is 11, but AWS takes up to 10"]
    );
    assert_eq!(check(0).len(), 1);
}

/// Such as the service whose scaling is listed. Without one of them, its settings are missing from
/// the copy, and nothing says so.
#[test]
fn each_choice_of_an_input_that_aws_needs_is_asked_for() {
    let needed = json!({"shapes": {
        "x#Svc": {"type": "service"},
        "x#ListThings": {"type": "operation", "input": {"target": "x#In"}},
        "x#In": {"type": "structure", "members": {
            "kind": {"target": "x#Kind", "traits": {"smithy.api#required": {}}}}},
        "x#Kind": {"type": "enum", "members": {
            "BIG": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "big"}},
            "SMALL": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "small"}}}}
    }});
    let model = from_json("x", needed);
    let list =
        |kind: &str| format!("[[list]]\ncall = 'ListThings'\ninput = {{ kind = '{kind}' }}\n");
    let check = |plan: &str, fixes: &str| {
        let mut rules = rules(plan);
        rules.fixes = toml::from_str(fixes).unwrap();
        left_out::problems(&model, &rules)
    };
    let both = format!("{}{}", list("big"), list("small"));
    assert!(check(&both, "").is_empty());
    assert_eq!(
        check(&list("big"), ""),
        [
            "ListThings: nobody asks for kind small. Ask for it too, or explain it in rules/fixes/inputs.toml"
        ]
    );
    let fix = "[[input]]\ncall = 'x:ListThings'\ninput = 'kind'\nsends = ['big']\n\
        skips = ['small']\nreason = 'Fine.'";
    assert!(check(&list("big"), fix).is_empty());
    assert!(!check(&both, fix).is_empty());
}
