//! Inputs and routes that a call needs.

use super::*;

#[test]
fn inputs_must_exist_and_required_ones_be_there() {
    assert_eq!(
        changed("json = [", "input = { MaxSize = 5 }\njson = ["),
        ["ListThings: it has no input MaxSize"]
    );
    assert_eq!(
        changed("json = [", "input = { Size = '5' }\njson = ["),
        [
            "ListThings: Size is always \"5\", which can leave something out. \
             Explain it in rules/fixes/inputs.toml"
        ]
    );
    assert_eq!(
        changed("bind = { ThingId = \"ThingId\" }", ""),
        ["GetThing: the required input ThingId is missing"]
    );
    let batch = "batch = { input = \"ThingId\", path = \"ThingId\", size = 10 }";
    assert!(changed("bind = { ThingId = \"ThingId\" }", batch).is_empty());
}

#[test]
fn an_input_can_be_the_name() {
    let bind = |from: &str| format!("bind = {{ ThingId = \"{from}\" }}");
    assert!(changed(&bind("ThingId"), &bind("{name}")).is_empty());
}

#[test]
fn an_input_can_be_the_arn() {
    let bind = |from: &str| format!("bind = {{ ThingId = \"{from}\" }}");
    assert!(changed(&bind("ThingId"), &bind("{arn}")).is_empty());
    let without = plan().replace("arn = \"Arn\"\n", "");
    let without = without.replace(&bind("ThingId"), &bind("{arn}"));
    assert_eq!(check(&service("awsJson1_1"), &rules(&without)).len(), 1);
}

#[test]
fn rest_routes_and_inputs_use_the_names_on_the_wire() {
    let check = |list: &str, detail: &str| {
        let plan = plan()
            .replace("input = \"Next\"", "input = \"next\"")
            .replace("output = \"Next\"", "output = \"NextOne\"")
            .replace(
                "call = \"ListThings\"",
                &format!("call = \"ListThings\"\n{list}"),
            )
            .replace(
                "call = \"GetThing\"",
                &format!("call = \"GetThing\"\n{detail}"),
            );
        let plan =
            format!("[protocol]\nlists = {{ Things = 'Thing' }}\nrepeated = ['Rule']\n{plan}");
        let model = service("restXml");
        inputs::problems(&model, &rules(&plan))
    };
    let (list, detail) = (
        "http = 'GET /things'",
        "http = 'GET /things/{ThingId}?info'",
    );
    assert!(check(list, detail).is_empty());
    assert!(check("http = 'GET /things/'", detail).is_empty());
    assert_eq!(
        check("", detail),
        ["ListThings: http is `missing`, but the model says `GET /things/?x-id=ListThings`"]
    );
    for wrong in [
        "http = 'GET /things/{ThingId}'",
        "http = 'GET /things/{Id}?info'",
        "http = 'POST /things/{ThingId}?info'",
    ] {
        assert_eq!(check(list, wrong).len(), 1, "{wrong}");
    }
    let header = format!("{detail}\ninput = {{ Sender = 'me' }}");
    assert_eq!(check(list, &header), ["GetThing: it has no input Sender"]);
}

#[test]
fn http_is_only_for_rest() {
    let found = changed("json = [", "http = 'GET /things'\njson = [");
    assert!(
        found.contains(&"ListThings: `http` is only for REST services".to_string()),
        "{found:?}"
    );
}

#[test]
fn an_input_can_come_from_an_earlier_answer() {
    let second = |after: &str, path: &str| {
        let second = format!(
            "\n[[detail]]\ncall = \"GetThing\"\nsave_as = \"Again\"\ntype = \"thing\"\n\
             after = \"{after}\"\nbind = {{ ThingId = \"{path}\" }}\n"
        );
        let mut rules = rules(&format!("{}{second}", plan()));
        let hide = format!("{HIDE}[[hide]]\ntype = \"thing\"\nfield = \"Again.Env\"\n");
        rules.sensitive = toml::from_str(&hide).unwrap();
        check(&service("awsJson1_1"), &rules)
    };
    let nothing: [&str; 0] = [];
    assert_eq!(second("GetThing", "Doc"), nothing);
    assert_eq!(
        second("GetThing", "Title"),
        ["GetThing: input ThingId, after GetThing: the answer has no `Title`"]
    );
    // Not itself, and not one that comes later.
    for after in ["Again", "ListThings"] {
        assert_eq!(
            second(after, "Doc"),
            [format!(
                "GetThing: input ThingId, after {after}: no earlier [[detail]] for this type has \
                 that name"
            )]
        );
    }
}

/// Many models only say it in a sentence. AWS can refuse more.
#[test]
fn a_page_is_not_larger_than_the_documentation_says() {
    let most = |count: u32| {
        changed(
            "json = [",
            &format!("input = {{ MaxResults = {count} }}\njson = ["),
        )
    };
    let nothing: [&str; 0] = [];
    assert_eq!(most(1000), nothing);
    assert_eq!(
        most(1001),
        ["ListThings: input MaxResults: the number 1001 is not between 1 and 1000"]
    );
    for (text, limits) in [
        ("can be between\n   1 and 50.", Some((1, 50))),
        (
            "between <code>1</code> and\n <code>1,000</code>",
            Some((1, 1000)),
        ),
        (
            "The default is 50 and the maximum value is\n 100.",
            Some((0, 100)),
        ),
        ("Constraints: minimum 20; maximum 50.", Some((20, 50))),
        ("The maximum of 200 items", Some((0, 200))),
        ("The maximum is 100.", Some((0, 100))),
        (
            "The maximum and default values are both 100.",
            Some((0, 100)),
        ),
        ("The maximum number of records to return", None),
        ("The time between two calls and others", None),
    ] {
        assert_eq!(values::limits(text), limits, "{text}");
    }
}
