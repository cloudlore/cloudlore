//! Tags, and texts that hold JSON, that a plan does not read.

use super::*;

#[test]
fn every_type_has_tags_or_an_explanation() {
    let check = |tags: &str, fixes: &str| {
        let plan = plan().replacen("arn = \"Arn\"", &format!("arn = \"Arn\"\n{tags}"), 1);
        let mut rules = rules(&plan);
        rules.fixes = toml::from_str(fixes).unwrap();
        forgotten::problems(&service("awsJson1_1"), &rules)
    };
    let fix = "[[no_tags]]\ntype = 'x/thing'\nreason = 'A'";
    assert!(check("tags = 'Extra'", "").is_empty());
    assert!(check("", fix).is_empty());
    assert_eq!(
        check("", ""),
        ["type `thing` has no tags. Read them, or explain it in rules/fixes/inputs.toml"]
    );
    assert_eq!(check("tags = 'Extra'", fix).len(), 1);
    assert_eq!(
        check("tags = 'Extra'", "[[arn]]\ntype = 'x/thign'\nreason = 'A'"),
        ["rules/fixes/inputs.toml explains x/thign, which the plan does not find"]
    );
    assert_eq!(
        check(
            "tags = 'Extra'",
            "[[no_tags]]\ntype = 'x/thign'\nreason = 'A'"
        )
        .len(),
        1
    );
    for wrong in ["Env", "ThingId"] {
        let found = check(&format!("tags = '{wrong}'"), "");
        // `Env` has a name and a value, but no key.
        assert_eq!(
            found,
            [format!("ListThings: tags: {wrong} has no keys and values")]
        );
    }
}

#[test]
fn a_text_that_looks_like_json_is_read_as_json() {
    let mut model = service("awsJson1_1");
    let thing = model.shapes.get_mut("x#Thing").unwrap();
    let doc = thing.members.iter_mut().find(|(name, _)| *name == "Doc");
    let mut doc = doc.unwrap().1.clone();
    doc.traits.clear();
    thing.members.insert("AccessPolicy".into(), doc);
    let mut rules = rules(&plan().replacen("arn = \"Arn\"", "arn = \"Arn\"\ntags = 'Extra'", 1));
    assert_eq!(
        forgotten::problems(&model, &rules),
        [
            "ListThings: Things.AccessPolicy looks like JSON, and is not in `json`",
            "GetThing: AccessPolicy looks like JSON, and is not in `json`"
        ]
    );
    rules.plan.list[0].json.push("Things.AccessPolicy".into());
    assert_eq!(forgotten::problems(&model, &rules).len(), 1);
}
