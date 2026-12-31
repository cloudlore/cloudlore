//! Lists and maps in XML, which the plan has to name.

use super::*;

fn xml(lists: &str) -> Vec<String> {
    let plan = plan().replace("output = \"Next\"", "output = \"NextOne\"");
    let plan = format!("[protocol]\nformat = 'aws_query'\n{lists}\n{plan}");
    check(&service("awsQuery"), &rules(&plan))
}

#[test]
fn xml_lists_must_be_named() {
    let has = |lists: &str, expected: &[&str]| {
        let found = xml(lists);
        for problem in expected {
            assert!(found.iter().any(|p| p == problem), "{problem}: {found:?}");
        }
    };
    assert!(xml("lists = { Things = 'Thing' }\nrepeated = ['Rule']").is_empty());
    has(
        "",
        &[
            "lists: Things = \"Thing\" is missing. ListThings returns it",
            "repeated: Rule is missing. GetThing returns it",
            // The parser would then keep the name of the items.
            "ListThings: name: `Things` has no `ThingId`",
        ],
    );
    has(
        "lists = { Things = 'Item', Other = 'O' }\nrepeated = ['Rule', 'Rules']",
        &[
            "lists: Things says `Item`, but its items in ListThings are called `Thing`",
            "lists: no call we make returns a list Other",
            "repeated: no call we make returns a repeated Rules",
        ],
    );
}

#[test]
fn a_list_with_two_item_names_is_a_warning_and_paths_must_name_the_other_one() {
    let list = |item: &str| {
        json!({"type": "list", "member": {"target": "smithy.api#String",
            "traits": {"smithy.api#xmlName": item}}})
    };
    let model = from_json(
        "x",
        json!({"shapes": {
            "x#Svc": {"type": "service", "traits": {"aws.protocols#awsQuery": {}}},
            "x#GetA": {"type": "operation", "output": {"target": "x#AOut"}},
            "x#GetB": {"type": "operation", "output": {"target": "x#BOut"}},
            "x#AOut": {"type": "structure", "members": {"Roles": {"target": "x#ARoles"}}},
            "x#BOut": {"type": "structure", "members": {"Roles": {"target": "x#BRoles"}}},
            "x#ARoles": list("ARole"),
            "x#BRoles": list("BRole")
        }}),
    );
    let check = |field: &str| {
        let plan = "[protocol]\nlists = { Roles = 'ARole' }\n\
            [[list]]\ncall = 'GetA'\n[[list.find]]\ntype = 'a'\n\
            [[list]]\ncall = 'GetB'\n[[list.find]]\ntype = 'a'";
        let link = format!("[[link]]\ntype = 'a'\nfield = '{field}'");
        let rules = Rules {
            plan: toml::from_str(plan).unwrap(),
            links: toml::from_str(&link).unwrap(),
            ..Rules::default()
        };
        assert_eq!(xml::warnings(&model, &rules).len(), 1);
        check(&model, &rules)
    };
    assert!(check("GetA.Roles").is_empty());
    assert!(check("GetB.Roles.BRole").is_empty());
    assert_eq!(
        check("GetB.Roles"),
        ["links: GetB.Roles: `Roles` is not a text"]
    );
}

#[test]
fn a_list_name_must_not_catch_other_elements() {
    let model = from_json(
        "x",
        json!({"shapes": {
            "x#Svc": {"type": "service", "traits": {"aws.protocols#awsQuery": {}}},
            "x#GetIt": {"type": "operation", "output": {"target": "x#Out"}},
            "x#Out": {"type": "structure", "members": {
                "Tags": {"target": "x#Tags"}, "Inner": {"target": "x#Inner"}}},
            "x#Tags": {"type": "list", "member": {"target": "smithy.api#String",
                "traits": {"smithy.api#xmlName": "Tag"}}},
            "x#Inner": {"type": "structure", "members": {"Tags": {"target": "x#Odd"}}},
            "x#Odd": {"type": "structure", "members": {"Tag": {"target": "smithy.api#String"}}}
        }}),
    );
    let plan = "[protocol]\nlists = { Tags = 'Tag' }\n[[detail]]\ncall = 'GetIt'\ntype = 'a'";
    let rules = Rules {
        plan: toml::from_str(plan).unwrap(),
        ..Rules::default()
    };
    let found = xml::problems(&model, &rules);
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("not a list, but has a field `Tag`"));
}

#[test]
fn maps_in_xml_must_be_named_to_be_read_by_key() {
    let plan = |maps: &str| {
        let protocol = format!("[protocol]\nlists = {{ Things = \"Thing\" }}\nmaps = [{maps}]\n");
        let plan = plan().replacen("arn = \"Arn\"", "arn = \"Extra.Arn\"", 1);
        check(&service("awsQuery"), &rules(&format!("{protocol}{plan}")))
    };
    let about_maps = |maps: &str| {
        let mut found = plan(maps);
        found.retain(|text| text.contains("Extra") || text.contains("maps"));
        found
    };
    assert!(
        about_maps("\"Extra\"").is_empty(),
        "{:?}",
        plan("\"Extra\"")
    );
    assert_eq!(about_maps("").len(), 1);
    assert_eq!(about_maps("\"Extra\", \"Other\"").len(), 1);
}
