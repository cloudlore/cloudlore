//! Paths into the answers: in the plan, its links, summaries and `[[also]]`.

use super::*;

#[test]
fn wrong_paths_in_the_plan_are_problems() {
    for (from, to, expected) in [
        (
            "items = \"Things\"",
            "items = \"Thing\"",
            "ListThings: items: the answer has no `Thing`",
        ),
        (
            "name = \"ThingId\"",
            "name = \"Id\"",
            "ListThings: name: `Things` has no `Id`",
        ),
        (
            "name = \"ThingId\"",
            "name = \"Env\"",
            "ListThings: name: `Things.Env` is not a text",
        ),
        (
            "arn = \"Arn\"",
            "arn = \"ARN\"",
            "ListThings: arn: `Things` has no `ARN`",
        ),
        (
            "refs = [\"ThingId\"]",
            "gaps = [\"Error\"]",
            "ListThings: gaps: `Things` has no `Error`",
        ),
        (
            "refs = [\"ThingId\"]",
            "left_behind = [\"Error\"]",
            "ListThings: left_behind: `Things` has no `Error`",
        ),
        (
            "refs = [\"ThingId\"]",
            "tags = \"Tags\"",
            "ListThings: tags: `Things` has no `Tags`",
        ),
        (
            "refs = [\"ThingId\"]",
            "title = \"Rules[Key=Name]\"",
            "ListThings: title: nothing can match `Rules[Key=Name]`",
        ),
        (
            "json = [\"Things.Doc\"]",
            "json = [\"Doc\"]",
            "ListThings: json: the answer has no `Doc`",
        ),
        (
            "ThingId = \"ThingId\"",
            "ThingId = \"Id\"",
            "GetThing: input ThingId, from type `thing`: `Things` has no `Id`",
        ),
        (
            "more = \"More\"",
            "more = \"IsMore\"",
            "ListThings: paging: the answer has no field IsMore at the top",
        ),
    ] {
        assert_eq!(changed(from, to), [expected], "{to}");
    }
}

#[test]
fn templates_and_the_item_itself_are_not_looked_up() {
    let nothing: [&str; 0] = [];
    let template = "arn = \"arn:aws:x:{region}:{account}:thing/{name}\"";
    assert_eq!(changed("arn = \"Arn\"", template), nothing);
    assert_eq!(changed("arn = \"Arn\"", "gaps = [\".\"]"), nothing);
}

#[test]
fn a_type_that_nothing_finds_is_a_problem() {
    let found = changed("type = \"thing\"\nbind", "type = \"thingy\"\nbind");
    assert!(
        found.contains(&"GetThing: no call finds resources of type `thingy`".to_string()),
        "{found:?}"
    );
}

#[test]
fn link_and_summary_paths_start_with_a_call_and_go_on_in_the_item() {
    let link = |field: &str| {
        let text = format!("[[link]]\ntype = 'thing'\nkind = 'mentions'\nfield = '{field}'");
        with_rules(|rules| rules.links = toml::from_str(&text).unwrap())
    };
    for good in [
        "ListThings.ThingId",
        "GetThing.Rules",
        "ListThings.Doc.Statement[Effect=Allow].Resource",
    ] {
        assert!(link(good).is_empty(), "{good}");
    }
    assert_eq!(
        link("ListThings.Things.ThingId"),
        ["links: ListThings.Things.ThingId: `Things` has no `Things`"]
    );
    // Only the entry for the list says that `Doc` holds JSON.
    assert_eq!(
        link("GetThing.Doc.Statement"),
        ["links: GetThing.Doc.Statement: `Doc` has no `Statement`"]
    );
    assert_eq!(
        link("GetThings.ThingId"),
        ["links: GetThings.ThingId: the plan has no call GetThings for type `thing`"]
    );
    let summary = "[[summary]]\ntype = 'thing'\nfields = ['ListThings.ThingId', 'ListThings.Id']";
    assert_eq!(
        with_rules(|rules| rules.summary = toml::from_str(summary).unwrap()),
        ["summary: ListThings.Id: `Things` has no `Id`"]
    );
}

#[test]
fn also_needs_a_field_that_exists() {
    let check = |field: &str| {
        let also = format!("[[also]]\ntype = 'other'\nfrom = 'thing'\nfield = '{field}'");
        with_rules(|rules| rules.plan = toml::from_str(&(plan() + &also)).unwrap())
    };
    assert!(check("ListThings.Arn").is_empty());
    assert_eq!(
        check("ListThings.OtherArn"),
        ["[[also]] ListThings.OtherArn: `Things` has no `OtherArn`"]
    );
}

#[test]
fn another_part_of_an_arn_has_to_be_there() {
    let link = |with: &str| {
        let text = format!(
            "[[link]]\ntype = 'thing'\nkind = 'watches'\nfield = 'GetThing.Env.Value'\n{with}"
        );
        with_rules(|rules| rules.links = toml::from_str(&text).unwrap())
    };
    let good = "arn = 'arn:aws:x:::{with}/{}'\nwith = { at = 'GetThing.Env', field = 'Name' }";
    let nothing: [&str; 0] = [];
    assert_eq!(link(good), nothing);
    for (from, to, why) in [
        (
            "'Name'",
            "'Nam'",
            "links: with GetThing.Env.Nam: `Env` has no `Nam`",
        ),
        (
            "GetThing.Env",
            "GetThing.Extra",
            "links: GetThing.Env.Value: with: it does not start with GetThing.Extra",
        ),
        (
            "{with}/",
            "",
            "links: GetThing.Env.Value: with: the ARN has no {with}",
        ),
    ] {
        assert_eq!(link(&good.replace(from, to)), [why]);
    }
    for (rule, why) in [
        ("or_names = ['a']", "or_names needs names"),
        (
            "names = 'thing'\narn = 'arn:aws:x:::{}'",
            "names and arn cannot be together",
        ),
        ("arn = 'arn:aws:x:::a'", "the ARN has no {}"),
        (
            "arn = 'arn:aws:x:::{parent}/{}'",
            "{parent}: no list for this type has a parent_link",
        ),
        (
            "arn = 'arn:aws:x:::{}'\nbelow = true",
            "below looks for a ref, so names and arn do nothing",
        ),
        (
            "named_by = { at = 'GetThing.Env', key = '{Name}' }",
            "named_by needs names",
        ),
        (
            "names = 'thing'\nnamed_by = { at = 'GetThing.Env', key = 'Name' }",
            "named_by: the key has no field",
        ),
        (
            "names = 'thing'\narn = '{nam}'\nnamed_by = { at = 'GetThing.Env', key = '{Name}' }",
            "nothing gives a value for {nam}",
        ),
        (
            "arn = 'arn:aws:x:{reigon}:{account}:{}'",
            "nothing gives a value for {reigon}",
        ),
        (
            "arn = 'arn:aws:x:REGION:{account}:{}'",
            "an ARN needs {region}, not a fixed one",
        ),
        (
            "arn = 'arn:aws:x:{account}:{}'",
            "arn:aws:x:{account}:{} is not an ARN",
        ),
        (
            &good.replace(" }", ", or_arn = 'arn:aws:x:::a' }"),
            "with: or_arn has no {}",
        ),
    ] {
        assert_eq!(link(rule), [format!("links: GetThing.Env.Value: {why}")]);
    }
    for good in [
        "arn = 'arn:aws:x:::on/{name}'",
        "below = true",
        "names = 'thing'\narn = 'x:{}'\nnamed_by = { at = 'GetThing.Env', key = 'x:{Name}' }",
    ] {
        assert_eq!(link(good), nothing);
    }
    let without = "arn = 'arn:aws:x:::{with}/{}'";
    assert_eq!(
        link(without),
        ["links: GetThing.Env.Value: nothing gives a value for {with}"]
    );
}

/// There, `{region}` is the word `global`.
#[test]
fn a_global_plan_has_a_fixed_region_in_its_arns() {
    let nothing: [&str; 0] = [];
    let in_global = |region: &str| {
        let text = format!(
            "[[link]]\ntype = 'thing'\nkind = 'watches'\nfield = 'GetThing.Env.Value'\n\
             arn = 'arn:aws:x:{region}:{{account}}:{{}}'"
        );
        with_rules(|rules| {
            rules.plan.global = true;
            rules.links = toml::from_str(&text).unwrap();
        })
    };
    assert_eq!(in_global("us-east-1"), nothing);
    assert_eq!(
        in_global("{region}"),
        ["links: GetThing.Env.Value: a global plan has no {region}"]
    );
}
