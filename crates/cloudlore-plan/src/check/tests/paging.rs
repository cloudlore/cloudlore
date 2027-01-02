//! Paging has to be the one in the model, and use all of it.

use super::*;

/// cloudlore calls an answer broken if it has no list, but a field that the plan does not know.
#[test]
fn every_field_next_to_a_list_has_to_be_known() {
    let paging = "paging = { input = \"Next\", output = \"Next\", more = \"More\" }";
    let without = "paging = { input = \"Next\", output = \"Next\" }";
    assert_eq!(
        changed(paging, without),
        ["ListThings: More is missing in `other_fields`"]
    );
    let nothing: [&str; 0] = [];
    let known = format!("{without}\nother_fields = [\"More\"]");
    assert_eq!(changed(paging, &known), nothing);
    for other in ["More", "Mor", "Things"] {
        let more = format!("{paging}\nother_fields = [\"{other}\"]");
        let expected = format!("ListThings: other_fields: {other} is not needed");
        assert_eq!(changed(paging, &more), [expected]);
    }
    // A detail call with pages. Only this check, because others want more of such a call.
    let detail = |more: &str| {
        let detail = format!(
            "[[detail]]\ncall = \"ListThings\"\ntype = \"thing\"\n{paging}\n{more}\n[[detail]]"
        );
        let plan = plan().replacen("[[detail]]", &detail, 1);
        inputs::problems(&service("awsJson1_1"), &rules(&plan))
    };
    assert_eq!(detail(""), ["ListThings: it has pages, but no `list`"]);
    assert_eq!(detail("list = \"Things\""), nothing);
    assert_eq!(
        detail("list = \"Thing\""),
        ["ListThings: list: the answer has no Thing at the top"]
    );
}

#[test]
fn more_paging_inputs_must_exist() {
    let paging = |also: &str| format!("more = \"More\", also = {{ {also} }} }}");
    assert!(changed("more = \"More\" }", &paging("Size = \"More\"")).is_empty());
    assert_eq!(
        changed("more = \"More\" }", &paging("Sise = \"More\"")).len(),
        1
    );
    assert_eq!(
        changed("more = \"More\" }", &paging("Size = \"Mode\"")).len(),
        1
    );
}

#[test]
fn paging_must_be_the_one_in_the_model() {
    let paging = "paging = { input = \"Next\", output = \"Next\", more = \"More\" }";
    assert_eq!(
        changed(paging, ""),
        ["ListThings: it is paged by Next and Next, but the plan has no `paging`"]
    );
    assert_eq!(
        changed(paging, "paging = { input = \"Size\", output = \"Next\" }"),
        ["ListThings: paging uses Size and Next, but the model says Next and Next"]
    );
}

#[test]
fn paging_uses_every_field_about_the_next_page() {
    let mut model = service("awsJson1_1");
    let out = model.shapes.get_mut("x#ListOut").unwrap();
    let more = out.members.iter().find(|(name, _)| *name == "More");
    let more = more.unwrap().1.clone();
    out.members.insert("NextKind".into(), more);
    assert_eq!(
        inputs::problems(&model, &rules(&plan())),
        ["ListThings: paging: it does not use NextKind"]
    );
    let more = "more = \"More\"";
    let also = plan().replacen(
        more,
        &format!("{more}, also = {{ Size = \"NextKind\" }}"),
        1,
    );
    assert!(inputs::problems(&model, &rules(&also)).is_empty());
}

#[test]
fn paging_that_the_model_does_not_mark_is_needed_too() {
    let mut model = service("awsJson1_1");
    let call = model.calls.iter_mut().find(|c| c.name == "ListThings");
    call.unwrap().paging = model::Paging::Unmarked(vec!["Next".into()]);
    let paging = "paging = { input = \"Next\", output = \"Next\", more = \"More\" }";
    assert!(inputs::problems(&model, &rules(&plan())).is_empty());
    assert_eq!(
        inputs::problems(&model, &rules(&plan().replacen(paging, "", 1))),
        ["ListThings: it has Next, but the plan has no `paging`"]
    );
}

/// Firehose says that there is more, but has no token to ask for it.
#[test]
fn a_field_that_says_there_is_more_is_read() {
    let mut model = service("awsJson1_1");
    let out = model.shapes.get_mut("x#ListOut").unwrap();
    let more = out.members.remove("More").unwrap();
    out.members.insert("HasMoreThings".into(), more);
    let old = "paging = { input = \"Next\", output = \"Next\", more = \"More\" }";
    let with = |more: &str| {
        let plan = plan().replacen(
            old,
            &format!("{}\n{more}", old.replace(", more = \"More\"", "")),
            1,
        );
        inputs::problems(&model, &rules(&plan))
    };
    assert_eq!(
        with("other_fields = [\"HasMoreThings\"]"),
        ["ListThings: nothing reads HasMoreThings, which says that there is more"]
    );
    assert!(with("has_more = \"HasMoreThings\"").is_empty());
    assert_eq!(with("has_more = \"HasMore\"").len(), 1);
    // Then it needs no paging, unless the model says how it works.
    let plan = plan().replacen(
        old,
        "has_more = \"HasMoreThings\"\nother_fields = [\"Next\"]",
        1,
    );
    assert_eq!(inputs::problems(&model, &rules(&plan)).len(), 1);
    let call = model.calls.iter_mut().find(|c| c.name == "ListThings");
    call.unwrap().paging = model::Paging::Unmarked(vec!["Next".into()]);
    assert!(inputs::problems(&model, &rules(&plan)).is_empty());
}
