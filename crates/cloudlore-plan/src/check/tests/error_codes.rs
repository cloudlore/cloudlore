//! The error codes that mean a missing setting.

use super::*;

#[test]
fn unknown_error_codes_are_warnings() {
    let warnings = |call: &str, code: &str| {
        let from = format!("call = \"{call}\"");
        let plan = plan().replacen(&from, &format!("{from}\nnot_set = ['{code}']"), 1);
        inputs::warnings(&service("awsJson1_1"), &rules(&plan))
    };
    assert_eq!(
        warnings("ListThings", "Missing"),
        ["ListThings: not_set: the model does not list the error Missing"]
    );
    assert!(warnings("ListThings", "Gone").is_empty());
    // The model lists no errors for this one.
    assert!(warnings("GetThing", "Missing").is_empty());
}

#[test]
fn every_error_code_is_explained() {
    let check = |plan: &str, fixes: &str| {
        inputs::codes(
            "x",
            &toml::from_str(plan).unwrap(),
            &toml::from_str(fixes).unwrap(),
        )
    };
    let plan = "[[detail]]\ncall = 'GetThing'\nnot_set = ['NoSuchBucket']";
    let fix =
        |code: &str| format!("[[not_set]]\ncall = 'x:GetThing'\ncode = '{code}'\nreason = 'A'");
    assert_eq!(
        check(plan, ""),
        ["GetThing: not_set: NoSuchBucket is not explained in rules/fixes/inputs.toml"]
    );
    assert!(check(plan, &fix("NoSuchBucket")).is_empty());
    assert_eq!(check(plan, &fix("NoSuchPolicy")).len(), 2);
    // An explanation for one of two answers says nothing about the other.
    let ram = format!("{}\nsave_as = 'Other'", fix("NoSuchBucket"));
    assert_eq!(check(plan, &ram).len(), 2);
    assert!(check(&format!("{plan}\nsave_as = 'Other'"), &ram).is_empty());
}

#[test]
fn failures_are_never_a_missing_setting() {
    for code in [
        "AccessDenied",
        "ThrottlingException",
        "ExpiredToken",
        "InternalFailure",
        "ServiceUnavailable",
        "ValidationException",
    ] {
        let to = format!("call = \"GetThing\"\nnot_set = ['{code}']");
        assert_eq!(
            changed("call = \"GetThing\"", &to),
            [format!(
                "GetThing: not_set: {code} is a failure, and not a missing setting"
            )]
        );
    }
    let to = "call = \"GetThing\"\nnot_set = ['NoSuchPolicy']";
    assert!(changed("call = \"GetThing\"", to).is_empty());
}

#[test]
fn a_missing_resource_is_not_a_missing_setting() {
    let check = |errors: &[&str]| {
        let mut model = service("awsJson1_1");
        let call = model.calls.iter_mut().find(|c| c.name == "GetThing");
        call.unwrap().errors = errors.iter().map(|&error| error.into()).collect();
        let to = "call = \"GetThing\"\nnot_set = ['ResourceNotFoundException']";
        let plan = plan().replacen("call = \"GetThing\"", to, 1);
        inputs::problems(&model, &rules(&plan))
    };
    let general = "ResourceNotFoundException";
    assert!(check(&[general]).is_empty());
    assert_eq!(check(&[general, "PolicyNotFoundException"]).len(), 1);
}
