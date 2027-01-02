//! The service and its ARNs have to look like those of AWS.

use super::*;

#[test]
fn an_arn_template_only_names_what_is_known() {
    let template = |inside: &str| format!("arn = \"arn:aws:x:{{region}}::{inside}\"");
    assert!(changed("arn = \"Arn\"", &template("{name}")).is_empty());
    assert_eq!(
        changed("arn = \"Arn\"", &template("{name}/{Parent}")),
        ["ListThings: arn: nothing gives a value for {Parent}"]
    );
}

#[test]
fn an_owner_in_an_arn_needs_a_field() {
    let arn = "arn = \"arn:aws:x:{region}:{owner}:thing/{name}\"";
    assert_eq!(
        changed("arn = \"Arn\"", arn),
        ["ListThings: type `thing`: {owner} needs `owner`"]
    );
    assert!(changed("arn = \"Arn\"", &format!("{arn}\nowner = \"ThingId\"")).is_empty());
}

#[test]
fn the_service_has_to_match_the_model() {
    let mut model = service("awsJson1_1");
    model.root = model::Root {
        version: Some("2020-01-01".into()),
        target: "Things".into(),
        json_version: Some("1.1"),
        signing_name: Some("things".into()),
        host: Some("things.{region}.amazonaws.com".into()),
    };
    let good = "signing_name = 'things'\nhost = 'things.{region}.amazonaws.com'\n\
                global = false\n[protocol]\nformat = 'aws_json'\nversion = '1.1'\ntarget = 'Things'\n";
    let check = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        service::problems(&model, &rules(&good.replacen(from, to, 1)).plan)
    };
    assert!(check("", "").is_empty());
    for (from, to, what) in [
        (
            "signing_name = 'things'",
            "signing_name = 'x'",
            "signing_name",
        ),
        ("host = 'things.", "host = 'x.", "host"),
        ("global = false", "global = true", "global"),
        ("aws_json", "aws_query", "format"),
        ("'1.1'", "'1.0'", "version"),
        ("'Things'", "'Other'", "target"),
    ] {
        let found = check(from, to);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with(&format!("{what} is `")), "{found:?}");
    }
}

#[test]
fn arns_have_to_look_like_those_of_aws() {
    let mut model = service("awsJson1_1");
    model.service = "ecs".into();
    model.iam_prefix = "ecs".into();
    let check = |arn: &str, fixes: &str| {
        let plan = format!("[[list]]\ncall = 'ListThings'\ntype = 'cluster'\n{arn}");
        let mut rules = rules(&plan);
        rules.fixes = toml::from_str(fixes).unwrap();
        arns::problems(&model, &rules)
    };
    let good = "arn = 'arn:aws:ecs:{region}:{account}:cluster/{name}'";
    let wrong = "arn = 'arn:aws:ecs:{region}:{account}:clusters/{name}'";
    let like = "arn = 'Arn'\narn_like = 'arn:aws:ecs:{region}:{account}:cluster/{name}'";
    let fix = "[[arn]]\ntype = 'ecs/cluster'\nreason = 'Fine.'";
    assert!(check(good, "").is_empty());
    assert!(check(like, "").is_empty());
    assert!(check(wrong, fix).is_empty());
    assert_eq!(
        check(wrong, ""),
        ["type `cluster`: AWS has no ARN like arn:aws:ecs:{region}:{account}:clusters/{name}"]
    );
    assert_eq!(check("arn = 'Arn'", ""), ["type `cluster` needs arn_like"]);
    for (from, to) in [
        ("{region}:{account}", "{account}:{region}"),
        ("{region}", ""),
        ("{account}", ""),
        ("{account}", "{name}"),
    ] {
        assert_eq!(check(&good.replace(from, to), "").len(), 1, "{to}");
    }
    assert!(check(&good.replace("{account}", "{owner}"), "").is_empty());
    assert_eq!(
        check(&format!("{good}\nowner = 'Doc'"), ""),
        ["type `cluster`: its ARN needs {owner}"]
    );
    assert_eq!(
        check("", fix),
        ["rules/fixes/inputs.toml explains ecs/cluster, but it has no ARN"]
    );
    assert_eq!(
        check(good, fix),
        ["rules/fixes/inputs.toml explains ecs/cluster, but its ARN fits"]
    );
}
