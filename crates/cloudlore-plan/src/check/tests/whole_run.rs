//! The whole check, on a small folder with one mistake in one file.

use super::*;

/// Runs the whole check on a small folder, after one change in one file.
fn run_with(name: &str, file: &str, from: &str, to: &str) -> Vec<String> {
    let model = json!({"shapes": {
        "x#Things": {"type": "service", "version": "2020-01-01", "traits": {
            "aws.protocols#awsJson1_1": {},
            "aws.auth#sigv4": {"name": "ecs"},
            "smithy.rules#endpointTests": {"testCases": [{
                "params": {"Region": "us-east-1", "UseFIPS": false},
                "expect": {"endpoint": {"url": "https://ecs.us-east-1.amazonaws.com"}}}]}}},
        "x#ListClusters": {"type": "operation",
            "input": {"target": "x#In"}, "output": {"target": "x#Out"}},
        "x#In": {"type": "structure", "members": {
            "includeOld": {"target": "smithy.api#Boolean"},
            "place": {"target": "smithy.api#String"},
            "size": {"target": "smithy.api#Integer"}}},
        "x#Out": {"type": "structure", "members": {"clusters": {"target": "x#Clusters"}}},
        "x#Clusters": {"type": "list", "member": {"target": "x#Cluster"}},
        "x#Cluster": {"type": "structure", "members": {
            "name": {"target": "smithy.api#String"},
            "tags": {"target": "x#Tags"}}},
        "x#Tags": {"type": "map", "key": {"target": "smithy.api#String"},
            "value": {"target": "smithy.api#String"}},
        "x#DescribeServices": {"type": "operation", "output": {"target": "x#Other"}},
        "x#Other": {"type": "structure", "members": {"text": {"target": "x#Text"}}},
        "x#Text": {"type": "string", "traits": {"a#harmless": {}}}
    }});
    let plan = "signing_name = 'ecs'\nhost = 'ecs.{region}.amazonaws.com'\n\
        [protocol]\nformat = 'aws_json'\nversion = '1.1'\ntarget = 'Things'\n\
        [[list]]\ncall = 'ListClusters'\ninput = { includeOld = true }\n\
        [[list.find]]\ntype = 'cluster'\nitems = 'clusters'\nname = 'name'\ntags = 'tags'\n\
        arn = 'arn:aws:ecs:{region}:{account}:cluster/{name}'\n\
        [[also]]\ntype = 'other'\nfrom = 'ecs/cluster'\nfield = 'ListClusters.name'\n\
        [[skip]]\ncall = 'DescribeServices'\nreason = 'Not needed.'\n";
    let files = [
        ("models/ecs.json", model.to_string()),
        ("rules/plan/ecs.toml", plan.to_string()),
        ("rules/links/ecs.toml", String::new()),
        ("rules/sensitive/ecs.toml", String::new()),
        ("rules/summary/ecs.toml", String::new()),
        (
            "rules/allowlist/ecs.toml",
            "[[call]]\nname = 'ecs:ListClusters'".to_string(),
        ),
        ("rules/fixes/inputs.toml", String::new()),
        (
            "rules/plan/sts.toml",
            "[[list]]\ncall = 'GetCallerIdentity'\n".to_string(),
        ),
    ];
    let mut files = files.to_vec();
    if name.starts_with("part") {
        let part = "name = 'ecs'\nsigning_name = 'ecs'\nhost = 'ecs.us-east-1.amazonaws.com'\n\
            global = true\n[protocol]\nformat = 'aws_json'\nversion = '1.1'\ntarget = 'Things'\n\
            [[rate]]\ncalls = ['ListClusters']\nper_second = 5\n\
            [[list]]\ncall = 'ListClusters'\ninput = { includeOld = true, place = 'world' }\n\
            [[list.find]]\ntype = 'cluster'\nitems = 'clusters'\nname = 'name'\ntags = 'tags'\n\
            arn = 'arn:aws:ecs:us-east-1:{account}:cluster/{name}'\n";
        files.push(("rules/plan/ecs-global.toml", part.to_string()));
        let rate = "[[rate]]\ncalls = ['ListClusters']\nper_second = 5\n[[list]]";
        files[1].1 = plan
            .replacen("[[list]]", rate, 1)
            .replace("includeOld = true", "includeOld = true, place = 'region'");
        files[6].1 = "[[input]]\ncall = 'ecs:ListClusters'\ninput = 'place'\n\
            sends = ['region', 'world']\nreason = 'One plan for each.'"
            .to_string();
    }
    let folder = std::env::temp_dir().join(format!("cloudlore-plan-{}-{name}", std::process::id()));
    for (path, text) in files {
        let text = if path == file {
            assert!(text.contains(from), "{from}");
            text.replacen(from, to, 1)
        } else {
            text
        };
        let path = folder.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    if name == "no-plan" {
        let models = folder.join("models");
        std::fs::copy(models.join("ecs.json"), models.join("sqs.json")).unwrap();
    }
    let outcome = run(&folder.join("models"), &folder.join("rules"));
    std::fs::remove_dir_all(&folder).unwrap();
    outcome.unwrap().problems
}

/// The name of the case, the file to change, the text to replace and its replacement, and a part of
/// the problem that has to be found.
type Case<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str);

fn each_is_found(cases: &[Case<'_>]) {
    for &(name, file, from, to, expected) in cases {
        let found = run_with(name, file, from, to);
        assert!(
            found.iter().any(|text| text.contains(expected)),
            "{name}: {found:?}"
        );
    }
}

/// Each check has its own tests. This one fails if nobody calls it.
#[test]
fn every_check_is_part_of_the_run() {
    let nothing: [&str; 0] = [];
    assert_eq!(run_with("ok", "rules/plan/ecs.toml", "", ""), nothing);
    let plan = "rules/plan/ecs.toml";
    each_is_found(&[
        (
            "calls",
            plan,
            "[[skip]]\ncall = 'DescribeServices'\nreason = 'Not needed.'\n",
            "",
            "DescribeServices is in the model",
        ),
        (
            "paths",
            plan,
            "name = 'name'",
            "name = 'nam'",
            "has no `nam`",
        ),
        (
            "hide",
            "rules/sensitive/ecs.toml",
            "",
            "[[hide]]\ntype = 'cluster'\nfield = 'ListClusters.x'",
            "sensitive: hide",
        ),
        (
            "route",
            plan,
            "input = {",
            "http = 'GET /'\ninput = {",
            "only for REST",
        ),
        (
            "values",
            plan,
            "includeOld = true",
            "includeOld = 'yes'",
            "says boolean",
        ),
        (
            "left-out",
            plan,
            "includeOld = true",
            "includeOld = false",
            "includeOld is not sent",
        ),
        (
            "allowed",
            "rules/allowlist/ecs.toml",
            "ListClusters",
            "ListOther",
            "not in rules/allowlist",
        ),
        (
            "xml",
            plan,
            "target = 'Things'\n",
            "target = 'Things'\nrepeated = ['a']\n",
            "not used for this format",
        ),
        ("tags", plan, "tags = 'tags'\n", "", "has no tags"),
        (
            "codes",
            plan,
            "input = {",
            "not_set = ['NoSuchThing']\ninput = {",
            "NoSuchThing is not explained",
        ),
    ]);
}

#[test]
fn checks_of_the_service_and_between_files_are_part_of_the_run() {
    let plan = "rules/plan/ecs.toml";
    let fixes = "rules/fixes/inputs.toml";
    each_is_found(&[
        ("reason", plan, "'Not needed.'", "''", "the reason is empty"),
        (
            "signing",
            plan,
            "signing_name = 'ecs'",
            "signing_name = 'x'",
            "signing_name is",
        ),
        ("host", plan, "host = 'ecs.", "host = 'x.", "host is"),
        ("version", plan, "'1.1'", "'1.0'", "version is"),
        (
            "arns",
            plan,
            "cluster/{name}",
            "clusters/{name}",
            "AWS has no ARN like",
        ),
        (
            "also",
            plan,
            "'ListClusters.name'",
            "'ListClusters.nam'",
            "[[also]]",
        ),
        (
            "twice",
            plan,
            "[[skip]]",
            "[[join]]\ncall = 'A'\n[[join]]\ncall = 'A'\n[[skip]]",
            "needs save_as",
        ),
        (
            "names",
            "rules/links/ecs.toml",
            "",
            "[[link]]\ntype = 'cluster'\nfield = 'ListClusters.name'\nnames = 'sqs/queue'",
            "no plan finds a sqs/queue",
        ),
        (
            "no-plan",
            plan,
            "",
            "",
            "sqs: there is a model, but no plan",
        ),
        (
            "secrets",
            "models/ecs.json",
            "a#harmless",
            "smithy.api#sensitive",
            "policy/allow.json allows DescribeServices",
        ),
        (
            "unknown",
            fixes,
            "",
            "[[input]]\ncall = 'ecs:ListNone'\ninput = 'a'\nreason = 'A'",
            "the models do not have it",
        ),
        (
            "no-model",
            "rules/plan/sts.toml",
            "GetCallerIdentity'",
            "GetCallerIdentity'\nnot_set = ['AccessDenied']",
            "sts: GetCallerIdentity: not_set",
        ),
    ]);
}

#[test]
fn checks_of_hidden_use_are_part_of_the_run() {
    let plan = "rules/plan/ecs.toml";
    each_is_found(&[
        (
            "hides-unknown",
            plan,
            "reason = 'Not needed.'",
            "reason = 'Not needed.'\nhides_use = ['ecs/cluster', 'ecs/clusters']",
            "ecs: [[skip]] DescribeServices: hides_use: no plan finds a ecs/clusters",
        ),
        (
            "hides-without-service",
            plan,
            "[[skip]]",
            "[[limit]]\ncall = 'ListClusters'\nreason = 'A.'\nhides_use = ['cluster']\n[[skip]]",
            "ecs: [[limit]] ListClusters: hides_use: no plan finds a cluster",
        ),
        (
            "hides-nothing",
            plan,
            "reason = 'Not needed.'",
            "reason = 'Not needed.'\nhides_use = []",
            "ecs: [[skip]] DescribeServices: hides_use is empty",
        ),
        (
            "hides-twice",
            plan,
            "reason = 'Not needed.'",
            "reason = 'Not needed.'\nhides_use = ['ecs/cluster', 'ecs/cluster']",
            "ecs: [[skip]] DescribeServices: hides_use has ecs/cluster twice",
        ),
        (
            "about-form",
            plan,
            "reason = 'Not needed.'",
            "reason = 'Not needed.'\nhides_use = ['ecs/cluster']\nabout = ['cluster']",
            "ecs: [[skip]] DescribeServices: about: cluster is not a <service>/<type>",
        ),
        (
            "often-alone",
            plan,
            "reason = 'Not needed.'",
            "reason = 'Not needed.'\noften = true",
            "ecs: [[skip]] DescribeServices: about and often need hides_use",
        ),
        (
            "about-differs",
            plan,
            "[[skip]]\ncall = 'DescribeServices'\nreason = 'Not needed.'",
            "[[limit]]\ncall = 'ListClusters'\nreason = 'A.'\nhides_use = ['ecs/cluster']\n\
             [[skip]]\ncall = 'DescribeServices'\nreason = 'A.'\nhides_use = ['ecs/cluster']\n\
             often = true",
            "ecs: [[skip]] DescribeServices: about or often differ from another entry with this reason",
        ),
    ]);
}

#[test]
fn checks_of_what_is_off_and_of_versions_are_part_of_the_run() {
    let plan = "rules/plan/ecs.toml";
    let off = "[list.off]\ncall = 'ListClusters'\nfield = 'name'\nvalue = 'A'\n\
        reason = 'Off.'\n[[list.find]]";
    let version = "[[version]]\ntype = 'cluster'\ncall = 'ListClusters'\nnumber = 'name'\n\
        from = 'ecs/cluster'\nfield = 'ListClusters'\nid = 'name'\nversion = 'name'\n[[skip]]";
    each_is_found(&[
        (
            "off-call",
            plan,
            "[[list.find]]",
            &off.replace("'ListClusters'", "'ListCluster'"),
            "ListClusters: off: ListCluster.name: the plan has no call ListCluster",
        ),
        (
            "off-field",
            plan,
            "[[list.find]]",
            &off.replace("'name'", "'nam'"),
            "ListClusters: off:",
        ),
        (
            "off-reason",
            plan,
            "[[list.find]]",
            &off.replace("'Off.'", "' '"),
            "ListClusters: off: the reason is empty",
        ),
        (
            "version-number",
            plan,
            "[[skip]]",
            &version.replace("'name'\nfrom", "'nam'\nfrom"),
            "ecs: [[version]] ListClusters.nam:",
        ),
        (
            "version-field",
            plan,
            "[[skip]]",
            &version.replace("version = 'name'", "version = 'number'"),
            "ecs: [[version]] ListClusters.number:",
        ),
        (
            "version-id",
            plan,
            "[[skip]]",
            &version.replace("id = 'name'", "id = 'arn'"),
            "ecs: [[version]] ListClusters.arn:",
        ),
        (
            "version-from",
            plan,
            "[[skip]]",
            &version.replace("ecs/cluster", "eks/cluster"),
            "ecs: [[version]]: there is no model or plan for eks",
        ),
    ]);
}

/// It would be wrong in every other region.
#[test]
fn only_a_global_plan_has_a_region_in_its_arns() {
    let plan = "rules/plan/ecs.toml";
    let found = run_with(
        "fixed-region",
        plan,
        "arn:aws:ecs:{region}",
        "arn:aws:ecs:us-east-1",
    );
    let why = "ecs: type `cluster`: only a global plan can have a region in its ARN";
    assert!(found.iter().any(|problem| problem == why), "{found:?}");
    let refs = "name = 'name'\nrefs = ['my-ecs-us-east-1.amazonaws.com/{name}']";
    let found = run_with("fixed-region-ref", plan, "name = 'name'", refs);
    let why = "ecs: type `cluster`: only a global plan can have a region in refs";
    assert!(found.iter().any(|problem| problem == why), "{found:?}");
    let link = "[[link]]\ntype = 'cluster'\nfield = 'ListClusters.name'\nkind = 'x'\n\
        arn = 'arn:aws:ecs:us-east-1:{account}:cluster/{}'";
    let found = run_with("fixed-region-link", "rules/links/ecs.toml", "", link);
    let why = "ecs: links: ListClusters.name: an ARN needs {region}, not a fixed one";
    assert!(found.iter().any(|problem| problem == why), "{found:?}");
}

#[test]
fn a_second_plan_of_a_service_is_checked_like_the_first() {
    let part = "rules/plan/ecs-global.toml";
    let nothing: [&str; 0] = [];
    assert_eq!(run_with("part", part, "", ""), nothing);
    each_is_found(&[
        (
            "part-host",
            part,
            "host = 'ecs.us-east-1",
            "host = 'ecs.us-west-2",
            "ecs-global: host does not fit",
        ),
        (
            "part-region",
            part,
            "global = true",
            "global = false",
            "ecs-global: global does not fit",
        ),
        (
            "part-signing",
            part,
            "signing_name = 'ecs'",
            "signing_name = 'sqs'",
            "ecs-global: signing_name does not fit",
        ),
        (
            "part-target",
            part,
            "target = 'Things'",
            "target = 'Other'",
            "ecs-global: protocol does not fit",
        ),
        (
            "part-path",
            part,
            "items = 'clusters'",
            "items = 'cluster'",
            "has no `cluster`",
        ),
        (
            "part-tags",
            part,
            "tags = 'tags'\n",
            "",
            "ecs-global: ListClusters for `cluster` is not the same",
        ),
        // What the service keeps elsewhere would never be read, and no gap would say so.
        (
            "part-input",
            part,
            "place = 'world'",
            "place = 'region'",
            "ecs-global: it asks for the same as the first plan of this service",
        ),
        (
            "part-other-input",
            part,
            "includeOld = true",
            "includeOld = true, size = 1",
            "ecs-global: ListClusters for `cluster` is not the same",
        ),
        (
            "part-old",
            part,
            "includeOld = true",
            "includeOld = false",
            "ecs-global: ListClusters for `cluster` is not the same",
        ),
        (
            "part-not-set",
            part,
            "[[list.find]]",
            "not_set = ['Gone']\n[[list.find]]",
            "ecs-global: ListClusters for `cluster` is not the same",
        ),
        // The two share one limit.
        (
            "part-rate",
            part,
            "per_second = 5",
            "per_second = 50",
            "ecs-global: rate does not fit",
        ),
        (
            "part-skip",
            part,
            "[[list]]",
            "[[skip]]\ncall = 'X'\nreason = 'Y.'\n[[list]]",
            "ecs-global: [[skip]] belongs in the first plan of this service",
        ),
        // With another name, it is a service of its own.
        (
            "part-name",
            part,
            "name = 'ecs'",
            "name = 'sqs'",
            "ecs-global",
        ),
    ]);
}

#[test]
fn checks_of_rates_and_of_texts_for_reviewers_are_part_of_the_run() {
    let plan = "rules/plan/ecs.toml";
    let rate = "[[rate]]\ncalls = ['ListClusters']\nper_second = 5\n";
    let skip = "[[skip]]";
    let nothing: [&str; 0] = [];
    let good = format!("{rate}{skip}");
    assert_eq!(run_with("rate-good", plan, skip, &good), nothing);
    let twice = format!("{rate}{rate}{skip}");
    let unused = good.replace("ListClusters", "DescribeServices");
    each_is_found(&[
        (
            "rate-twice",
            plan,
            skip,
            &twice,
            "ecs: [[rate]] ListClusters is there twice",
        ),
        (
            "rate-unused",
            plan,
            skip,
            &unused,
            "ecs: [[rate]] DescribeServices: the plan does not call it",
        ),
        (
            "rate-sts",
            "rules/plan/sts.toml",
            "[[list]]",
            &format!("{rate}[[list]]"),
            "sts: [[rate]] ListClusters: the plan does not call it",
        ),
        (
            "about-unknown",
            plan,
            skip,
            "[[limit]]\ncall = 'ListClusters'\nreason = 'A.'\nhides_use = ['ecs/cluster']\n\
             about = ['ecs/clutser']\n[[skip]]",
            "ecs: [[limit]] ListClusters: about: no plan finds a ecs/clutser",
        ),
        (
            "keep-no-reason",
            "rules/sensitive/ecs.toml",
            "",
            "[[keep]]\nfield = 'ListClusters.name'\nreason = ' '",
            "ecs: sensitive: keep ListClusters.name: the reason is empty",
        ),
        (
            "returns-nothing",
            "rules/allowlist/ecs.toml",
            "name = 'ecs:ListClusters'",
            "name = 'ecs:ListClusters'\nreturns = ''",
            "ecs: rules/allowlist: ecs:ListClusters: `returns` is empty",
        ),
    ]);
}
