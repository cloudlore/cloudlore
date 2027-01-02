//! Tests of the plan checker, on a small service.

mod answer_paths;
mod error_codes;
mod filters;
mod forgotten_fields;
mod hidden;
mod mentioned_calls;
mod paging;
mod requests;
mod service_and_arns;
mod whole_run;
mod xml_answers;

use super::*;
use crate::model::from_json;
use serde_json::json;

/// A small service with a paged list, a call for the details and an odd filter.
fn service(protocol: &str) -> Model {
    let text = |traits: serde_json::Value| json!({"target": "x#Text", "traits": traits});
    let http = |uri: &str| json!({"method": "GET", "uri": uri});
    from_json(
        "x",
        json!({"shapes": {
            "x#Svc": {"type": "service", "traits": {format!("aws.protocols#{protocol}"): {}}},
            "x#ListThings": {"type": "operation",
                "input": {"target": "x#ListIn"}, "output": {"target": "x#ListOut"},
                "errors": [{"target": "x#Gone"}],
                "traits": {
                    "smithy.api#http": http("/things/?x-id=ListThings"),
                    "smithy.api#paginated": {"inputToken": "Next", "outputToken": "Next"}
                }},
            "x#ListIn": {"type": "structure", "members": {
                "Next": text(json!({"smithy.api#httpQuery": "next"})),
                "Size": text(json!({"smithy.api#httpQuery": "size"})),
                "MaxResults": {"target": "smithy.api#Integer", "traits": {
                    "smithy.api#httpQuery": "most",
                    "smithy.api#documentation": "This value can be between 1 and <code>1,000</code>."}}
            }},
            "x#ListOut": {"type": "structure", "members": {
                "Things": {"target": "x#Things"},
                "More": {"target": "x#Text"},
                "Next": text(json!({"smithy.api#xmlName": "NextOne"}))
            }},
            "x#GetThing": {"type": "operation",
                "input": {"target": "x#GetIn"}, "output": {"target": "x#Thing"},
                "traits": {"smithy.api#http": http("/things/{ThingId}?info")}},
            "x#GetIn": {"type": "structure", "members": {
                "ThingId": text(json!({"smithy.api#required": {}, "smithy.api#httpLabel": {},
                    "smithy.api#documentation": "Takes up to 10."})),
                "Sender": {"target": "x#OwnerId",
                    "traits": {"smithy.api#httpHeader": "x-owner"}}
            }},
            "x#Things": {"type": "list", "member": {"target": "x#Thing",
                "traits": {"smithy.api#xmlName": "Thing"}}},
            "x#Thing": {"type": "structure", "members": {
                "ThingId": {"target": "x#Text"},
                "Arn": {"target": "x#Text"},
                "Doc": {"target": "x#Text"},
                "Extra": {"target": "x#Extra"},
                "Env": {"target": "x#Env"},
                "Test": {"target": "x#Test"},
                "Rules": {"target": "x#Rules",
                    "traits": {"smithy.api#xmlName": "Rule", "smithy.api#xmlFlattened": {}}}
            }},
            "x#Env": {"type": "structure", "traits": {"smithy.api#sensitive": {}}, "members": {
                "Name": {"target": "x#Text"}, "Value": {"target": "x#Text"}
            }},
            "x#Test": {"type": "structure", "members": {
                "Text": {"target": "x#Text"}, "Not": {"target": "x#Test"}, "All": {"target": "x#Tests"}
            }},
            "x#Tests": {"type": "list", "member": {"target": "x#Test"}},
            "x#Rules": {"type": "list", "member": {"target": "x#Text"}},
            "x#Extra": {"type": "map", "key": {"target": "x#Text"}, "value": {"target": "x#Text"}},
            "x#Gone": {"type": "structure"},
            "x#OwnerId": {"type": "string"},
            "x#Text": {"type": "string"}
        }}),
    )
}

const LIST: &str = r#"
[[list]]
call = "ListThings"
paging = { input = "Next", output = "Next", more = "More" }
json = ["Things.Doc"]
[[list.find]]
type = "thing"
items = "Things"
name = "ThingId"
arn = "Arn"
refs = ["ThingId"]
"#;
const DETAIL: &str = r#"
[[detail]]
call = "GetThing"
type = "thing"
bind = { ThingId = "ThingId" }
"#;
const HIDE: &str = r#"
[[hide]]
type = "thing"
field = "ListThings.Env"
[[hide]]
type = "thing"
field = "GetThing.Env"
"#;
const ALLOWED: &str = "[[call]]\nname = 'x:ListThings'\n[[call]]\nname = 'x:GetThing'";

fn rules(plan: &str) -> Rules {
    Rules {
        plan: toml::from_str(plan).unwrap(),
        sensitive: toml::from_str(HIDE).unwrap(),
        allowlist: Some(toml::from_str(ALLOWED).unwrap()),
        ..Rules::default()
    }
}

fn plan() -> String {
    format!("{LIST}{DETAIL}")
}

/// The problems of the usual plan after one change.
fn changed(from: &str, to: &str) -> Vec<String> {
    let plan = plan();
    assert!(plan.contains(from), "{from}");
    check(&service("awsJson1_1"), &rules(&plan.replacen(from, to, 1)))
}

fn with_rules(change: impl Fn(&mut Rules)) -> Vec<String> {
    let mut rules = rules(&plan());
    change(&mut rules);
    check(&service("awsJson1_1"), &rules)
}

#[test]
fn a_correct_plan_passes() {
    let nothing: [&str; 0] = [];
    assert_eq!(changed("", ""), nothing);
}
