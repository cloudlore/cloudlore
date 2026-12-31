//! Works out which call can feed which input. The rules are described in `rules/README.md`,
//! under "How calls are chained".

use std::collections::BTreeMap;

use crate::Error;
use crate::model::{Call, Field, Input, Model, Paging};
use crate::names::{self, Kind};
use crate::policy::Policy;

/// The rules, most reliable first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    SameType = 1,
    SameName = 2,
    SameThing = 3,
    AnyArn = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub rule: Rule,
    pub call: String,
    pub path: String,
}

#[derive(Debug)]
pub enum State {
    Blocked,
    /// Round 0 means that it needs no input. `rule` is the weakest rule it depends on.
    Planned {
        round: usize,
        rule: Option<Rule>,
    },
    /// The inputs that nothing feeds
    Unmatched(Vec<String>),
}

#[derive(Debug)]
pub struct PlannedCall {
    pub call: Call,
    pub state: State,
    pub doubt: Option<String>,
    /// For each required input, the calls that feed it, best first
    pub sources: BTreeMap<String, Vec<Source>>,
    /// Optional inputs that match the ID of a parent resource
    pub traps: Vec<(String, Source)>,
    /// All optional inputs that some other call could feed, including plain filters
    pub loose_matches: usize,
}

#[derive(Debug)]
pub struct Plan {
    pub service: String,
    pub calls: Vec<PlannedCall>,
}

pub fn plan(model: &Model, policy: &Policy) -> Result<Plan, Error> {
    let mut calls: Vec<PlannedCall> = model
        .calls
        .iter()
        .filter(|call| names::is_read_call(&call.name))
        .map(|call| {
            let verdict = policy.judge(&model.iam_prefix, call);
            let needs = required(call).map(|input| input.name.clone()).collect();
            PlannedCall {
                call: call.clone(),
                state: if verdict.blocked {
                    State::Blocked
                } else if required(call).next().is_none() {
                    State::Planned {
                        round: 0,
                        rule: None,
                    }
                } else {
                    State::Unmatched(needs)
                },
                doubt: verdict.doubt,
                sources: BTreeMap::new(),
                traps: Vec::new(),
                loose_matches: 0,
            }
        })
        .collect();
    if calls.is_empty() {
        return Err(Error::Nothing(format!("read calls for {}", model.service)));
    }
    let mut round = 1;
    loop {
        // Rule 4 is the weakest, so it only gets what is left when the others find nothing.
        if run_round(&mut calls, round, false) || run_round(&mut calls, round, true) {
            round += 1;
        } else {
            break;
        }
    }
    let nested: Vec<_> = calls
        .iter()
        .map(|call| nested_sources(call, &calls))
        .collect();
    let traps: Vec<_> = calls.iter().map(|call| find_traps(call, &calls)).collect();
    for ((call, nested), (traps, loose_matches)) in calls.iter_mut().zip(nested).zip(traps) {
        for (input, found) in nested {
            let sources = call.sources.entry(input).or_default();
            sources.retain(|source| !found.contains(source));
            sources.splice(0..0, found);
        }
        call.traps = traps;
        call.loose_matches = loose_matches;
    }
    Ok(Plan {
        service: model.service.clone(),
        calls,
    })
}

fn required(call: &Call) -> impl Iterator<Item = &Input> {
    call.inputs.iter().filter(|input| input.required)
}

/// Tries every unmatched call against the outputs of the calls planned so far.
/// Returns whether anything new was planned.
fn run_round(calls: &mut [PlannedCall], round: usize, any_arn: bool) -> bool {
    let mut found = Vec::new();
    for (index, planned) in calls.iter().enumerate() {
        if !matches!(planned.state, State::Unmatched(_)) {
            continue;
        }
        let mut sources = BTreeMap::new();
        let mut missing = Vec::new();
        for input in required(&planned.call) {
            let matches = find_sources(input, calls, any_arn);
            if matches.is_empty() {
                missing.push(input.name.clone());
            } else {
                sources.insert(input.name.clone(), matches);
            }
        }
        let state = if missing.is_empty() {
            let rule = sources
                .values()
                .filter_map(|found| found.iter().map(|source| source.rule).min())
                .max();
            State::Planned { round, rule }
        } else {
            State::Unmatched(missing)
        };
        found.push((index, state, sources));
    }
    let mut progress = false;
    for (index, state, sources) in found {
        progress |= matches!(state, State::Planned { .. });
        calls[index].state = state;
        calls[index].sources = sources;
    }
    progress
}

/// The calls that can feed an input. Only the most reliable rule that finds something counts,
/// plus calls about the resource itself. `cluster` may appear by that very name in some
/// response, but `ListClusters` is still the place to get all of them.
fn find_sources(input: &Input, calls: &[PlannedCall], any_arn: bool) -> Vec<Source> {
    let mut found = all_matches(input, calls, any_arn);
    if let Some(best) = found.iter().map(|found| found.source.rule).min() {
        found.retain(|found| found.source.rule == best || found.is_origin);
    }
    found.into_iter().map(|found| found.source).collect()
}

struct Match {
    source: Source,
    /// The call is about the resource that the ID belongs to, like `ListClusters` for `cluster`
    is_origin: bool,
    /// The call lists many of them. `ListUsers` finds every user, `GetUser` only one.
    lists_many: bool,
    depth: usize,
}

/// Every call that can feed an input by any rule, the best place to look first.
fn all_matches(input: &Input, calls: &[PlannedCall], any_arn: bool) -> Vec<Match> {
    let mut found = Vec::new();
    for planned in calls {
        if !matches!(planned.state, State::Planned { .. }) {
            continue;
        }
        let name = &planned.call.name;
        let (subject, lists_many) = names::subject(name);
        // One field per call is enough.
        let best = planned
            .call
            .outputs
            .iter()
            .filter_map(|field| Some((match_rule(input, field, name, any_arn)?, field)))
            .map(|(rule, field)| {
                let is_id = names::split(&field.name).1.is_some();
                let is_origin =
                    is_id && rule != Rule::AnyArn && things(field, name).contains(&subject);
                (rule, !is_origin, depth(field), field)
            })
            .min_by_key(|(rule, elsewhere, depth, _)| (*rule, *elsewhere, *depth));
        if let Some((rule, elsewhere, depth, field)) = best {
            found.push(Match {
                source: Source {
                    rule,
                    call: name.clone(),
                    path: field.path.clone(),
                },
                is_origin: !elsewhere,
                lists_many,
                depth,
            });
        }
    }
    found.sort_by_cached_key(|found| {
        let is_list = found.is_origin && found.lists_many;
        let call = found.source.call.clone();
        (
            !found.is_origin,
            !is_list,
            found.source.rule,
            found.depth,
            call,
        )
    });
    found
}

fn depth(field: &Field) -> usize {
    field.path.matches('.').count()
}

fn match_rule(input: &Input, field: &Field, call: &str, any_arn: bool) -> Option<Rule> {
    if !input.simple || names::is_token(&input.name) || names::is_token(&field.name) {
        return None;
    }
    if input.type_name == field.type_name && !names::is_generic_type(&input.type_name) {
        return Some(Rule::SameType);
    }
    if !names::is_generic(&input.name) {
        if input.name.eq_ignore_ascii_case(&field.name) {
            return Some(Rule::SameName);
        }
        let (wanted, wanted_kind) = names::split(&input.name);
        let kind = names::split(&field.name).1;
        // A name cannot stand in for an ARN, unless the input leaves open what it wants.
        let fits = kind.is_some() && (wanted_kind.is_none() || wanted_kind == kind);
        if fits && things(field, call).contains(&wanted) {
            return Some(Rule::SameThing);
        }
    }
    let is_arn = names::split(&field.name).1 == Some(Kind::Arn);
    (any_arn && is_arn && accepts_any_arn(input)).then_some(Rule::AnyArn)
}

/// What an ID in a response may refer to. For a field that is just called `Id`, `Name` or
/// `Arn`, that is the structure it sits in, such as `Bucket`. At the top of a response or of
/// its list of items, it is also the subject of the call: `ListSAMLProviders` returns the ARNs
/// of SAML providers.
fn things(field: &Field, call: &str) -> Vec<String> {
    let (thing, _) = names::split(&field.name);
    if !thing.is_empty() {
        return vec![thing];
    }
    let mut things = vec![names::split(&field.parent).0];
    if depth(field) <= 1 {
        things.push(names::subject(call).0);
    }
    things
}

/// True for inputs such as `ResourceArn`, or a `ResourceName` that is described as an ARN.
fn accepts_any_arn(input: &Input) -> bool {
    let (thing, kind) = names::split(&input.name);
    let any_resource = matches!(thing.as_str(), "resource" | "");
    let mentions_arn = ["ARN", "Amazon Resource Name"]
        .iter()
        .any(|word| input.documentation.contains(word));
    any_resource
        && (kind == Some(Kind::Arn)
            || names::split(&input.type_name).1 == Some(Kind::Arn)
            || mentions_arn)
}

/// Sources that take one of the call's own inputs, such as `ListRolePolicies` for the policy
/// name of `GetRolePolicy`. These beat a call that lists something else of the same type.
fn nested_sources(planned: &PlannedCall, calls: &[PlannedCall]) -> BTreeMap<String, Vec<Source>> {
    let mut result = BTreeMap::new();
    if !matches!(planned.state, State::Planned { .. }) {
        return result;
    }
    for input in required(&planned.call) {
        let mut found = find_sources(input, calls, false);
        found.retain(|source| {
            source.call != planned.call.name
                && calls
                    .iter()
                    .filter(|other| other.call.name == source.call)
                    .any(|other| {
                        let mut needs = required(&other.call).peekable();
                        needs.peek().is_some()
                            && needs.all(|need| {
                                need.name != input.name
                                    && required(&planned.call).any(|own| own.name == need.name)
                            })
                    })
        });
        if !found.is_empty() {
            result.insert(input.name.clone(), found);
        }
    }
    result
}

/// Finds optional inputs that take the ID of a parent resource. Also counts all optional
/// inputs that some other call could feed, whatever they are for.
fn find_traps(planned: &PlannedCall, calls: &[PlannedCall]) -> (Vec<(String, Source)>, usize) {
    let mut traps = Vec::new();
    let mut loose = 0;
    if matches!(planned.state, State::Blocked) {
        return (traps, loose);
    }
    let (own, lists_many) = names::subject(&planned.call.name);
    for input in planned.call.inputs.iter().filter(|input| !input.required) {
        if matches!(&planned.call.paging, Paging::Marked(token, _) if *token == input.name) {
            continue;
        }
        let mut matches = all_matches(input, calls, false);
        matches.retain(|found| found.source.call != planned.call.name);
        loose += usize::from(!matches.is_empty());
        // `DescribeVpcs` with `VpcIds` is a plain filter. `GetUser` without `UserName` only
        // covers the caller, so a call about one resource is flagged.
        let parent = matches.into_iter().find(|found| {
            let is_own = names::subject(&found.source.call).0 == own;
            found.is_origin && !(is_own && lists_many)
        });
        if let Some(found) = parent {
            traps.push((input.name.clone(), found.source));
        }
    }
    (traps, loose)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::from_json;
    use serde_json::{Value, json};

    const TEXT: &str = "smithy.api#String";

    /// Name, inputs as (name, type, required), and outputs as (name, type)
    type TestCall<'a> = (
        &'a str,
        &'a [(&'a str, &'a str, bool)],
        &'a [(&'a str, &'a str)],
    );

    fn plan_of(calls: &[TestCall<'_>]) -> Plan {
        let mut shapes = json!({"x#Svc": {"type": "service"}});
        let add_type = |shapes: &mut Value, name: &str| {
            if name.starts_with("x#") {
                shapes[name] = json!({"type": "string"});
            }
        };
        for (name, inputs, outputs) in calls {
            let mut input = json!({"type": "structure", "members": {}});
            for (member, target, required) in *inputs {
                add_type(&mut shapes, target);
                let traits = if *required {
                    json!({"smithy.api#required": {}})
                } else {
                    json!({})
                };
                input["members"][member] = json!({"target": target, "traits": traits});
            }
            let mut output = json!({"type": "structure", "members": {}});
            for (member, target) in *outputs {
                add_type(&mut shapes, target);
                output["members"][member] = json!({"target": target});
            }
            shapes[format!("x#{name}In")] = input;
            shapes[format!("x#{name}Out")] = output;
            shapes[format!("x#{name}")] = json!({"type": "operation",
                "input": {"target": format!("x#{name}In")},
                "output": {"target": format!("x#{name}Out")}});
        }
        let model = from_json("x", json!({ "shapes": shapes }));
        plan(&model, &Policy::built_in().unwrap()).unwrap()
    }

    fn state(plan: &Plan, name: &str) -> (Option<usize>, Option<Rule>) {
        let call = plan.calls.iter().find(|call| call.call.name == name);
        match call.unwrap().state {
            State::Planned { round, rule } => (Some(round), rule),
            _ => (None, None),
        }
    }

    #[test]
    fn rule_1_matches_by_type_and_beats_the_other_rules() {
        let plan = plan_of(&[
            ("ListRoles", &[], &[("A", "x#RoleName")]),
            ("ListOther", &[], &[("RoleName", TEXT)]),
            ("GetRole", &[("RoleName", "x#RoleName", true)], &[]),
        ]);
        assert_eq!(state(&plan, "GetRole"), (Some(1), Some(Rule::SameType)));
        let get = plan.calls.iter().find(|c| c.call.name == "GetRole");
        assert_eq!(get.unwrap().sources["RoleName"][0].call, "ListRoles");
    }

    #[test]
    fn rule_2_matches_by_specific_name_only() {
        let plan = plan_of(&[
            ("ListVpcs", &[], &[("VpcId", TEXT), ("Id", TEXT)]),
            ("GetVpc", &[("VpcId", TEXT, true)], &[]),
            ("GetThing", &[("Id", TEXT, true)], &[]),
        ]);
        assert_eq!(state(&plan, "GetVpc"), (Some(1), Some(Rule::SameName)));
        assert_eq!(state(&plan, "GetThing"), (None, None));
    }

    #[test]
    fn rule_3_matches_the_same_thing_but_not_a_name_for_an_arn() {
        let plan = plan_of(&[
            ("ListClusters", &[], &[("clusterArns", TEXT)]),
            ("ListGroups", &[], &[("GroupNames", TEXT)]),
            ("ListServices", &[("cluster", TEXT, true)], &[]),
            ("GetGroup", &[("GroupArn", TEXT, true)], &[]),
        ]);
        assert_eq!(
            state(&plan, "ListServices"),
            (Some(1), Some(Rule::SameThing))
        );
        assert_eq!(state(&plan, "GetGroup"), (None, None));
    }

    #[test]
    fn rule_3_uses_the_subject_of_the_call_for_a_plain_arn() {
        let plan = plan_of(&[
            ("ListProviders", &[], &[("Arn", TEXT)]),
            ("GetProvider", &[("ProviderArn", TEXT, true)], &[]),
        ]);
        assert_eq!(
            state(&plan, "GetProvider"),
            (Some(1), Some(Rule::SameThing))
        );
    }

    #[test]
    fn rule_4_only_gets_what_the_others_leave() {
        let plan = plan_of(&[
            ("ListClusters", &[], &[("clusterArns", TEXT)]),
            ("ListTags", &[("resourceArn", TEXT, true)], &[]),
        ]);
        assert_eq!(state(&plan, "ListTags"), (Some(1), Some(Rule::AnyArn)));
    }

    #[test]
    fn rounds_continue_and_nested_sources_come_first() {
        let plan = plan_of(&[
            ("ListRoles", &[], &[("RoleName", TEXT)]),
            ("ListPolicies", &[], &[("PolicyName", TEXT)]),
            (
                "ListRolePolicies",
                &[("RoleName", TEXT, true)],
                &[("PolicyName", TEXT)],
            ),
            (
                "GetRolePolicy",
                &[("RoleName", TEXT, true), ("PolicyName", TEXT, true)],
                &[("DocId", TEXT)],
            ),
            ("GetDoc", &[("DocId", TEXT, true)], &[]),
        ]);
        assert_eq!(state(&plan, "GetDoc").0, Some(2));
        let get = plan
            .calls
            .iter()
            .find(|c| c.call.name == "GetRolePolicy")
            .unwrap();
        assert_eq!(get.sources["PolicyName"][0].call, "ListRolePolicies");
    }

    #[test]
    fn a_call_with_one_unmatched_input_is_not_planned() {
        let plan = plan_of(&[
            ("ListRoles", &[], &[("RoleName", TEXT)]),
            (
                "GetIt",
                &[("RoleName", TEXT, true), ("JobId", TEXT, true)],
                &[],
            ),
        ]);
        let get = plan.calls.iter().find(|c| c.call.name == "GetIt").unwrap();
        assert!(matches!(&get.state, State::Unmatched(missing) if missing == &["JobId"]));
    }

    #[test]
    fn traps_are_parents_and_single_reads_but_not_own_filters() {
        let plan = plan_of(&[
            (
                "ListClusters",
                &[("clusterArn", TEXT, false)],
                &[("clusterArns", TEXT)],
            ),
            (
                "DescribeClusters",
                &[("clusters", TEXT, false)],
                &[("clusterArn", TEXT)],
            ),
            // The same name elsewhere must not hide the parent.
            ("ListOther", &[], &[("cluster", TEXT)]),
            ("ListServices", &[("cluster", TEXT, false)], &[]),
            ("ListUsers", &[], &[("UserName", TEXT)]),
            ("GetUser", &[("UserName", TEXT, false)], &[]),
        ]);
        let traps = |name: &str| {
            let call = plan.calls.iter().find(|c| c.call.name == name).unwrap();
            call.traps
                .iter()
                .map(|(input, _)| input.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(traps("ListServices"), ["cluster"]);
        assert_eq!(traps("GetUser"), ["UserName"]);
        assert!(traps("DescribeClusters").is_empty());
    }
}
