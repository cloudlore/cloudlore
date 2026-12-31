//! Prints the proposed plan as Markdown.

use std::fmt::Write;

use crate::chain::{Plan, PlannedCall, Rule, Source, State};
use crate::model::Paging;

/// More sources than this are counted, not listed.
const MAX_SOURCES: usize = 3;

#[derive(Default)]
struct Totals {
    read: usize,
    blocked: usize,
    no_input: usize,
    by_rule: [usize; 4],
    by_round: Vec<usize>,
    unmatched: usize,
    traps: usize,
    loose: usize,
}

impl Totals {
    fn add(&mut self, plan: &Plan) {
        for planned in &plan.calls {
            self.read += 1;
            self.traps += planned.traps.len();
            self.loose += planned.loose_matches;
            match &planned.state {
                State::Blocked => self.blocked += 1,
                State::Unmatched(_) => self.unmatched += 1,
                State::Planned { round, rule } => {
                    match rule {
                        None => self.no_input += 1,
                        Some(rule) => self.by_rule[*rule as usize - 1] += 1,
                    }
                    if self.by_round.len() <= *round {
                        self.by_round.resize(round + 1, 0);
                    }
                    self.by_round[*round] += 1;
                }
            }
        }
    }

    fn row(&self, name: &str) -> String {
        let [one, two, three, four] = self.by_rule;
        let rounds: Vec<String> = self
            .by_round
            .iter()
            .skip(1)
            .map(ToString::to_string)
            .collect();
        format!(
            "| {name} | {} | {} | {} | {} | {one} | {two} | {three} | {four} | {} | {} | {} | {} |\n",
            self.read,
            self.blocked,
            self.read - self.blocked,
            self.no_input,
            self.unmatched,
            rounds.join(" / "),
            self.traps,
            self.loose,
        )
    }
}

pub fn render(plans: &[Plan]) -> String {
    let mut out = String::from(
        "# Proposed call plan\n\n\
         Proposed from AWS's API models, for a person to review. A match only shows that an \
         input could be fed, not that it should be.\n\n\
         A call is counted under the weakest rule it depends on. \"Rounds\" counts the calls \
         matched in round 1, 2 and so on. \"Traps\" are optional inputs that take the ID of a \
         parent resource. \"Loose\" are all optional inputs that another call could feed, \
         including plain filters.\n\n\
         | Service | Read | Blocked | Left | No input | Rule 1 | Rule 2 | Rule 3 | Rule 4 | Unmatched | Rounds | Traps | Loose |\n\
         |---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    let mut all = Totals::default();
    for plan in plans {
        let mut totals = Totals::default();
        totals.add(plan);
        all.add(plan);
        out.push_str(&totals.row(&plan.service));
    }
    if plans.len() > 1 {
        out.push_str(&all.row("**Total**"));
    }
    out.push_str("\n## Check by hand: policy names\n\n");
    out.push_str(
        "The policy uses IAM action names, which can differ from the names of the API calls.\n\n",
    );
    let doubts = list(plans, |planned| {
        let state = match planned.state {
            State::Blocked => "counted as blocked",
            _ => "**not** counted as blocked",
        };
        planned
            .doubt
            .as_ref()
            .map(|doubt| format!("{state}. {doubt}"))
    });
    out.push_str(&doubts);
    out.push_str("\n## Unmatched\n\n");
    out.push_str(&list(plans, |planned| match &planned.state {
        State::Unmatched(missing) => Some(format!("nothing feeds `{}`", missing.join("`, `"))),
        _ => None,
    }));
    for plan in plans {
        // Writing to a String cannot fail.
        let _ = write!(out, "\n## {}\n", plan.service);
        for planned in &plan.calls {
            out.push_str(&render_call(planned));
        }
    }
    out
}

fn list(plans: &[Plan], line: impl Fn(&PlannedCall) -> Option<String>) -> String {
    let mut out = String::new();
    for plan in plans {
        for planned in &plan.calls {
            if let Some(text) = line(planned) {
                let _ = writeln!(out, "- `{}:{}`: {text}", plan.service, planned.call.name);
            }
        }
    }
    if out.is_empty() {
        out.push_str("None.\n");
    }
    out
}

fn render_call(planned: &PlannedCall) -> String {
    let call = &planned.call;
    let state = match &planned.state {
        State::Blocked => "blocked".to_string(),
        State::Unmatched(_) => "unmatched".to_string(),
        State::Planned { round: 0, .. } => "no input needed".to_string(),
        State::Planned { round, rule } => {
            let rule = rule.map(rule_number).unwrap_or_default();
            format!("round {round}, rule {rule}")
        }
    };
    let mut out = format!("\n### {}\n\n- State: {state}\n", call.name);
    if let Some((method, path)) = &call.http {
        let _ = writeln!(out, "- HTTP: `{method} {path}`");
    }
    for input in call.inputs.iter().filter(|input| input.required) {
        let from = match planned.sources.get(&input.name) {
            Some(sources) => sources_text(sources),
            None if matches!(planned.state, State::Blocked) => "not looked up".to_string(),
            None => "nothing feeds it".to_string(),
        };
        let _ = writeln!(
            out,
            "- Input `{}` ({}): {from}",
            input.name, input.type_name
        );
    }
    match &call.paging {
        Paging::None => {}
        Paging::Marked(input, output) => {
            let _ = writeln!(out, "- Paging: `{input}` from `{output}`");
        }
        Paging::Unmarked(found) => {
            let _ = writeln!(
                out,
                "- Paging: not marked in the model, but it has {}",
                found.join(" and ")
            );
        }
    }
    if !call.sensitive.is_empty() {
        let _ = writeln!(out, "- Sensitive: `{}`", call.sensitive.join("`, `"));
    }
    for (input, source) in &planned.traps {
        let _ = writeln!(
            out,
            "- Trap: optional `{input}` takes the ID from {}",
            source_text(source)
        );
    }
    out
}

fn sources_text(sources: &[Source]) -> String {
    let mut parts: Vec<String> = sources.iter().take(MAX_SOURCES).map(source_text).collect();
    if sources.len() > MAX_SOURCES {
        parts.push(format!("{} more", sources.len() - MAX_SOURCES));
    }
    parts.join(", ")
}

fn source_text(source: &Source) -> String {
    format!(
        "`{}.{}` (rule {})",
        source.call,
        source.path,
        rule_number(source.rule)
    )
}

fn rule_number(rule: Rule) -> usize {
    rule as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{chain, model, policy::Policy};
    use serde_json::json;

    #[test]
    fn the_report_shows_counts_and_details() {
        let model = model::from_json(
            "x",
            json!({"shapes": {
                "x#Svc": {"type": "service", "traits": {"aws.protocols#restXml": {}}},
                "x#Name": {"type": "string"},
                "x#ListRoles": {"type": "operation", "output": {"target": "x#Roles"}},
                "x#Roles": {"type": "structure", "members": {"RoleName": {"target": "x#Name"}}},
                "x#GetRole": {"type": "operation", "input": {"target": "x#In"},
                    "output": {"target": "x#Out"},
                    "traits": {"smithy.api#http": {"method": "GET", "uri": "/r/{RoleName}"}}},
                "x#In": {"type": "structure", "members": {
                    "RoleName": {"target": "x#Name", "traits": {"smithy.api#required": {}}}}},
                "x#Out": {"type": "structure", "members": {
                    "Key": {"target": "x#Name", "traits": {"smithy.api#sensitive": {}}}}},
                "x#PutRole": {"type": "operation"}
            }}),
        );
        let plan = chain::plan(&model, &Policy::built_in().unwrap()).unwrap();
        let text = render(&[plan]);
        assert!(
            text.contains("| x | 2 | 0 | 2 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 0 | 0 |"),
            "{text}"
        );
        assert!(text.contains("- HTTP: `GET /r/{RoleName}`"));
        assert!(text.contains("- Input `RoleName` (Name): `ListRoles.RoleName` (rule 2)"));
        assert!(text.contains("- Sensitive: `Key`"));
        assert!(!text.contains("PutRole"));
    }
}
