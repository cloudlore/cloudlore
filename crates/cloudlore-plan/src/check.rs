//! Checks the rule files against AWS's models, to find mistakes that would silently lose data.

mod arns;
mod files;
mod forgotten;
mod inputs;
mod left_out;
mod paths;
mod sensitive;
mod service;
#[cfg(test)]
mod tests;
mod values;
mod xml;

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use toml::{Table, Value};

use crate::answer::Answer;
use crate::model::{Call, Model};
use crate::policy::Policy;
use crate::{Error, model, names};
use files::{Entry, Fixes, Links, Plan, Rules};

/// The lists in a plan file that use a call.
const USED: [&str; 3] = ["list", "detail", "join"];
const SKIPPED: &str = "skip";
/// Every section that a plan file can have.
const SECTIONS: [&str; 15] = [
    "name",
    "signing_name",
    "host",
    "global",
    "account_header",
    "protocol",
    "rate",
    "list",
    "join",
    "also",
    "detail",
    "version",
    "limit",
    "skip",
    "no_detail",
];
/// Services that make one or two fixed calls, and have no model here.
const NOT_CHECKED: [&str; 3] = ["sts", "tag", "s3control"];

pub struct Outcome {
    pub checked: Vec<String>,
    /// Services without a model
    pub skipped: Vec<String>,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn run(models: &Path, rules: &Path) -> Result<Outcome, Error> {
    let folder = rules.join("plan");
    let files = plan_files(&folder)?;
    let models = model::load_all(models, None)?;
    let (mut kinds, mut names, mut plans) = (BTreeSet::new(), Vec::new(), Vec::new());
    let mut outcome = Outcome {
        checked: Vec::new(),
        skipped: Vec::new(),
        problems: Vec::new(),
        warnings: Vec::new(),
    };
    let fixes: Fixes = read(rules, "fixes", "inputs", &mut outcome.problems)?.unwrap_or_default();
    outcome.problems.extend(left_out::unknown(&fixes, &models));
    let files = files.iter().filter_map(|path| path.file_stem());
    let files: Vec<String> = files
        .map(|stem| stem.to_string_lossy().into_owned())
        .collect();
    let parts = parts(rules, &files)?;
    for service in files {
        if parts.contains(&service) {
            continue;
        }
        if NOT_CHECKED.contains(&service.as_str()) {
            let plan: Option<Plan> = read(rules, "plan", &service, &mut outcome.problems)?;
            let problems = plan.iter().flat_map(|plan| {
                let twice = inputs::overwritten(plan);
                without_model(&service, plan, &fixes)
                    .into_iter()
                    .chain(twice)
            });
            let named = problems.map(|text| format!("{service}: {text}"));
            outcome.problems.extend(named);
            plans.extend(plan.map(|plan| (service.clone(), plan)));
            outcome.skipped.push(service);
            continue;
        }
        // Anything that is missing or broken here is reported below.
        let mut ignored = Vec::new();
        let plan: Option<Plan> = read(rules, "plan", &service, &mut ignored)?;
        for kind in plan.iter().flat_map(Plan::kinds) {
            kinds.insert(format!("{service}/{kind}"));
        }
        plans.extend(plan.map(|plan| (service.clone(), plan)));
        let links: Option<Links> = read(rules, "links", &service, &mut ignored)?;
        names.extend(named_types(&service, links.unwrap_or_default()));
        let (mut problems, mut warnings) = (Vec::new(), Vec::new());
        match models.iter().find(|model| model.service == service) {
            Some(model) => {
                let start = format!("{service}-");
                let own: Vec<&String> = parts.iter().filter(|p| p.starts_with(&start)).collect();
                let files = (rules, own.as_slice());
                check_service(model, &models, files, &fixes, &mut problems, &mut warnings)?;
            }
            None => problems.push("there is a plan, but no model".to_string()),
        }
        let named = |text: String| format!("{service}: {text}");
        outcome.problems.extend(problems.into_iter().map(named));
        outcome.warnings.extend(warnings.into_iter().map(named));
        outcome.checked.push(service);
    }
    for (service, field, kind) in names {
        if !kinds.contains(&kind) {
            outcome.problems.push(format!(
                "{service}: links: {field}: names: no plan finds a {kind}"
            ));
        }
    }
    for (service, plan) in &plans {
        let found = left_out::hidden_use(plan, &kinds);
        let named = found.into_iter().map(|text| format!("{service}: {text}"));
        outcome.problems.extend(named);
    }
    for model in &models {
        if !outcome.checked.contains(&model.service) {
            let service = &model.service;
            outcome
                .problems
                .push(format!("{service}: there is a model, but no plan"));
        }
    }
    if outcome.checked.is_empty() {
        return Err(Error::Nothing(format!(
            "plan files in {}",
            folder.display()
        )));
    }
    Ok(outcome)
}

/// The plan files in a folder, sorted by name.
fn plan_files(folder: &Path) -> Result<Vec<PathBuf>, Error> {
    let read_error = |source| Error::Read {
        path: folder.to_path_buf(),
        source,
    };
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(read_error)? {
        let path = entry.map_err(read_error)?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "toml")
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// The files with a second plan for a service, such as `wafv2-cloudfront`. They name that service.
fn parts(rules: &Path, files: &[String]) -> Result<Vec<String>, Error> {
    let mut found = Vec::new();
    for file in files {
        // The loop over all services reports broken files.
        let plan: Option<Plan> = read(rules, "plan", file, &mut Vec::new())?;
        let is_part = |plan: &Plan| {
            files.contains(&plan.name)
                && file
                    .strip_prefix(&plan.name)
                    .is_some_and(|rest| rest.starts_with('-'))
        };
        if plan.as_ref().is_some_and(is_part) {
            found.push(file.clone());
        }
    }
    Ok(found)
}

/// The types that links find by name: the service of the link, its field and the type.
fn named_types(service: &str, links: Links) -> impl Iterator<Item = (String, String, String)> {
    links.link.into_iter().flat_map(move |link| {
        let names = link.names.into_iter().chain(link.or_names);
        let found = names.map(|name| {
            let kind = if name.contains('/') {
                name
            } else {
                format!("{service}/{name}")
            };
            (service.to_string(), link.field.clone(), kind)
        });
        found.collect::<Vec<_>>()
    })
}

fn check_service(
    model: &Model,
    models: &[Model],
    (folder, parts): (&Path, &[&String]),
    fixes: &Fixes,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), Error> {
    let service = &model.service;
    let Some(table) = read::<Table>(folder, "plan", service, problems)? else {
        return Ok(());
    };
    problems.extend(calls(model, &table));
    problems.extend(service::fixed_regions(&table));
    let mut plan: Plan = match table.clone().try_into() {
        Ok(plan) => plan,
        Err(error) => {
            problems.push(format!("cannot understand the plan: {}", error.message()));
            return Ok(());
        }
    };
    problems.extend(inputs::overwritten(&plan));
    problems.extend(service::problems(model, &plan));
    for name in parts {
        if let Some(part) = read::<Plan>(folder, "plan", name, problems)? {
            let found = inputs::overwritten(&part).into_iter();
            let raw = read::<Table>(folder, "plan", name, problems)?.unwrap_or_default();
            let found = found.chain(service::part_problems(&table, &raw));
            problems.extend(found.map(|text| format!("{name}: {text}")));
            plan = plan.with_part(part);
        }
    }
    let rules = Rules {
        plan,
        links: read(folder, "links", service, problems)?.unwrap_or_default(),
        sensitive: read(folder, "sensitive", service, problems)?.unwrap_or_default(),
        allowlist: read(folder, "allowlist", service, problems)?,
        // Without a summary, nothing is lost.
        summary: read(folder, "summary", service, warnings)?.unwrap_or_default(),
        fixes: fixes.clone(),
    };
    problems.extend(check(model, &rules));
    problems.extend(without_model(service, &rules.plan, fixes));
    problems.extend(forgotten::problems(model, &rules));
    problems.extend(arns::problems(model, &rules));
    let mut others = Vec::new();
    for also in &rules.plan.also {
        if let Some((other, kind)) = also.from.split_once('/') {
            others.push(("also", other, kind, also.field.clone()));
        }
    }
    for one in &rules.plan.version {
        let (other, kind) = one.from.split_once('/').unwrap_or((service, &one.from));
        for name in [&one.id, &one.version] {
            others.push(("version", other, kind, format!("{}.{name}", one.field)));
        }
    }
    for link in &rules.links.link {
        if let (Some(names), Some(by)) = (&link.names, &link.named_by) {
            let (other, kind) = names.split_once('/').unwrap_or((service, names));
            others.extend(by.fields().map(|field| ("named_by", other, kind, field)));
        }
    }
    for (section, other, kind, field) in others {
        let model = models.iter().find(|model| model.service == other);
        let plan: Option<Plan> = read(folder, "plan", other, problems)?;
        if let (Some(model), Some(plan)) = (model, plan) {
            problems.extend(paths::elsewhere(section, model, &plan, kind, &field));
        } else {
            problems.push(format!(
                "[[{section}]]: there is no model or plan for {other}"
            ));
        }
    }
    let used: BTreeSet<&str> = rules.plan.entries().map(|e| e.call.as_str()).collect();
    problems.extend(open_secrets(model, &Policy::built_in()?, &used));
    warnings.extend(service::warnings(model));
    warnings.extend(xml::warnings(model, &rules));
    warnings.extend(inputs::warnings(model, &rules));
    Ok(())
}

/// The checks that every plan gets.
fn without_model(service: &str, plan: &Plan, fixes: &Fixes) -> Vec<String> {
    let mut found = left_out::reasons(plan);
    found.extend(service::rates(plan));
    found.extend(inputs::codes(service, plan, fixes));
    found
}

/// Reads one rule file. A missing or broken one goes on the list, so that the rest still gets
/// checked.
fn read<T: DeserializeOwned>(
    folder: &Path,
    kind: &str,
    service: &str,
    problems: &mut Vec<String>,
) -> Result<Option<T>, Error> {
    let path = folder.join(kind).join(format!("{service}.toml"));
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            problems.push(format!("rules/{kind}/{service}.toml is missing"));
            return Ok(None);
        }
        Err(source) => return Err(Error::Read { path, source }),
    };
    match toml::from_str(&text) {
        Ok(rules) => Ok(Some(rules)),
        Err(error) => {
            let line = error
                .span()
                .and_then(|span| text.get(..span.start))
                .map_or(0, |before| before.matches('\n').count() + 1);
            let message = error.message();
            problems.push(format!(
                "rules/{kind}/{service}.toml, line {line}: {message}"
            ));
            Ok(None)
        }
    }
}

/// Everything except the list of calls, which `calls` checks.
fn check(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = paths::problems(model, rules);
    found.extend(sensitive::problems(model, rules));
    found.extend(xml::problems(model, rules));
    found.extend(inputs::problems(model, rules));
    found.extend(values::problems(model, rules));
    found.extend(left_out::problems(model, rules));
    found.extend(not_allowed(model, rules));
    found.extend(not_said(rules));
    let mut seen = BTreeSet::new();
    // A call that is used twice would report some things twice.
    found.retain(|problem| seen.insert(problem.clone()));
    found
}

/// Fields that AWS marks as sensitive and that hold no secret: the public half of a key, and the
/// name of a KMS key.
const HARMLESS: [(&str, &str); 2] = [
    ("GetInstanceTpmEkPub", "keyValue"),
    (
        "GetBucketInventoryConfiguration",
        "Destination.S3BucketDestination.Encryption.SSE-KMS.KeyId",
    ),
];

/// Calls that strict mode's policy allows, that cloudlore never makes, and that return something
/// AWS marks as sensitive. The policy must deny them, or a role with it can read secrets.
fn open_secrets(model: &Model, policy: &Policy, used: &BTreeSet<&str>) -> Vec<String> {
    let mut found = Vec::new();
    for call in &model.calls {
        if used.contains(call.name.as_str()) || !policy.allows(&model.iam_prefix, call) {
            continue;
        }
        let lists = BTreeMap::new();
        let answer = Answer::new(model, call, [], None, &lists);
        let mut marked = BTreeSet::new();
        answer.walk(&mut |parent, child| {
            let is_marked = child
                .member
                .is_some_and(|member| answer.is_sensitive(member));
            if is_marked {
                marked.insert(
                    [parent, std::slice::from_ref(&child.name)]
                        .concat()
                        .join("."),
                );
            }
            !is_marked
        });
        for path in marked {
            if HARMLESS.contains(&(call.name.as_str(), path.as_str())) {
                continue;
            }
            found.push(format!(
                "policy/allow.json allows {}, which returns {path}, and AWS marks that as sensitive",
                call.name
            ));
        }
    }
    found
}

/// Calls that the allowlist would refuse. Whether they are approved is for the owner to say.
fn not_allowed(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    let Some(allowlist) = &rules.allowlist else {
        return found;
    };
    for entry in rules.plan.entries() {
        let name = format!("{}:{}", model.service, entry.call);
        match allowlist.call.iter().find(|call| call.name == name) {
            None => found.push(format!("{} is not in rules/allowlist", entry.call)),
            Some(allowed) if allowed.http != entry.http => found.push(format!(
                "{}: http is `{}` in rules/allowlist, but `{}` in the plan",
                entry.call,
                allowed.http.as_deref().unwrap_or("missing"),
                entry.http.as_deref().unwrap_or("missing"),
            )),
            Some(_) => {}
        }
    }
    found
}

/// Texts for the people who review the rules. An empty one tells them nothing.
fn not_said(rules: &Rules) -> Vec<String> {
    let is_empty = |text: &Option<String>| text.as_ref().is_some_and(|text| text.trim().is_empty());
    let calls = rules.allowlist.iter().flat_map(|allowlist| &allowlist.call);
    let calls = calls.filter(|call| is_empty(&call.returns));
    let kept = rules.sensitive.keep.iter();
    let kept = kept.filter(|keep| is_empty(&keep.reason));
    calls
        .map(|call| format!("rules/allowlist: {}: `returns` is empty", call.name))
        .chain(kept.map(|keep| format!("sensitive: keep {}: the reason is empty", keep.field)))
        .collect()
}

fn call_of<'a>(model: &'a Model, name: &str) -> Option<&'a Call> {
    model.calls.iter().find(|call| call.name == name)
}

/// The answer of a plan entry. Nothing if the model does not have the call, which `calls` reports.
fn answer_of<'a>(model: &'a Model, plan: &'a Plan, entry: &'a Entry) -> Option<Answer<'a>> {
    let call = call_of(model, &entry.call)?;
    let json = entry.json.iter().map(String::as_str);
    let body = entry.json_body.as_deref();
    Some(Answer::new(model, call, json, body, &plan.protocol.lists).with_maps(&plan.protocol.maps))
}

/// Checks that the plan mentions every read call, and only calls that exist.
fn calls(model: &Model, plan: &Table) -> Vec<String> {
    let mut found = Vec::new();
    for name in plan.keys() {
        if !SECTIONS.contains(&name.as_str()) {
            found.push(format!("`{name}` is not a section of a plan"));
        }
    }
    let mut used = BTreeSet::new();
    for section in USED {
        used.extend(calls_in(plan, section, &mut found));
    }
    let skipped = calls_in(plan, SKIPPED, &mut found);
    for call in &model.calls {
        let name = call.name.as_str();
        if names::is_read_call(name) && !used.contains(name) && !skipped.contains(name) {
            found.push(format!("{name} is in the model, but not in the plan"));
        }
    }
    for name in used.union(&skipped) {
        if !model.calls.iter().any(|call| call.name == *name) {
            found.push(format!("{name} is in the plan, but not in the model"));
        }
    }
    for name in used.intersection(&skipped) {
        found.push(format!("{name} is used, and also listed under [[skip]]"));
    }
    found
}

/// The `call` of every entry in one list. Anything that is not understood is a problem.
fn calls_in<'a>(plan: &'a Table, section: &str, found: &mut Vec<String>) -> BTreeSet<&'a str> {
    let mut calls = BTreeSet::new();
    let Some(value) = plan.get(section) else {
        return calls;
    };
    let Some(entries) = value.as_array() else {
        found.push(format!("`{section}` is not a list"));
        return calls;
    };
    for (index, entry) in entries.iter().enumerate() {
        match entry.get("call").and_then(Value::as_str) {
            Some(call) => {
                calls.insert(call);
            }
            None => found.push(format!("[[{section}]] number {} has no call", index + 1)),
        }
    }
    calls
}
