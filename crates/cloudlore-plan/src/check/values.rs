//! Checks the values of inputs, and the size of batches. AWS refuses some wrong ones, and ignores
//! others.

use serde_json::Value as Json;
use toml::Value;

use super::call_of;
use super::files::Rules;
use crate::model::{Call, JSON_NAME, Model, Shape, Target, documentation, short};

pub fn problems(model: &Model, rules: &Rules) -> Vec<String> {
    let mut found = Vec::new();
    for entry in rules.plan.entries() {
        let Some(call) = call_of(model, &entry.call) else {
            continue;
        };
        for (name, value) in &entry.input {
            // A name that does not exist is reported with the other inputs.
            if let Some(input) = input(call, name) {
                let mut texts = Vec::new();
                check(model, &input.value, value, name, &mut texts);
                found.extend(texts.iter().map(|text| format!("{}: {text}", call.name)));
            }
        }
        if let Some(batch) = &entry.batch {
            match most(model, call, &batch.input) {
                Some(most) if (1..=most).contains(&batch.size) => {}
                Some(most) => found.push(format!(
                    "{}: the batch size is {}, but AWS takes up to {most}",
                    call.name, batch.size
                )),
                None => found.push(format!(
                    "{}: the model does not say how large a batch can be",
                    call.name
                )),
            }
        }
    }
    found
}

pub fn input<'a>(call: &'a Call, name: &str) -> Option<&'a crate::model::Input> {
    let mut inputs = call.inputs.iter();
    inputs.find(|input| input.wire_name.as_deref() == Some(name))
}

/// The built-in types of Smithy are not in the model.
fn kind<'a>(target: &'a str, shape: Option<&'a Shape>) -> &'a str {
    match (shape, short(target)) {
        (Some(shape), _) => &shape.kind,
        (None, "String") => "string",
        (None, "Boolean" | "PrimitiveBoolean") => "boolean",
        (None, "Integer" | "PrimitiveInteger" | "Long" | "PrimitiveLong") => "integer",
        (None, other) => other,
    }
}

/// The values of an enum, as they are sent.
pub fn enum_values(shape: &Shape) -> Vec<&str> {
    let values = shape.members.iter().map(|(name, member)| {
        let own = member.traits.get("smithy.api#enumValue");
        own.and_then(Json::as_str).unwrap_or(name)
    });
    values.collect()
}

fn check(model: &Model, target: &Target, value: &Value, path: &str, found: &mut Vec<String>) {
    let shape = model.shapes.get(&target.target);
    let limit = |name: &str| {
        let own = target.traits.get(name);
        own.or_else(|| shape.and_then(|shape| shape.traits.get(name)))
    };
    let mut in_range = |what: &str, number: i64, limits: Option<&Json>| {
        let get = |key| limits.and_then(|limits| limits.get(key)?.as_i64());
        if get("min").is_some_and(|min| number < min) || get("max").is_some_and(|max| number > max)
        {
            found.push(format!(
                "input {path}: {what} {number} is not between {} and {}",
                get("min").map_or("-".to_string(), |min| min.to_string()),
                get("max").map_or("-".to_string(), |max| max.to_string()),
            ));
        }
    };
    let length = |count: usize| i64::try_from(count).unwrap_or(i64::MAX);
    match (kind(&target.target, shape), value) {
        ("integer" | "long" | "short" | "byte", Value::Integer(number)) => {
            in_range("the number", *number, limit("smithy.api#range"));
            if limit("smithy.api#range").is_none()
                && let Some((least, most)) = limits(&documentation(&target.traits))
                && !(least..=most).contains(number)
            {
                found.push(format!(
                    "input {path}: the number {number} is not between {least} and {most}"
                ));
            }
        }
        ("boolean", Value::Boolean(_)) => {}
        ("string", Value::String(text)) => {
            let count = length(text.chars().count());
            in_range("the length", count, limit("smithy.api#length"));
        }
        ("enum", Value::String(text)) => {
            let known = shape.map(enum_values).unwrap_or_default();
            if !known.contains(&text.as_str()) {
                found.push(format!("input {path}: AWS does not know the value {text}"));
            }
        }
        ("list", Value::Array(items)) => {
            in_range(
                "the length",
                length(items.len()),
                limit("smithy.api#length"),
            );
            if let Some(member) = shape.and_then(|shape| shape.member.as_ref()) {
                for item in items {
                    check(model, member, item, path, found);
                }
            }
        }
        ("structure" | "union", Value::Table(fields)) => {
            for (name, value) in fields {
                let path = format!("{path}.{name}");
                match shape.and_then(|shape| member(shape, name)) {
                    Some(member) => check(model, member, value, &path, found),
                    None => found.push(format!("input {path}: there is no such field")),
                }
            }
        }
        (expected, _) => found.push(format!(
            "input {path}: it is a {}, but the model says {expected}",
            value.type_str()
        )),
    }
}

pub fn member<'a>(shape: &'a Shape, name: &str) -> Option<&'a Target> {
    let mut members = shape.members.iter();
    let found = members.find(|(own, member)| {
        let other = member.traits.get(JSON_NAME).and_then(Json::as_str);
        other.unwrap_or(own) == name
    });
    found.map(|(_, member)| member)
}

/// How many items an input takes. Many models only say it in a sentence.
fn most(model: &Model, call: &Call, name: &str) -> Option<i64> {
    let input = input(call, name)?;
    let shape = model.shapes.get(&input.value.target);
    let limits = shape.and_then(|shape| shape.traits.get("smithy.api#length"));
    limits
        .and_then(|limits| limits.get("max")?.as_i64())
        .or_else(|| up_to(&input.documentation))
        .or_else(|| up_to(&call.documentation))
}

/// What a sentence says about a number, such as "between 1 and 10" or "the maximum value is 100".
pub fn limits(text: &str) -> Option<(i64, i64)> {
    // The text has HTML in it, and breaks lines anywhere.
    let mut plain = String::new();
    for part in text.split('<') {
        plain.push_str(part.split_once('>').map_or(part, |(_, rest)| rest));
    }
    let words: Vec<&str> = plain.split_whitespace().collect();
    let plain = words.join(" ").to_lowercase();
    let after = |start: &str| {
        let mut places = plain.split(start).skip(1);
        places.find_map(number)
    };
    let both = plain.split("between ").skip(1).find_map(|rest| {
        let (least, rest) = rest.split_once(" and ")?;
        Some((number(least)?, number(rest)?))
    });
    let most = || {
        let starts = [
            "maximum and default values are both ",
            "maximum value is ",
            "maximum is ",
            "maximum of ",
            "maximum: ",
            "maximum ",
        ];
        starts.into_iter().find_map(after)
    };
    both.or_else(|| Some((after("minimum ").unwrap_or(0), most()?)))
}

/// The number at the start, such as `1,000`.
fn number(text: &str) -> Option<i64> {
    let end = text.find(|c: char| !c.is_ascii_digit() && c != ',');
    let digits = text[..end.unwrap_or(text.len())].replace(',', "");
    digits.parse().ok()
}

/// The smallest number after "up to".
fn up_to(text: &str) -> Option<i64> {
    let parts = text.split("up to ").skip(1);
    let numbers = parts.filter_map(|rest| {
        // Such as `<code>10</code>`
        let rest = rest.trim_start_matches("<code>");
        let end = rest.find(|c: char| !c.is_ascii_digit());
        rest[..end.unwrap_or(rest.len())].parse().ok()
    });
    numbers.min()
}
