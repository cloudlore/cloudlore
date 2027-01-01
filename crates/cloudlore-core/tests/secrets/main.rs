//! Ways to write a secret that the scanner has to find, and ordinary text it has to leave alone.

// Clippy's test exception does not cover helper functions in integration tests.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::unreachable,
    reason = "a test may stop"
)]

mod commands;
mod encoded;
mod ends;
mod examples;
mod fields;
mod settings;
mod speed;
mod texts;
mod tokens;

use cloudlore_core::{Hider, RawResource};
use serde_json::{Map, Value};

const SECRET: &str = "Zq7mRk2Lp9Xw";

fn filled(text: &str) -> String {
    text.replace("@@", "\u{1}@")
        .replace(['@', '\u{1}'], SECRET)
        .replace(&SECRET.repeat(2), &format!("{SECRET}@"))
        .replace('§', "@")
}

fn base64(bytes: &[u8]) -> String {
    let letters: Vec<char> = ('A'..='Z')
        .chain('a'..='z')
        .chain('0'..='9')
        .chain(['+', '/'])
        .collect();
    let mut text = String::new();
    for part in bytes.chunks(3) {
        let at = |place: usize| u32::from(part.get(place).copied().unwrap_or_default());
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for place in 0..4 {
            let letter = letters[(bits >> (18 - 6 * place) & 63) as usize];
            text.push(if place > part.len() { '=' } else { letter });
        }
    }
    text
}

/// Hides one resource, and returns its configuration.
fn config(config: Value) -> Value {
    let Value::Object(config) = config else {
        panic!("not an object")
    };
    Hider::new(Vec::new()).unwrap().config(&resource(config))
}

fn resource(config: Map<String, Value>) -> RawResource {
    RawResource {
        account: "000000000000".into(),
        region: "us-east-1".into(),
        service: "ecs".into(),
        kind: "x".into(),
        name: "x".into(),
        arn: None,
        unique_id: None,
        config,
        tags_path: None,
        links: Vec::new(),
        summary: Vec::new(),
    }
}
