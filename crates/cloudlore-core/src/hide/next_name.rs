//! What stands behind the name of a secret, and is one more name or option instead of the value.

use regex::Regex;

use super::arguments::is_program;
use super::looks::{is_code, is_mixed};
use super::{HideError, compile};

/// A name as a whole that has a secret behind it, in any of the ways that the patterns know.
const NAME: &str = concat!(
    r"(?i)^(?:",
    option_name!(),
    "|",
    short!(),
    r"|jwt|clave|parola|(?:set-)?cookie|(?:proxy-)?authorization|basic[ _-]?auth)$"
);
/// An option that has a secret behind it. Many commands have one for it that is a single letter, and the
/// last ones want a name and a password.
const OPTION: &str = concat!(
    "^(?:(?i:--?",
    option_name!(),
    ")|-[a-zA-Z]|-[a-zA-Z]{0,8}u|-U|--user|--proxy-user)$"
);
/// What makes a name of the text in front of it.
const SIGN: &str = r#"^\\*["']?[ \t]*[:=]"#;

/// Longer names are not looked at.
const MAX_NAME: usize = 100;
/// Neither is more of a command, or a long line with many of them takes very long.
const MAX_COMMAND: usize = 1000;

/// See [`NextName::is_in`].
pub(super) struct NextName {
    name: Regex,
    option: Regex,
    sign: Regex,
}

impl NextName {
    pub(super) fn new() -> Result<Self, HideError> {
        Ok(Self {
            name: compile(NAME)?,
            option: compile(OPTION)?,
            sign: compile(SIGN)?,
        })
    }

    /// Whether `value` is the name that says what comes `behind` it, as in a comment "the password" and
    /// then `"api_key": "x"` in the next line. If that name was hidden, the secret would stay.
    pub(super) fn is_in(&self, value: &str, behind: &str) -> bool {
        if value.len() > MAX_NAME {
            return false;
        }
        if behind.starts_with([' ', '\t'])
            && (self.option.is_match(value) || is_program(value) && has_option(behind))
        {
            return true;
        }
        let name = value.trim().trim_start_matches(['{', '[', '(']);
        let name = name.trim_matches(['"', '\'', '\\']);
        // One of 2,000 keys in base64 ends in `pw=`, which would make a name of it.
        if is_mixed(name) || is_code(name) {
            return false;
        }
        match name.strip_suffix([':', '=']) {
            Some(name) => self.name.is_match(name.trim_end()) && !behind.trim_start().is_empty(),
            None => self.sign.is_match(behind) && self.name.is_match(name),
        }
    }
}

/// Whether there is an option in the rest of the line.
fn has_option(behind: &str) -> bool {
    let line = behind.bytes().take(MAX_COMMAND).take_while(|b| *b != b'\n');
    let line: Vec<u8> = line.collect();
    line.windows(2).any(|signs| signs == b" -")
}
