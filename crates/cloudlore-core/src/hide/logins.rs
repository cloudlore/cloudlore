//! Names and passwords in addresses, where the password has a sign in it that mostly ends an address.
//! The patterns find all others.

use regex::Regex;

use super::ends::Quotes;
use super::looks::is_variable;
use super::{HIDDEN, HideError, compile};

/// Where a name and a password can start: behind `://`, or in front of `@tcp(`. The second does not go
/// on behind a `:/`. It would look through all of a long text again for each address in it.
const START: &str = concat!(
    r"(?i):\\*/\\*/",
    r#"|(?:^|[\s"'`=])(?P<name>[a-z0-9_.-]+:)[^\s:@/](?:[^\s@:]|:+[^\s@:/\\])*:*@(?:tcp|unix)\("#
);
/// A host behind the last `@`, and what can follow it.
const HOST: &str = concat!(
    r"(?i)^@(?:(?:tcp|unix)\(|(?:",
    host!(),
    r#"+|\[[0-9a-f:.]+\])(?:[:/?#"'`<>,;)\]}\\\s]|$))"#
);
/// What is no password: a place for one, or a port and what follows it.
const OTHER: &str = r#"^(?:["']?<[A-Za-z0-9_. -]+>["']?$|[0-9]{1,5}[/"'<>])"#;

/// Longer ones are not looked at.
const MAX_LOGIN: usize = 500;

pub(super) struct Logins {
    start: Regex,
    host: Regex,
    other: Regex,
}

impl Logins {
    pub(super) fn new() -> Result<Self, HideError> {
        Ok(Self {
            start: compile(START)?,
            host: compile(HOST)?,
            other: compile(OTHER)?,
        })
    }

    /// Nothing if there are none.
    pub(super) fn hide(&self, text: &str) -> Option<String> {
        if !text.contains('@') {
            return None;
        }
        let mut clean = String::new();
        let (mut done, mut at) = (0, 0);
        let mut quotes = Quotes::default();
        while let Some(found) = self.start.captures_at(text, at) {
            let name = found.name("name");
            let (from, is_address) = match name {
                Some(name) => (name.start(), false),
                None => (found.get(0)?.end(), true),
            };
            at = name.map_or(from, |name| name.end());
            quotes.go_to(text, from);
            let Some(length) = self.length(&text[from..quotes.end_of_word(text, from)]) else {
                continue;
            };
            // The patterns hide the name too, if the address has a `://`.
            let user = text[from..].find(':').map_or(0, |colon| colon + 1);
            let start = if is_address { from } else { from + user };
            clean.push_str(&text[done..start]);
            clean.push_str(HIDDEN);
            done = from + length;
            at = done;
            quotes.skip_to(text, done);
        }
        (done > 0).then(|| clean + &text[done..])
    }

    /// How long the name and the password at the start of this are. Nothing if it has none, or if the
    /// patterns find them.
    fn length(&self, word: &str) -> Option<usize> {
        let limit = word.char_indices().nth(MAX_LOGIN);
        let word = limit.map_or(word, |(limit, _)| &word[..limit]);
        // One more address, and the end of an element in XML
        let ends = ["://", "</"].iter().filter_map(|end| word.find(end));
        let word = ends.min().map_or(word, |end| &word[..end]);
        let mut hosts = word.rmatch_indices('@').map(|(at, _)| at);
        let length = hosts.find(|at| self.host.is_match(&word[*at..]))?;
        let (user, password) = word[..length].split_once(':')?;
        let has_sign = word[..length].contains(['"', '\'', '<', '>']);
        let is_login = has_sign
            && !user.contains('/')
            && !self.other.is_match(password)
            && !is_variable(password)
            && !password.contains(HIDDEN);
        is_login.then_some(length)
    }
}
