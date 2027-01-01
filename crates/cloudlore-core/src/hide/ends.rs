//! Where a value really ends. A pattern stops at a quote or a comma, and a password can have both in it.

use std::ops::Range;

use regex::Regex;

use super::arguments::is_program;
use super::looks::{is_made_up, is_mixed};
use super::{HIDDEN, HideError, compile};

/// The name of a secret and the sign behind it.
const NAMED: &str = concat!(
    "(?i)(?:",
    option_name!(),
    "|",
    short!(),
    r#"|masterauth)[*_`]{0,3}\\*["']?\s*\]?\s*[:=：]+>?[*_`]{0,3}\s*\$?\\*["']?$"#
);
/// Names whose value can be several words. A token or a key never is.
const PHRASE_NAME: &str = concat!(
    "(?i)(?:password|passwd|pwd|passphrase|passcode|secret|passw(?:ort|örter)|kennwort|wachtwoord|",
    "contrase[nñ]a|mot[ _.-]?de[ _.-]?passe|senha|has[lł]o|пароль|heslo|l[öo]senord|salasana|passord|",
    "adgangskode|jelsz[óo]|şifre|",
    "(?:^|[^a-z]|db|user|admin|root|mysql|pg|postgres|redis|smtp|mail|ftp|ssh|sudo|ldap|sql|key|store|",
    "cert|app)(?:pass|pw|psk)",
    r#")s?[0-9]*(?:[_.-][a-z0-9_.-]*)?[*_`"']{0,3}[ \t]*(?::[*_`]{0,3}[ \t]+|=[ \t]*|：[ \t]*)$"#
);
/// What can stand on a line in front of a name that only has its value behind it.
const LABEL: &str =
    r#"^(?:<[^<>]{1,40}>|[\s>*+#/|"'`{(\[-])*(?:[\pL\pN_./()-]+ ){0,5}[\pL\pN_./*`"'-]*$"#;
const ASSIGNED: &str =
    r#"(?i)^[\s>*+"'`-]*(?:(?:export|set|env|arg|declare -x|local)[ \t]+)?["'a-z0-9_.-]*$"#;
/// An option in front of a quote, as in `-e "NAME=x y"`. All in the quotes is one argument of it.
const BEFORE_QUOTE: &str = r"(?:^|\s)--?[a-zA-Z][a-zA-Z-]*(?:[ \t]+|=)$";
/// More words of a password between two `;`, as in `Server=h;Password=x y;Database=d`.
const MORE_WORDS: &str = r#"^((?: +[^\s;=:"'`$./~-][^\s;=:"'`]*)+)(?:[;"'`\r\n]|$)"#;
/// A text that only explains the name, as in `password: must have 12 characters`.
const EXPLAINS: &str = "(?i)^(?:must|should|see|same|stored|required|optional|used|if|when|for|is|are|can|cannot|will|from|in|at)$";
/// One more name and its value behind a sign, and the same again up to the end. The last value can be in
/// quotes. A random password mostly has no such name in it.
const SETTINGS: &str = concat!(
    "^(?:[;&,]+(?:[a-z]=|(?:[a-z][a-z0-9_.-]+|[A-Z][A-Z0-9_]+|",
    "(?:[A-Z]-)?[A-Za-z][a-z]+(?:[A-Z]+[a-z]*|[-_.][A-Z][a-z]+)*)[0-9]*[=:])",
    r#"(?:[A-Za-z0-9_.:/@%+*=~-]|,[a-z0-9_.:/-]+|\[hidden\]|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"#,
    r#"\{\{[^{}\s]*\}\}|<[a-z_-]+>)*)+(?:[;&,)\]}.]*|[=:]["'`])$"#
);
/// One more name, or a sign between two commands.
const NEXT: &str = r#"^(?:[("'{\[]*[\pL_][\pL\pN_.-]*["']?(?:[:=]|[:=].*)|[|&;<>=:?+*/!-]+|-+>|</?[a-z].*|--?[a-z][a-z-]*(?:=.*)?)$"#;
/// What can stand behind `NAME=x ` in a command.
const COMMAND: &str = concat!(
    "^(?:sudo|env|exec|time|nohup|[a-z]*sh|terraform|tofu|npm|npx|pnpm|yarn|node|deno|bun|python[0-9.]*|",
    "pip[0-9.]*|ruby|bundle|rails|rake|php|java|mvn|gradle|go|cargo|make|docker(?:-compose)?|podman|",
    "kubectl|helm|aws|az|gcloud|ansible(?:-playbook)?|git|curl|wget|psql|pg_dump|pg_restore|mysql|",
    "mysqldump|mongo|redis-cli|restic|borg|rclone|vault|packer|pulumi|cdk|sam|serverless)$"
);

/// How far a line is looked at. Without a limit, a long text on one line takes very long.
const MAX_REST: usize = 1000;
/// The same for a value without spaces. Its quotes and commas are looked at one by one.
const MAX_WORD: usize = 256;
/// The same for what stands in front of a name.
const MAX_LABEL: usize = 400;

pub(super) struct Ends {
    named: Regex,
    phrase_name: Regex,
    label: Regex,
    assigned: Regex,
    before_quote: Regex,
    more_words: Regex,
    explains: Regex,
    settings: Regex,
    next: Regex,
    command: Regex,
}

/// A place in a text where a value was found.
pub(super) struct Found<'a> {
    pub(super) text: &'a str,
    /// Where the name in front of it starts.
    pub(super) start: usize,
    pub(super) value: Range<usize>,
    /// Whether the value can have spaces and quotes, so that only a quote around it ends it.
    pub(super) is_line: bool,
}

/// The quotes that are open at a place in a line.
#[derive(Default)]
pub(super) struct Quotes {
    at: usize,
    line: usize,
    open: Vec<Quote>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Quote {
    sign: u8,
    /// How many `\` stand in front of it.
    escapes: usize,
}

impl Quotes {
    /// Goes on to this place, which must not be in front of the last one.
    pub(super) fn go_to(&mut self, text: &str, to: usize) {
        let bytes = text.as_bytes();
        while self.at < to {
            let at = self.at;
            self.at += 1;
            match bytes[at] {
                b'\n' => {
                    self.line = self.at;
                    self.open.clear();
                }
                sign @ (b'"' | b'\'' | b'`') => {
                    let quote = Quote {
                        sign,
                        escapes: escapes(text, self.line, at),
                    };
                    let before = text[self.line..at - quote.escapes].chars().next_back();
                    if let Some(open) = self.open.iter().position(|open| *open == quote) {
                        self.open.truncate(open);
                    } else if sign != b'\'' || !before.is_some_and(char::is_alphanumeric) {
                        self.open.push(quote);
                    }
                }
                _ => {}
            }
        }
    }

    /// Goes on behind what was hidden. A quote in it opens nothing.
    pub(super) fn skip_to(&mut self, text: &str, to: usize) {
        let hidden = text.get(self.at..to).unwrap_or_default();
        if let Some(end) = hidden.rfind('\n') {
            self.line = self.at + end + 1;
            self.open.clear();
        }
        self.at = self.at.max(to);
    }

    /// The same behind the end of this quote.
    fn without(&self, quote: Quote) -> Self {
        let open = self.open.iter().copied().filter(|open| *open != quote);
        Self {
            open: open.collect(),
            ..*self
        }
    }

    /// Where the word ends that starts here: at a space, or at a quote that is open.
    pub(super) fn end_of_word(&self, text: &str, from: usize) -> usize {
        self.end(text, from, MAX_WORD, |byte| byte.is_ascii_whitespace())
    }

    /// The same for the line.
    fn end_of_line(&self, text: &str, from: usize) -> usize {
        self.end(text, from, MAX_REST, |byte| matches!(byte, b'\r' | b'\n'))
    }

    fn end(&self, text: &str, from: usize, limit: usize, is_end: fn(u8) -> bool) -> usize {
        let bytes = text.as_bytes();
        let last = (from + limit).min(bytes.len());
        let mut at = from;
        while at < last && !is_end(bytes[at]) {
            let slashes = slashes(&bytes[at..]);
            let sign = bytes.get(at + slashes).copied().unwrap_or(b' ');
            let quote = Quote {
                sign,
                escapes: slashes,
            };
            if is_quote(sign) && self.is_open(quote) {
                break;
            }
            at += slashes.max(1);
        }
        while at < bytes.len() && !text.is_char_boundary(at) {
            at += 1;
        }
        at
    }

    fn is_open(&self, quote: Quote) -> bool {
        self.open.contains(&quote)
    }
}

/// How many `\` stand in front of this place.
fn escapes(text: &str, from: usize, at: usize) -> usize {
    let before = text.as_bytes()[from..at].iter().rev();
    before.take_while(|byte| **byte == b'\\').count()
}

/// How many `\` stand at the start.
fn slashes(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|byte| **byte == b'\\').count()
}

fn is_quote(byte: u8) -> bool {
    matches!(byte, b'"' | b'\'' | b'`')
}

impl Ends {
    pub(super) fn new() -> Result<Self, HideError> {
        Ok(Self {
            named: compile(NAMED)?,
            phrase_name: compile(PHRASE_NAME)?,
            label: compile(LABEL)?,
            assigned: compile(ASSIGNED)?,
            before_quote: compile(BEFORE_QUOTE)?,
            more_words: compile(MORE_WORDS)?,
            explains: compile(EXPLAINS)?,
            settings: compile(SETTINGS)?,
            next: compile(NEXT)?,
            command: compile(COMMAND)?,
        })
    }

    /// Where the value ends, at the end of what the pattern found or behind that. If a quote closes the
    /// value and more of it follows, the second number is where that ends.
    pub(super) fn end_of(&self, found: &Found<'_>, quotes: &Quotes) -> (usize, Option<usize>) {
        let (text, value) = (found.text, &found.value);
        let line = quotes.line;
        if found.is_line {
            return (quotes.end_of_line(text, value.start).max(value.end), None);
        }
        let is_named = self.named.is_match(&text[found.start..value.start]);
        // The quote right in front of the value. If there are two kinds, the second one belongs to it.
        let front = &text[line.min(value.start)..value.start];
        let quotes_of_it = front
            .bytes()
            .rev()
            .take_while(|byte| is_quote(*byte))
            .count();
        let at = match quotes_of_it {
            0 => None,
            2 if !front.ends_with("\"\"") && !front.ends_with("''") => Some(value.start - 2),
            _ => Some(value.start - 1),
        };
        if let Some(at) = at {
            let quote = Quote {
                sign: text.as_bytes()[at],
                escapes: escapes(text, line, at),
            };
            let Some(end) = closing(text, value.end, quote) else {
                let end = self.end_of_run(text, value.end, is_named, quotes);
                return (end, None);
            };
            let behind = end + quote.escapes + 1;
            // Nothing but the name stands in front of it on its line.
            let front = text.get(line..found.start).filter(|_| is_named);
            let is_line = front.is_some_and(|front| self.assigned.is_match(front));
            let rest = text.get(behind..).unwrap_or_default();
            if is_line {
                let all = self.end_of_run(text, behind, is_named, &quotes.without(quote));
                // Such a sign can also start what comes next.
                if rest.starts_with([';', '&', ',', ')', ']', '}', '|', '#', ':', '='])
                    && !self.is_rest(&text[behind..all])
                {
                    return (end, None);
                }
                let has_more = text[behind..all].contains(|c: char| c.is_ascii_alphanumeric());
                return (end, has_more.then_some(all));
            }
            return (end, None);
        }
        // It has its own quotes, and the pattern knows where they end. More of it can follow right behind.
        if text[value.clone()].starts_with(['"', '\'', '`']) {
            let more = &text[value.end..];
            let end = value.end + usize::from(more.starts_with('$'));
            let is_more = more.starts_with(|c: char| c == '$' || c.is_ascii_alphanumeric());
            let all = is_more.then(|| self.end_of_run(text, end, is_named, quotes));
            return (all.unwrap_or(value.end), None);
        }
        let end = self.end_of_run(text, value.end, is_named, quotes);
        let end = if is_named {
            self.end_of_phrase(found, end, quotes)
        } else {
            end
        };
        (end, None)
    }

    /// Whether this is a value that starts with a sign which can also end one.
    pub(super) fn is_value(&self, text: &str) -> bool {
        let rest = text.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        self.is_rest(text) || !text.contains(['=', ':']) && is_made_up(rest)
    }

    /// Whether this belongs to the value in front of it, although it starts with a sign that can end one.
    pub(super) fn is_rest(&self, text: &str) -> bool {
        is_mixed(text) && !self.settings.is_match(text) && !text.contains("\":")
    }

    /// Where a value without quotes ends that goes on behind a quote or a sign at `from`.
    fn end_of_run(&self, text: &str, from: usize, is_named: bool, quotes: &Quotes) -> usize {
        let bytes = text.as_bytes();
        let last = (from + MAX_WORD).min(bytes.len());
        let run = |from: usize| {
            let run = bytes[from..last].iter();
            from + run.take_while(|byte| !byte.is_ascii_whitespace()).count()
        };
        let mut at = from;
        // Behind the last quote
        let mut part = from;
        while at < last {
            let byte = bytes[at];
            let slashes = slashes(&bytes[at..last]);
            let next = bytes.get(at + slashes).copied().unwrap_or(b' ');
            if byte.is_ascii_whitespace() {
                break;
            } else if is_quote(next) {
                let quote = Quote {
                    sign: next,
                    escapes: slashes,
                };
                // In a list, the quote of the next text stands behind the comma.
                let behind = &bytes[at + slashes + 1..];
                let is_list = behind.first() == Some(&b',')
                    && behind.get(slashes + 1) == Some(&next)
                    && behind[1..].iter().take(slashes).all(|byte| *byte == b'\\');
                if quotes.is_open(quote) || is_list {
                    break;
                }
                // One more name in quotes, and its value behind it
                let name = text.get(part..at).unwrap_or_default();
                let name = name.trim_start_matches(['\\', '"', '\'', '`']);
                if behind.trim_ascii_start().starts_with(b":") && is_name(name) {
                    at = part;
                    break;
                }
                part = at;
                at += slashes + 1;
            } else if slashes > 0 {
                let behind = at + slashes + 1;
                let rest = text.get(behind..).unwrap_or_default();
                let rest = rest
                    .split(|c: char| c.is_whitespace() || "\\\"'".contains(c))
                    .next();
                // A new line, or a sign as `\u0026`
                let hex = bytes[behind.min(last)..last].iter().take(4);
                let is_sign = match next {
                    b'n' | b'r' | b't' => !rest.is_some_and(is_more),
                    b'u' => hex.filter(|byte| byte.is_ascii_hexdigit()).count() == 4,
                    _ => next.is_ascii_whitespace(),
                };
                if is_sign {
                    break;
                }
                at = behind;
            } else if matches!(byte, b';' | b'&' | b',') {
                let end = run(at);
                let rest = text.get(at..end).unwrap_or_default();
                // Up to the quote around all of it, or with one that starts a value
                let quote = rest.find(['"', '\'', '`', '\\']).unwrap_or(rest.len());
                let is_end = quotes.end_of_word(text, at) <= at + quote;
                let length = if is_end { quote } else { quote + 1 };
                let rest = rest.get(..length).unwrap_or(rest);
                let is_last = !rest.contains(|c: char| c.is_ascii_alphanumeric());
                let command = rest.strip_prefix("&&").filter(|rest| !is_mixed(rest));
                let is_command = command.is_some_and(|rest| {
                    rest.is_empty()
                        || rest.starts_with(|c: char| c.is_ascii_lowercase() || "./$(".contains(c))
                });
                if !is_named
                    || is_command
                    || is_last && at + rest.len() == end
                    || self.settings.is_match(rest)
                {
                    break;
                }
                at += 1;
            } else if at == from && !byte.is_ascii_alphanumeric() {
                // The pattern stopped here for another reason.
                break;
            } else {
                at += 1;
            }
        }
        while at < bytes.len() && !text.is_char_boundary(at) {
            at += 1;
        }
        // What only closes something is no part of it.
        let more = text.get(from..at).unwrap_or_default();
        if more.contains(|c: char| c.is_ascii_alphanumeric()) {
            at
        } else {
            from
        }
    }

    /// What stands behind the quote that an argument of an option starts with. Nothing if it has none.
    fn argument_in<'a>(&self, front: &'a str, quotes: &Quotes) -> Option<&'a str> {
        let at = front.rfind(['"', '\'', '`'])?;
        let quote = Quote {
            sign: front.as_bytes()[at],
            escapes: escapes(front, 0, at),
        };
        let before = &front[..at - quote.escapes];
        let is_argument = quotes.is_open(quote) && self.before_quote.is_match(before);
        is_argument.then(|| &front[at + 1..])
    }

    /// Where a password of several words ends, if nothing else is on its line.
    fn end_of_phrase(&self, found: &Found<'_>, end: usize, quotes: &Quotes) -> usize {
        let (text, line) = (found.text, quotes.line);
        let name = &text[found.start.max(line).min(found.value.start)..found.value.start];
        let first = &text[found.value.start..end];
        if !text[end..].starts_with(' ')
            || first.contains(HIDDEN)
            || self.explains.is_match(first)
            || !self.phrase_name.is_match(name)
        {
            return end;
        }
        // `NAME=x y` can also be a variable in front of a command.
        let is_assigned = !name.contains([':', '：', ' ']);
        let Some(front) = front_of(text, line, found.start.max(line)) else {
            return end;
        };
        let is_label = if name.contains('=') {
            self.assigned
                .is_match(self.argument_in(front, quotes).unwrap_or(front))
        } else {
            self.label.is_match(front)
        };
        let rest = &text[end..];
        let rest = match rest.char_indices().nth(MAX_REST) {
            Some((limit, _)) => &rest[..limit],
            None => rest,
        };
        if !is_label {
            let more = self
                .more_words
                .captures(rest)
                .and_then(|found| found.get(1));
            let more = more.filter(|more| {
                let next = more.as_str().split_whitespace().next().unwrap_or_default();
                front.ends_with(';') && !self.command.is_match(next) && !is_program(next)
            });
            return end + more.map_or(0, |more| more.end());
        }
        let rest = rest.split(['\r', '\n']).next().unwrap_or_default();
        let mut last = end;
        let mut at = end;
        for word in rest.split_inclusive(' ') {
            let start = at;
            at += word.len();
            let word = word.trim_end();
            if word.is_empty() {
                continue;
            }
            if self.next.is_match(word) {
                // In `x = y`, the name is the word in front.
                let is_sign = word.starts_with(['=', ':']);
                return if is_assigned || is_sign { end } else { last };
            }
            let program = word.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            let is_command = last == end && (self.command.is_match(program) || is_program(program));
            if is_assigned && (is_command || word.starts_with(['-', '/', '.', '$', '~'])) {
                return end;
            }
            if let Some(stop) = stop_in(text, start..start + word.len(), quotes) {
                return if stop > start { stop } else { last };
            }
            if let Some(at) = word
                .find(';')
                .filter(|at| self.settings.is_match(&word[*at..]))
            {
                return start + at;
            }
            last = start + word.len();
            // The end of an element in XML. One word would go on up to here too.
            if word.contains("</") {
                break;
            }
        }
        last
    }
}

/// What stands on a line that starts at `line`, up to `to`. Nothing if that is more than a label has.
fn front_of(text: &str, line: usize, to: usize) -> Option<&str> {
    let from =
        (to.saturating_sub(MAX_LABEL).max(line)..=to).find(|at| text.is_char_boundary(*at))?;
    let front = &text[from..to];
    // A line can also end with `\n` as two signs.
    match front.rfind("\\n") {
        Some(end) => front.get(end + 2..),
        None => (from == line).then_some(front),
    }
}

/// Whether this is a word that can name a value.
fn is_name(word: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
    word.len() > 1 && word.chars().all(is_plain) && !is_mixed(word)
}

/// Whether what stands behind `\n` goes on with a password that has these two signs in it.
fn is_more(part: &str) -> bool {
    is_mixed(part) || !part.contains(['=', ':']) && is_made_up(part)
}

/// Where a word has a quote that closes an open one, or a new line as `\n`.
fn stop_in(text: &str, word: Range<usize>, quotes: &Quotes) -> Option<usize> {
    let bytes = text.as_bytes();
    word.clone().find(|at| {
        let slashes = slashes(&bytes[*at..word.end]);
        let next = bytes.get(at + slashes).copied().unwrap_or(b' ');
        let quote = Quote {
            sign: next,
            escapes: slashes,
        };
        let is_end = is_quote(next) && quotes.is_open(quote);
        is_end || slashes > 0 && matches!(next, b'n' | b'r' | b't')
    })
}

/// Where the quote stands on this line that closes a value.
fn closing(text: &str, from: usize, quote: Quote) -> Option<usize> {
    let bytes = text.as_bytes();
    let last = (from + MAX_REST).min(bytes.len());
    let mut at = from;
    while at < last && bytes[at] != b'\n' {
        let slashes = slashes(&bytes[at..last]);
        if bytes.get(at + slashes) == Some(&quote.sign) && slashes == quote.escapes {
            return Some(at);
        }
        at += slashes + 1;
    }
    None
}
