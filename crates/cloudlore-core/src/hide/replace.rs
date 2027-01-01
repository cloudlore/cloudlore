//! Replacing what one pattern finds in a text.

use regex::Regex;

use super::ends::{Found, Quotes};
use super::looks::{is_code, is_long_code, is_made_up, is_plain_path, is_random, is_variable};
use super::settings::has_more_words;
use super::{HIDDEN, Hider};

/// Replaces every secret that `pattern` finds. Nothing if there is none.
///
/// A pattern can also match something that only looks like a secret. Then it has one of the groups
/// `keep`, `kms`, `file`, `ssh` and `image`, and the search goes on right behind that. So what
/// follows it is still checked. The same goes for what `Plain::is_setting` and
/// `NextName::is_in` find, and for a value in one of
/// the groups `unsure`, `odd`, `made`, `any` and `long` that does not look like a secret, for a `path`, and for
/// a variable as `all` of the value.
///
/// The group `line` goes on up to the end of the line, or to the quote around it.
///
/// If the group `first` is a key in base64, nothing behind it is a part of the value.
///
/// After the group `open`, all goes up to the brace that belongs to that one. After `marker`, all goes
/// up to the line that has only that.
pub(super) fn replace(
    pattern: &Regex,
    replacement: &str,
    text: &str,
    hider: &Hider,
) -> Option<String> {
    let mut clean = String::new();
    let (mut done, mut at) = (0, 0);
    let mut quotes = Quotes::default();
    let ends_with_value = replacement.ends_with("}[hidden]") && !replacement.contains("${tag}");
    while let Some(found) = pattern.captures_at(text, at) {
        let whole = found.get(0)?;
        let mut groups = ["keep", "kms", "file", "ssh", "image"].iter();
        let kept = groups.find_map(|group| found.name(group)).or_else(|| {
            let start = found.name("start")?;
            // It has no value of its own if it is the only thing that matched.
            // A password can start with a brace too, and then only two signs of it are here.
            let is_plain = start.end() < whole.end()
                && found.name("open").is_none()
                && hider
                    .plain
                    .is_setting(&text[..start.end()], &text[start.end()..whole.end()])
                && !has_more_words(
                    &text[..start.end()],
                    &text[start.end()..whole.end()],
                    &text[whole.end()..],
                );
            let is_other = found
                .name("signs")
                .is_some_and(|signs| !hider.ends.is_value(signs.as_str()));
            (is_plain || is_other || is_only_a_word(text, &found)).then_some(start)
        });
        // What another pattern hid can have a bracket behind it, which is no part of the value.
        let start = found.name("start").or_else(|| found.get(1));
        let from = start.map_or(whole.start(), |start| start.end());
        let is_hidden = |value: &str| {
            let rest = value.strip_prefix(HIDDEN);
            rest.is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| ")]},;".contains(c)))
        };
        let behind = found.get(2).filter(|_| replacement.ends_with("${2}"));
        let behind = behind.or_else(|| found.name("end"));
        // `KEY=aB3= run` has no name in front of `run`.
        let first = found.name("first").filter(|first| is_code(first.as_str()));
        let end = first.map_or(whole.end(), |first| first.end());
        let to = behind.map_or(end, |behind| behind.start());
        let value = text.get(from..to).unwrap_or_default();
        if kept.is_none() && is_hidden(value) {
            at = end;
            continue;
        }
        // In "the password Summer24pass: for all", it is no name. The value of one is hidden by then.
        let is_word = has_looks(&found) && is_made_up(value) && !value.contains(['_', '-', '.']);
        let is_next = || {
            let behind = text.get(to..).unwrap_or_default();
            !is_word && hider.next_name.is_in(value, behind)
        };
        let kept = kept.or_else(|| start.filter(|_| is_next()));
        at = if let Some(kept) = kept {
            // It must go on, also if the start is empty.
            kept.end().max(at + usize::from(kept.is_empty()))
        } else {
            clean.push_str(&text[done..whole.start()]);
            found.expand(replacement, &mut clean);
            done = if let Some(open) = found.name("open") {
                closing_brace(text, open.start())
            } else if let Some(marker) = found.name("marker") {
                heredoc_end(text, whole.end(), marker.as_str())
            } else if replacement.ends_with(HIDDEN) && has_looks(&found) {
                let end = rest_of_value(text, whole.end());
                // The marks around the value in Markdown, as in `**x**`
                let marks = text[..from].len() - text[..from].trim_end_matches('*').len();
                let value = &text[whole.start()..end];
                let closing = value.len() - value.trim_end_matches('*').len();
                end - closing.min(marks)
            } else {
                end
            };
            if ends_with_value && found.name("open").is_none() {
                quotes.go_to(text, from);
                let place = Found {
                    text,
                    start: whole.start(),
                    value: from..done,
                    is_line: found.name("line").is_some(),
                };
                let (end, all) = hider.ends.end_of(&place, &quotes);
                done = end;
                if let Some(all) = all {
                    // The quote that closes the value
                    let quote = text[end..]
                        .find(['"', '\'', '`'])
                        .map_or(end, |at| end + at + 1);
                    clean.push_str(&text[end..quote]);
                    done = all;
                }
                quotes.skip_to(text, done);
            }
            done
        };
        if !text.is_char_boundary(at) {
            return None;
        }
    }
    (done > 0).then(|| clean + &text[done..])
}

/// Whether only the look of the value says that it is a secret.
fn has_looks(found: &regex::Captures<'_>) -> bool {
    ["unsure", "odd", "made", "any", "long"]
        .iter()
        .any(|group| found.name(group).is_some())
}

/// How far [`rest_of_value`] looks. Without a limit, a long text without spaces takes very long.
const MAX_REST: usize = 256;

/// Where a value really ends that a pattern found up to `end`. A password can have a sign in it at
/// which the pattern stops, as in `a1b2=c3d4`. What only closes a bracket or a sentence is no part of
/// it, and neither is one more name and its value, as in `a1b2;port=80`.
fn rest_of_value(text: &str, end: usize) -> usize {
    let rest = text.get(end..).unwrap_or_default();
    let stop = |c: char| !c.is_ascii_graphic() || "\"'`\\<>[]".contains(c);
    // All of these are one byte long.
    let length = rest
        .chars()
        .take(MAX_REST)
        .take_while(|c| !stop(*c))
        .count();
    let rest = &rest[..length];
    let is_between = |c: char| ",;&|".contains(c);
    let mut length = 0;
    for part in rest.split_inclusive(is_between) {
        // The first part goes on right behind the value. The others have a sign in front of them.
        let word = part.trim_end_matches(is_between);
        let is_first = length == 0;
        if !is_first && (word.contains(['=', ':']) || !is_made_up(word)) {
            break;
        }
        length += part.len();
    }
    // `=` is the end of a text in base64.
    let is_end = |c: char| !c.is_ascii_alphanumeric() && c != '=';
    end + rest[..length].trim_end_matches(is_end).len()
}

/// A word with more signs is hidden, however it looks. If the search went on inside of it, a long text
/// without a space would take very long.
const MAX_LOOK: usize = 1000;

/// Whether a match has a value that must look like a secret, and does not.
fn is_only_a_word(text: &str, found: &regex::Captures<'_>) -> bool {
    let mut looks = ["unsure", "odd", "made", "long"].iter();
    let value = looks.find_map(|group| found.name(group));
    if value.is_some_and(|value| value.len() > MAX_LOOK) {
        return false;
    }
    // Up to the sign at which the pattern stops, and with all behind it. A bracket that opens can also
    // be a call in some code.
    let has_look = |value: regex::Match<'_>, looks: fn(&str) -> bool| {
        let behind = text.get(value.end()..).unwrap_or_default();
        let is_more = behind.starts_with(['=', '{', ')']) && !value.as_str().ends_with('$');
        let whole = is_more.then(|| text.get(value.start()..rest_of_value(text, value.end())));
        looks(value.as_str()) || whole.flatten().is_some_and(looks)
    };
    if let Some(value) = found.name("unsure") {
        let is_last = found.name("last").is_some()
            && !value.as_str().contains(['$', '{', '<'])
            && !value.as_str().contains(HIDDEN);
        return !(is_last || has_look(value, is_made_up));
    }
    if let Some(value) = found.name("odd") {
        return !has_look(value, is_random) || found.name("code").is_some();
    }
    if let Some(value) = found.name("made") {
        return !has_look(value, |value| is_random(value) || is_code(value));
    }
    if let Some(value) = found.name("path") {
        return is_plain_path(value.as_str());
    }
    if let Some(value) = found.name("all") {
        return is_variable(value.as_str());
    }
    if let Some(value) = found.name("long") {
        return !is_long_code(value.as_str());
    }
    let Some(rest) = found.name("any") else {
        return false;
    };
    let words = rest.as_str().split([' ', '\t', ',', '|']);
    let mut parts = words.flat_map(|word| {
        // `admin/x`, but not a path.
        let after = word.split_once('/').map(|(_, after)| after);
        let after = after.filter(|after| !after.contains('/'));
        // `new=x` and `admin:x`
        let value = word.rsplit(['=', ':']).next();
        let is_path = word.contains("//") || word.starts_with(['/', '~', '.']);
        let parts = [Some(word), after, value].into_iter().flatten();
        parts.filter(move |_| !is_path).collect::<Vec<_>>()
    });
    !parts.any(is_made_up)
}

/// Where the line starts that has only `marker`, at or behind `start`. Without one, that is the end of
/// the text.
fn heredoc_end(text: &str, start: usize, marker: &str) -> usize {
    let mut at = start;
    for line in text.get(start..).unwrap_or_default().split_inclusive('\n') {
        if line.trim() == marker {
            return at;
        }
        at += line.len();
    }
    text.len()
}

/// The end of what starts with the brace at `start`. If it never ends, that is the end of the text.
fn closing_brace(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut depth = 0_usize;
    let mut at = start;
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'"' | b'\'' => at = closing_quote(bytes, at).unwrap_or(at),
            _ => {}
        }
        at += 1;
        if depth == 0 {
            return at;
        }
    }
    text.len()
}

/// Where the text in quotes ends that starts at `start`. Nothing if that is not the start of one, or
/// if it does not end on its line, such as an apostrophe or the sign for inches.
fn closing_quote(text: &[u8], start: usize) -> Option<usize> {
    let quote = text.get(start)?;
    let escapes = |at: usize| {
        let before = text.get(..at).unwrap_or_default().iter().rev();
        before.take_while(|byte| **byte == b'\\').count()
    };
    // Inside of JSON in JSON, all quotes have a backslash, and those in them have three.
    let own = escapes(start);
    let before = text.get(..start - own)?.last();
    if *quote == b'\'' && !before.is_some_and(|byte| b" \t\n:,[{=(".contains(byte)) {
        return None;
    }
    let line = text.iter().enumerate().skip(start + 1);
    let mut ends = line
        .take_while(|(_, byte)| **byte != b'\n')
        .filter(|(_, byte)| *byte == quote);
    ends.find(|(at, _)| escapes(*at) % (2 * (own + 1)) == own)
        .map(|(at, _)| at)
}
