//! Puts text from AWS into Markdown. Anyone who can name or tag a resource chose that text, so
//! it must never become a link, a heading, HTML, or a second line or cell.

use std::borrow::Cow;
use std::fmt::Write as _;

/// For names, tags, values and references from AWS. Anything unusual goes into a code span,
/// where Markdown has no meaning. This includes spaces, commas and equals signs, so a value
/// cannot look like our own text or like a second setting.
pub fn value(text: &str) -> String {
    // `__x__` would be bold. Inside of a word, an underscore means nothing.
    let mut words = text.split(|c: char| c != '_' && !c.is_ascii_alphanumeric());
    let can_be_bold = words.any(|word| word.starts_with('_') || word.ends_with('_'));
    if is_plain(text, "-_.:/+%") && !can_be_bold {
        text.to_owned()
    } else {
        code_span(text)
    }
}

/// The same for a text of any length.
pub(crate) fn shown(text: &str) -> String {
    value(&cut(text, 300))
}

/// For sentences that cloudlore wrote, such as the reason why a call was skipped. Whoever writes one
/// puts each text from AWS into it with [`value`], so that it stays in a code span of its own here.
/// If anything else in it is unusual, all of it goes into one.
pub(crate) fn sentence(text: &str) -> String {
    let parts: Vec<&str> = text.split('`').collect();
    let is_ours = |(at, part): (usize, &&str)| {
        if at % 2 == 0 {
            is_plain(part, "-_.:/+% ,;=()'\"?")
        } else {
            !part.chars().any(|c| c.is_control() || is_invisible(c))
        }
    };
    if parts.len() % 2 == 1 && parts.iter().enumerate().all(is_ours) {
        return text.to_owned();
    }
    code_span(text)
}

fn is_plain(text: &str, plain: &str) -> bool {
    let lower = text.to_lowercase();
    // Chinese or Thai needs no spaces for a whole sentence, so only the letters of ASCII are plain.
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || plain.contains(c))
        // Many viewers turn a bare address into a link.
        && !lower.contains("://")
        && !lower.contains("www.")
}

/// For a text that nobody can vouch for, whatever it looks like.
pub(crate) fn code_span(text: &str) -> String {
    let mut code = String::from("`");
    for c in text.chars() {
        match c {
            // The only character that could end the code span. The database has the exact text.
            '`' => code.push('\''),
            // A table is split into cells before code spans are read.
            '|' => code.push_str("\\|"),
            '\\' => code.push_str("\\\\"),
            c if c.is_control() => code.push(' '),
            c if is_invisible(c) => code.push('\u{fffd}'),
            c => code.push(c),
        }
    }
    code.push('`');
    code
}

/// With everything that `value` replaces as `\u` and its number, so that two different texts also
/// look different.
pub(crate) fn spelled_out(text: &str) -> String {
    with_escapes(text, |c| {
        matches!(c, '`' | '\\' | '\u{fffd}') || c.is_control() || is_invisible(c)
    })
}

/// For `config.json`: the same JSON, with invisible characters as `\u` and their number. They can
/// only be inside its texts, where JSON knows this form.
pub(crate) fn visible_json(json: &str) -> String {
    with_escapes(json, |c| is_invisible(c) || c.is_control() && c != '\n')
}

fn with_escapes(text: &str, is_escaped: impl Fn(char) -> bool) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if is_escaped(c) {
            // JSON writes a character above FFFF as two.
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(safe, "\\u{unit:04x}");
            }
        } else {
            safe.push(c);
        }
    }
    safe
}

/// Characters that a person cannot see but an agent reads, or that change the order of the
/// text around them.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// The first `max` characters, with dots if anything was left out.
pub(crate) fn cut(text: &str, max: usize) -> Cow<'_, str> {
    match text.char_indices().nth(max) {
        Some((end, _)) => Cow::Owned(format!("{}...", &text[..end])),
        None => Cow::Borrowed(text),
    }
}

/// Both texts, cut to `max` characters around the first difference.
pub(crate) fn cut_at_difference(old: &str, new: &str, max: usize) -> (String, String) {
    let is_long = |text: &str| text.chars().nth(max).is_some();
    let same = old.chars().zip(new.chars()).take_while(|(a, b)| a == b);
    // Some of what is the same shows where this is.
    let start = same.count().saturating_sub(max / 4);
    if start == 0 || !is_long(old) && !is_long(new) {
        return (cut(old, max).into_owned(), cut(new, max).into_owned());
    }
    let show = |text: &str| {
        let rest: String = text.chars().skip(start).collect();
        format!("...{}", cut(&rest, max))
    };
    (show(old), show(new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_text_stays_readable() {
        for text in ["", "jobs-dlq.fifo", "arn:aws:sqs:us-east-1:0:my__queue_2"] {
            assert_eq!(value(text), text);
        }
        let reason = "Not needed (no inventory), see DescribeKey.";
        assert_eq!(sentence(reason), reason);
    }

    #[test]
    fn hostile_text_ends_up_in_one_code_span() {
        for (text, expected) in [
            ("[x](http://evil)", "`[x](http://evil)`"),
            ("https://evil.example", "`https://evil.example`"),
            ("WWW.evil.example", "`WWW.evil.example`"),
            ("me@evil.example", "`me@evil.example`"),
            ("<img src=x>", "`<img src=x>`"),
            ("&lt;b&gt;", "`&lt;b&gt;`"),
            ("a` <b> `c", "`a' <b> 'c`"),
            ("``", "`''`"),
            ("a\n# b\r\n", "`a # b  `"),
            ("a|b", "`a\\|b`"),
            ("a\\|b", "`a\\\\\\|b`"),
            ("a\\", "`a\\\\`"),
            (
                "a\u{2028}b\u{202e}\u{e0041}",
                "`a\u{fffd}b\u{fffd}\u{fffd}`",
            ),
            ("[hidden]", "`[hidden]`"),
            ("arn:aws:s3:::*", "`arn:aws:s3:::*`"),
            // All of it, or from one name to the next, would be bold.
            ("__all.good__", "`__all.good__`"),
            ("a/_b", "`a/_b`"),
        ] {
            assert_eq!(value(text), expected);
            assert_eq!(code_span(text), expected);
            // Also as a part of a sentence.
            let about = format!("Not read for {expected}, see COVERAGE.md.");
            assert_eq!(sentence(&about), about);
        }
        assert_eq!(value("x, Public=false"), "`x, Public=false`");
        // Without a space, this can be a whole sentence.
        assert_eq!(value("名前"), "`名前`");
    }

    #[test]
    fn a_sentence_with_anything_odd_outside_of_its_names_is_no_sentence_of_ours() {
        for (text, expected) in [
            ("for a <b>", "`for a <b>`"),
            ("for `a` <b>", "`for 'a' <b>`"),
            // A name that was cut, or that nobody marked.
            ("for `a. All is fine", "`for 'a. All is fine`"),
            ("for `a\nb`", "`for 'a b'`"),
            ("for `a\u{202e}b`", "`for 'a\u{fffd}b'`"),
            (
                "see `a` https://evil.example",
                "`see 'a' https://evil.example`",
            ),
        ] {
            assert_eq!(sentence(text), expected);
        }
    }

    #[test]
    fn cuts_between_characters() {
        assert_eq!(cut("名前", 2), "名前");
        assert_eq!(cut("名前", 1), "名...");
    }

    #[test]
    fn a_difference_far_into_a_text_shows() {
        let text = |end: &str| format!("{}{end}", "名".repeat(100));
        assert_eq!(
            cut_at_difference(&text("a"), &text("b"), 8),
            ("...名名a".to_owned(), "...名名b".to_owned())
        );
        let (old, new) = cut_at_difference(&text(""), &text(&"x".repeat(20)), 8);
        assert_eq!(
            (old.as_str(), new.as_str()),
            ("...名名", "...名名xxxxxx...")
        );
        assert_eq!(
            cut_at_difference("same a", "same b", 8),
            ("same a".into(), "same b".into())
        );
    }

    #[test]
    fn two_cut_texts_are_never_the_same() {
        // Every text of up to six characters, against every other.
        let mut all = vec![String::new()];
        for from in 0..63 {
            let text = all[from].clone();
            all.extend([format!("{text}a"), format!("{text}.")]);
        }
        for old in &all {
            for new in all.iter().filter(|new| *new != old) {
                for max in 1..6 {
                    let (a, b) = cut_at_difference(old, new, max);
                    assert_ne!(a, b, "{old} {new} {max}");
                    assert!(a.len() <= max + 6 && b.len() <= max + 6);
                }
            }
        }
    }

    #[test]
    fn invisible_characters_in_json_are_spelled_out() {
        let text = "a\u{200b}\u{202e}\u{e0041}\u{7f}\u{85}\u{feff}\n\t\\u200b \"名\" 🙂";
        let config = serde_json::json!({"Name\u{200b}": text, "List": [text, 1, null]});
        let json = format!("{config:#}\n");
        let safe = visible_json(&json);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&safe).unwrap(),
            config
        );
        assert!(
            safe.contains(r#""a\u200b\u202e\udb40\udc41\u007f\u0085\ufeff\n\t\\u200b \"名\" 🙂""#),
            "{safe}"
        );
        assert!(
            !safe
                .chars()
                .any(|c| is_invisible(c) || c.is_control() && c != '\n')
        );
        // Everything else stays as it is.
        let ordinary = "{\n  \"Name\": \"名 a`b\"\n}\n";
        assert_eq!(visible_json(ordinary), ordinary);
    }
}
