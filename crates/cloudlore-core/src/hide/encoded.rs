//! Secrets in text that is in base64 or percent-encoded.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt::Write as _;
use std::ops::Range;

use super::Hider;
use super::by_name::Names;
use super::json::parse;

/// Text in base64, in one line or in lines of the same length.
pub(super) const BASE64: &str =
    r"(?:[A-Za-z0-9+/]{60,}[ \t]*\r?\n[ \t]*)+[A-Za-z0-9+/]+={0,2}|[A-Za-z0-9+/_-]{16,}={0,2}";
/// How often a text can be base64 in base64. Each round looks at it more than once, so without a limit
/// a small text could take minutes. What goes deeper is hidden.
const MAX_CODES: usize = 3;

thread_local! {
    /// How deep the text is that is being looked at.
    static CODES: Cell<usize> = const { Cell::new(0) };
}

/// Text where every character that is not plain is written as `%20`. It can hold JSON.
pub(super) const ENCODED: &str =
    r"[A-Za-z0-9_.~*+:,{}\[\]()/=@!$;%-]*%[0-9A-Fa-f]{2}[A-Za-z0-9_.~*+:,{}\[\]()/=@!$;%-]*";

impl Hider {
    /// Whether a part of `text` is base64 with a secret in it. Most of what looks like base64 is a
    /// name or a path, and that does not give a text.
    pub(super) fn is_secret_code(&self, text: &str, run: &Range<usize>) -> bool {
        let Some(bytes) = decode_base64(&text[run.clone()]) else {
            return false;
        };
        if is_gzip(&bytes) {
            return true;
        }
        let Some(plain) = readable(&bytes) else {
            return false;
        };
        // A name and a password, as in the header of a request.
        let is_login = plain.contains(':') && self.basic.is_match(&text[..run.start]);
        let depth = CODES.get();
        if is_login || depth == MAX_CODES {
            return true;
        }
        CODES.set(depth + 1);
        let is_secret = matches!(self.scan(&plain), Cow::Owned(_));
        CODES.set(depth);
        is_secret
    }

    /// Text that is percent-encoded, once or more often, if it has a secret. It comes back encoded
    /// once.
    pub(super) fn scan_encoded(&self, text: &str) -> Option<String> {
        let plain = decode(text);
        // JSON is read as JSON. Not `scan`, because each round could find another code to decode.
        let hidden = match parse(&plain) {
            Some(before) => {
                let mut after = before.clone();
                self.hide_json(&mut after, Names::User);
                (after != before).then(|| after.to_string())
            }
            None => match self.scan_known(&plain) {
                Cow::Owned(hidden) if hidden != plain => Some(hidden),
                _ => None,
            },
        };
        // Some of it may be readable now, so a later look would find more.
        hidden.map(|hidden| self.scan_known(&encode(&hidden, text)).into_owned())
    }
}

/// The bytes as a text. PowerShell writes its commands in UTF-16. A few signs can be something else, such
/// as the letters of an old encoding or the end of a text in C. Nothing for what is no text.
fn readable(bytes: &[u8]) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks();
    let plain = pairs.iter().filter(|pair| pair[0] != 0 && pair[1] == 0);
    if bytes.len() > 7 && rest.is_empty() && plain.count() * 4 > pairs.len() * 3 {
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        return Some(String::from_utf16_lossy(&units));
    }
    let text = String::from_utf8_lossy(bytes);
    let is_odd =
        |c: char| c == char::REPLACEMENT_CHARACTER || c.is_control() && !c.is_ascii_whitespace();
    let odd = text.chars().filter(|c| is_odd(*c)).count();
    (odd * 10 <= text.chars().count()).then(|| text.replace(is_odd, " "))
}

/// Reads `%22` as `"`, and `%2522` too.
fn decode(text: &str) -> String {
    let hex = |at: usize| {
        let byte = |at: usize| char::from(*text.as_bytes().get(at)?).to_digit(16);
        u8::try_from(byte(at)? * 16 + byte(at + 1)?).ok()
    };
    let mut plain = Vec::new();
    let mut at = 0;
    while let Some(byte) = text.as_bytes().get(at) {
        at += 1;
        let mut value = match byte {
            b'%' => hex(at),
            b'+' => Some(b' '),
            _ => None,
        };
        if *byte == b'%' && value.is_some() {
            at += 2;
            while let Some(b'%') = value
                && let Some(next) = hex(at)
            {
                value = Some(next);
                at += 2;
            }
        }
        plain.push(value.unwrap_or(*byte));
    }
    String::from_utf8_lossy(&plain).into_owned()
}

/// Writes every character as a code that was not plain in `like`.
fn encode(text: &str, like: &str) -> String {
    let mut code = String::new();
    for c in text.chars() {
        match c {
            ' ' if like.contains('+') => code.push('+'),
            c if c.is_ascii_alphanumeric() || "-_.~".contains(c) => code.push(c),
            c if !"+%".contains(c) && like.contains(c) => code.push(c),
            c => {
                for byte in c.to_string().bytes() {
                    let _ = write!(code, "%{byte:02X}");
                }
            }
        }
    }
    code
}

/// Whether this is how a file starts that gzip made. Nothing here can look inside. A name such as
/// `H4sIservice` starts in the same way, so the rest of the start has to fit too. The system is 19 if
/// the zlib of a Mac made it, as in Node and Python there.
fn is_gzip(bytes: &[u8]) -> bool {
    let known_system = |system: &u8| matches!(*system, 0..=13 | 19 | 255);
    bytes.starts_with(&[0x1f, 0x8b, 8])
        && bytes.get(3).is_some_and(|flags| *flags < 32)
        && bytes.get(9).is_some_and(known_system)
}

/// The bytes that base64 stands for, also if it is the kind for addresses or lacks the end. Nothing
/// for anything else.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0_u32, 0);
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff).ok()?);
        }
    }
    Some(bytes)
}
