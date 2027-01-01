//! Whether a word looks like a secret, or like a path, a variable, an ID or another plain word.

use super::HIDDEN;

/// Whether a word looks like nobody would write it in a sentence.
pub(super) fn is_made_up(word: &str) -> bool {
    let word = word.trim_end_matches(['.', ',', ';', ':', ')', '!', '?', '*']);
    let is_name = word.starts_with(['$', '/', '~', '.', '<', '{', '%', '(', '-', '*', '|'])
        || word.starts_with("arn:")
        || word.contains(HIDDEN)
        || word.contains("://")
        || word.contains("](")
        || word.ends_with(['(', '}', '>']);
    // The servers of GitHub: `ubuntu-26.04`
    let version = word.strip_prefix("ubuntu-").unwrap_or(word);
    let is_known = is_address(word) || is_algorithm(word) || is_id_or_version(version);
    if word.len() < 6 || !word.is_ascii() || is_name || is_known {
        return false;
    }
    let has = |kind: fn(&char) -> bool| word.chars().filter(kind).count();
    let digits = has(char::is_ascii_digit);
    let letters = has(char::is_ascii_alphabetic);
    let signs = has(|c| "!#$%^&*@".contains(*c));
    // `aBcDeFgH`, but not `myOwnName`
    let pairs = word.as_bytes().windows(2);
    let turns = pairs
        .filter(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
        .count();
    let is_date = word.len() > 9
        && word.bytes().take(4).all(|b| b.is_ascii_digit())
        && word.as_bytes()[4] == b'-';
    // `web-server-2`
    let is_number = |part: &str| part.len() < 5 && part.bytes().all(|b| b.is_ascii_digit());
    let is_joined = word.contains(['-', '_'])
        && word
            .split(['-', '_'])
            .all(|part| part.bytes().all(|b| b.is_ascii_lowercase()) || is_number(part));
    !is_date && !is_joined && (digits > 0 && letters > 0 || signs > 0 && letters > 4 || turns > 2)
}

/// Whether a word looks like a program made it. This wants more than [`is_made_up`], for places where
/// most values are no secret.
pub(super) fn is_random(word: &str) -> bool {
    let word = word.trim_end_matches(['.', ',', ';', ':', ')', '!', '?', '*']);
    is_made_up(word) && !word.contains(['/', '.']) && is_mixed(word)
}

/// Whether a word has small and capital letters and digits, and hardly two of a kind in a row. In
/// `myOwnName2`, many are.
pub(super) fn is_mixed(word: &str) -> bool {
    let kind = |b: u8| {
        (
            b.is_ascii_lowercase(),
            b.is_ascii_uppercase(),
            b.is_ascii_digit(),
        )
    };
    let has = |kind: fn(&u8) -> bool| word.as_bytes().iter().any(&kind);
    let changes = word.as_bytes().windows(2);
    let changes = changes
        .filter(|pair| kind(pair[0]) != kind(pair[1]))
        .count();
    word.len() > 7
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_digit)
        && changes * 2 > word.len()
}

/// A long code in hex or base64, which can have too few kinds of letters for [`is_random`].
pub(super) fn is_code(word: &str) -> bool {
    let word = word.trim_end_matches(['.', ',', ';', ':', ')', '!', '?', '*']);
    let has = |kind: fn(&u8) -> bool| word.as_bytes().iter().any(kind);
    let has_digit = has(u8::is_ascii_digit);
    let is_hex = word.len() > 31
        && word.bytes().all(|b| b.is_ascii_hexdigit())
        && has_digit
        && has(u8::is_ascii_alphabetic);
    // A path can also have all three kinds, so one with only `/` has to be long.
    let is_base64 = (word.len() > 15 && word.contains(['+', '=']) || word.len() > 31)
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        && !word.starts_with('/')
        && has_digit
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_uppercase);
    is_hex || is_base64
}

/// `/run/app/token`, but not a password that starts with a slash.
pub(super) fn is_plain_path(text: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/_.-".contains(c);
    let has_folder = text.matches('/').count() > 1;
    text.starts_with('/')
        && has_folder
        && text.chars().all(is_plain)
        && !text.split('/').any(is_made_up)
}

/// Only the name of a variable, such as `"$DB_PASSWORD"`. In single quotes, a shell takes it as it is.
pub(super) fn is_variable(text: &str) -> bool {
    let text = text.trim_matches(['"', '\\']);
    let name = text.strip_prefix('$').map(|name| {
        let inside = name
            .strip_prefix('{')
            .and_then(|name| name.strip_suffix('}'));
        inside.unwrap_or(name)
    });
    name.is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// A host such as `db1.example.com`, a file such as `a1.json`, or an e-mail address.
fn is_address(word: &str) -> bool {
    let word = word.split_once('@').map_or(word, |(_, host)| host);
    let word = word.split([':', '/']).next().unwrap_or(word);
    let Some((start, end)) = word.rsplit_once('.') else {
        return false;
    };
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    (2..=6).contains(&end.len())
        && end.bytes().all(|b| b.is_ascii_lowercase())
        && !start.is_empty()
        && start.chars().all(is_plain)
}

/// How the IDs of EC2 start that can have only 8 characters behind that.
const OLD_IDS: &[&str] = &[
    "i", "r", "ami", "vol", "snap", "sg", "vpc", "subnet", "eni", "rtb", "igw", "acl", "eipalloc",
    "pcx", "vgw", "cgw", "vpn", "dopt", "vpce", "pl", "fs", "fsmt",
];

/// An ID of EC2 such as `vpc-0a1b2c3d`, or a version such as `v1.2.3-beta4`.
fn is_id_or_version(word: &str) -> bool {
    let is_id = word.split_once('-').is_some_and(|(kind, id)| {
        (1..=10).contains(&kind.len())
            && kind.bytes().all(|b| b.is_ascii_lowercase())
            // The short ones are from before 2016. A word and a date looks the same.
            && (id.len() == 17 || id.len() == 8 && OLD_IDS.contains(&kind))
            && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    let word = word.strip_prefix('v').unwrap_or(word);
    let (number, rest) = word.split_once('-').unwrap_or((word, ""));
    let mut parts = number.split('.');
    let is_number =
        |part: &str| (1..=4).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    let is_version = number.contains('.')
        && parts.all(is_number)
        && rest.len() < 9
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.');
    is_id || is_version
}

/// A name with a number, such as `ED25519`, `sha256` or `AES-256-GCM`.
fn is_algorithm(word: &str) -> bool {
    const NAMES: &[&str] = &[
        "aes", "base", "curve", "ec", "ecdsa", "ed", "es", "hmac", "hs", "md", "oauth", "ps", "rs",
        "rsa", "secp", "sha", "ssl", "tls", "utf", "x",
    ];
    let word = word.to_ascii_lowercase();
    let name = word.trim_start_matches(|c: char| c.is_ascii_lowercase());
    let start = &word[..word.len() - name.len()];
    NAMES.contains(&start) && word.len() < 24 && !name.is_empty()
}

/// Whether a text has at least 12 letters and digits in a row, with some of both.
pub(super) fn is_long_code(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric()).any(|run| {
        run.len() > 11
            && run.contains(|c: char| c.is_ascii_digit())
            && run.contains(|c: char| c.is_ascii_alphabetic())
    })
}
