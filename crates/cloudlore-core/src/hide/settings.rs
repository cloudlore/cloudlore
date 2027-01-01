//! Settings that have the name of a secret and are none, such as `TOKEN_LIMIT=100`.

use regex::Regex;

use super::looks::is_long_code;

/// Settings about secrets that are none, such as `TOKEN_LIMIT=100`. Each has the end of a name, and
/// how its value looks. A value that looks different can be a secret after all.
const PLAIN_SETTINGS: &[(&str, &str)] = &[
    (
        r"max[_.-]?tokens?|tokens?[_.-]?per[_.-]?[a-z]+|(?:token|password|secret|credential|auth|session|key)s?[_.-]?(?:[a-z]+[_.-]?)?(?:ttl|expiry|expiration|limit|count|length|days|hours|minutes|seconds|timeout|age|size|attempts|retries|iterations)",
        "[0-9]{1,7}(?:ms|s|m|h|d|min|days?|hours?)?",
    ),
    (
        r"(?:token|password|secret|credential|auth|signature|encryption|key)s?[_.-]?(?:type|mode|provider|policy|rotation|method|backend|engine|driver|scheme|format|algorithm|manager|store|region|encoding|strategy|enabled|required)",
        "[a-z][a-z_-]{0,30}(?:-[0-9])?",
    ),
    (
        r"(?:token|password|secret|credential|key)s?[_.-]?(?:name|arn|prefix|header)|secret[_.-]?id",
        r"arn:aws[a-z0-9-]*:[a-z0-9-]+:[a-z0-9-]*:[0-9]*:[a-z0-9_/+=.@:-]+|[a-z][a-z]*(?:[_./-][a-z]+)*",
    ),
    (
        r"(?:token|password|secret|credential|key)s?[_.-]?(?:file|path|dir|directory|folder)",
        r"(?:~|\.{1,2})?/[a-z0-9_./-]+",
    ),
    (
        r"(?:token|auth|password[_.-]?reset)[_.-]?(?:url|uri|endpoint)",
        r"https?://[a-z0-9.-]+(?::[0-9]+)?(?:/(?:oauth2|v[0-9]{1,2}|[a-z_.-]{0,14}|(?-i:[a-z_.-]*)))*",
    ),
    (
        r"auth|(?:^|[\s\x22'])--?(?:pass|set|enable|disable|use|skip|allow|require|with|no)-[a-z-]+",
        "true|false|none|yes|no|on|off|enabled|disabled",
    ),
    (
        "auth",
        "cognito|iam|aws_iam|oauth2?|oidc|openid|saml|sso|ldap|kerberos|mtls|jwt|basic|bearer|required|optional|public",
    ),
    (
        "(?:token|password|secret|credential|key)s?",
        r"true|false|none|null|n/a|\{#{1,4}(?:\}(?:</[a-z0-9]+>)*)?",
    ),
    (
        r"(?:token|jwt|auth)[_.-]?(?:issuer|audience)|(?:token|password|secret|credential|key)s?[_.-]?(?:owner|team)",
        r"(?:https?://)?(?-i:[a-z]+(?:[/._-][a-z]{1,16})*)(?:-[a-z0-9]{1,3})?/?",
    ),
    (
        r"(?:token|password|secret|credential|key|key[_.-]?id)s?[_.-]?param(?:eter)?(?:[_.-]?(?:name|path))?",
        r"(?-i:/?[a-z]+(?:[/._-][a-z]{1,16})*)",
    ),
    (
        r"(?:project|jira|issue|tenant|cost|team)[_. -]?key",
        "(?-i:[A-Z]{2,10})(?:-[0-9]{1,6})?",
    ),
];

/// Characters of the name of a setting that are looked at.
const MAX_NAME: usize = 100;

/// Whether the value only starts with a word such as `none`, as in `password: none of them`. One more
/// name, a remark or an option behind it is no part of the value.
pub(super) fn has_more_words(name: &str, value: &str, behind: &str) -> bool {
    let is_word = ["true", "false", "none", "null", "n/a"]
        .iter()
        .any(|word| value.trim().eq_ignore_ascii_case(word));
    let blank = [' ', '\t'];
    // Not the whole line, because it can be long and have many such names.
    let next = behind.trim_start_matches(blank).split(char::is_whitespace);
    is_word
        && name.trim_end().ends_with(':')
        && behind.starts_with(blank)
        && next.take(1).any(|next| {
            !next.is_empty()
                && !next.contains([':', '='])
                && !next.starts_with(|c: char| "#(/-&|;,}])".contains(c))
        })
}

/// See [`PLAIN_SETTINGS`].
pub(super) struct Plain(Vec<(Regex, Regex)>);

impl Plain {
    pub(super) fn new() -> Result<Self, regex::Error> {
        let both = PLAIN_SETTINGS.iter().map(|(name, value)| {
            let end = r#"(?:"\s*\{[^{}]*\bdefault\s*=)?[\\"'\]\s:=>*_`,|?-]*$"#;
            let name = format!("(?i)(?:^|[^a-z]|(?-u:\\b)|[a-z0-9])(?:{name}){end}");
            Ok((
                Regex::new(&name)?,
                Regex::new(&format!("(?i)^(?:{value})$"))?,
            ))
        });
        Ok(Self(both.collect::<Result<_, regex::Error>>()?))
    }

    /// `name` can have more in front and what stands between it and the value. The value can have
    /// quotes, and what follows it.
    pub(super) fn is_setting(&self, name: &str, value: &str) -> bool {
        // Only the end counts.
        let from = name.len().saturating_sub(MAX_NAME);
        let name = (from..name.len())
            .find_map(|at| name.get(at..))
            .unwrap_or(name);
        let value = value.trim_matches(|c: char| c.is_whitespace() || "\"'\\`,;)}]".contains(c));
        let mut fits = self
            .0
            .iter()
            .filter(|(names, values)| values.is_match(value) && names.is_match(name));
        fits.next().is_some() && !is_long_code(value)
    }
}
