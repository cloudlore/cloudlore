//! Secrets in labels of Markdown, web tokens, addresses, headers and cookies.

use crate::hide::HIDDEN;

pub(super) const ADDRESSES: &[(&str, &str)] = &[
    // Two labels in Markdown, one after the other. If the first has no value, the rules further down
    // would take the second label for it. So what follows the second one is hidden before that.
    (
        concat!(
            "(?i)(?P<keep>",
            public_key!(),
            r")[*_`]{0,3}:|(?P<start>(?:",
            word!(),
            "|",
            short!(),
            "|",
            any_key!(),
            r")(?::[*_`]{1,3}|[*_`]{1,3}:[*_`]{0,3})[ \t]*(?:(?:\r?\n|\\r?\\?n)[ \t]*)*",
            // One or more labels that have no value either, and then one that can have it, or only that
            // one. Its colon has a space behind it, because an ARN has colons too.
            "(?:(?:",
            label!(),
            r"[*_`]{0,3}[ \t]*(?:(?:\r?\n|\\r?\\?n)[ \t]*)+)+(?:",
            label!(),
            r"(?:[*_`]{1,3}[ \t]*|[ \t]+))?|",
            label!(),
            r"(?:[*_`]{1,3}[ \t]*|[ \t]+)))[^\r\n]+",
        ),
        "${start}[hidden]",
    ),
    // JSON web tokens
    (
        r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
        HIDDEN,
    ),
    // user:password@ in an address. The user can be an email address, and a password can have a slash
    // or an @ in it. The slashes can
    // be written as `\/`. After what looks like a port, nobody can tell where the host is, so all
    // of it goes. Without a colon, it is often a token.
    (
        r#"(:\\*/\\*/)[^/\s:"'<>\\]*:[0-9]{1,5}[^0-9@\s"'<>][^\s"'<>]*@[^\s"'<>]*"#,
        "${1}[hidden]",
    ),
    (r#"(:\\*/\\*/)[^/\s:"'<>\\]*:[^\s"'<>]*@"#, "${1}[hidden]@"),
    (r#"(:\\*/\\*/)[^/\s:"'<>?#\\]+@"#, "${1}[hidden]@"),
    (
        r"(?i)(\bjdbc:oracle:[a-z]+:[^/\s]+/)[^\s@]+@",
        "${1}[hidden]@",
    ),
    // name:password@tcp(host), name:password@host:port and name:password@/database, without a `//` in
    // front. An image such as `app:1.2@sha256:0f`, an ARN and a few other addresses look alike. The
    // host can be a variable. Only its whole name says that it is the digest of an image.
    (
        concat!(
            r#"(?i)(?:^|[\s"'`=,;|(\[{<>\\])(?P<keep>(?:arn:aws|jdbc:|npm:|jsr:|mailto:|sips?:|acct:|xmpp:)[^\s"'<>,;]*|[^\s"'<>@,;]*@sha(?:256|512):[0-9a-f]*|[^\s"'<>@,;]*@\$\{?(?:(?:[a-z0-9_]*_)?(?:digest|sha)|[a-z0-9_]*(?-i:[a-z0-9](?:Digest|Sha)))(?:1|256|512)?\}?(?:[\s"'`,;)\\]|$)|git@[a-z0-9.-]+:[a-z0-9_.-]+/)"#,
            r#"|(?P<start>(?:^|[\s"'`=,;|(\[{<>\\])(?:[^\s:@/"'<>=,;|(){}\[\]\\`0-9]|[0-9]+[a-z_])[^\s:/"'<>=,;|(){}\[\]\\`]*:)"#,
            r#"(?:[^\s"'<>/\\]|/[^\s"'<>/\\])[^\s"'<>]*"#,
            r"(?P<end>@(?:[a-z0-9+_-]*\(|(?:",
            host!(),
            r"+|\[[0-9a-f:.]+\]):(?:[0-9]{1,5}\b|",
            variable!(),
            ")|(?:[a-z]|",
            variable!(),
            ")",
            host!(),
            r"*/|\[[0-9a-f:.]+\]/|/[a-z_]|",
            variable!(),
            r#"(?:[\s"'`,;)\\]|$)))"#
        ),
        "${start}[hidden]${end}",
    ),
    // Values in the query of an address that work like a password: signed links, function keys.
    // The `&` can be written as `&amp;` or `\u0026`.
    (
        r#"(?i)((?:[?&]|&amp;|\\u0026)(?:x-amz-(?:signature|security-token|credential)|signature|sig|code|[a-z0-9_.-]*(?:key|token|secret|password|pass|pwd|auth))=)[^&\s"'<>\\]+"#,
        "${1}[hidden]",
    ),
    // Addresses that work without a login
    (
        r#"(?i)(\bhooks\.slack\.com\\*/[a-z]+\\*/|\bdiscord(?:app)?\.com\\*/api\\*/(?:v[0-9]+\\*/)?webhooks\\*/|\bwebhook\.office\.com\\*/|\bapi\.telegram\.org\\*/bot|\bevents\.pagerduty\.com\\*/integration\\*/|\bhooks\.zapier\.com\\*/hooks\\*/[a-z]+\\*/|\boutlook\.office(?:365)?\.com\\*/webhook\\*/|\bhook\.[a-z0-9]+\.make\.com\\*/|\bhc-ping\.com\\*/)[^\s"'<>]+"#,
        "${1}[hidden]",
    ),
    // Mattermost
    (r"(\\*/hooks\\*/)[a-z0-9]{26}\b", "${1}[hidden]"),
    // `Authorization: Token token="x"`. The next patterns would stop at the quote.
    (
        r#"(?i)(\bauthorization\\*["']?\s*(?:(?::=?|=>?)\s*\\*["']?|=+\s*\\*["']|==)[a-z0-9-]+\s+[a-z_-]+=\\*["'])[^"'\\\r\n]+"#,
        "${1}[hidden]",
    ),
    // Authorization headers. Some have several parts, so all of the line goes.
    (
        r#"(?i)(\bauthorization\\*["']?\s*(?:(?::=?|=>?)\s*\\*["']?|=+\s*\\*["']|==)(?:digest|aws4-hmac-sha256|hawk|oauth)\s+)(?P<line>[^\r\n']*)"#,
        "${1}[hidden]",
    ),
    // `Authorization: Bearer "x"`. Here too.
    (
        r#"(?i)(\bauthorization\\*["']?\s*(?:(?::=?|=>?)\s*\\*["']?|=+\s*\\*["']|==)[a-z0-9-]+[ \t]+\\*["']["']?)[^\s"'\\$+&.,;)][^\s"'\\]*"#,
        "${1}[hidden]",
    ),
    (
        r#"(?i)(\bauthorization\\*["']?\s*(?:(?::=?|=>?)\s*\\*["']?|=+\s*\\*["']|==)(?:[a-z0-9-]+\s+)?)[^\s"'\\=][^\s"'\\]*"#,
        "${1}[hidden]",
    ),
    (r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}", "${1}[hidden]"),
    // Other headers. Here a colon is enough, because the name stands alone. The marks of bold text in
    // Markdown can follow it. They are not the value.
    (
        r#"(?i)((?:^|[\s"'{,(])(?:x-[a-z0-9-]*(?:key|token|secret|auth|password)|[a-z0-9_]+_(?:pass|pw)|(?:[a-z0-9_]*_)?(?:password|passwd|pwd|passphrase|psk|(?:api|access|secret|private|encryption|signing)[ _-]?key)|[a-z0-9_]*(?-i:Password|Passwd|Pwd|Passphrase|(?:Api|Access|Secret|Private|Encryption|Signing)Key))\s*:(?:[*_`]+\s+|[*_]{2,})?)(?:"[^"]*"|'[^']*'|[^\s"'\\,}=][^\s"'\\,}]*)"#,
        "${1}[hidden]",
    ),
    // An image can be called `token`, so what looks like its version stays. Where only an image can
    // stand, any version without capital letters does.
    (
        concat!(
            r#"(?i)(?P<keep>(?:^|[\s"'{,(])"#,
            token_name!(),
            r#":)(?:latest|stable|edge|nightly|main|master|develop|dev|test|staging|prod|production|(?:v?[0-9]+(?:\.[0-9]+)+|v[0-9]+|[0-9]{1,3})(?:-[a-z0-9.]{1,20})?|\*)(?:[\s"',}@)\];]|$)"#,
            r#"|(?P<image>(?:\bimage\\*["']?\s*[:=]\s*\\*["']?|(?-i:\bFROM)\s+|\b(?:docker|podman)\s+(?:pull|push|run(?:\s+(?:-[ditP]+|--rm|--init))*)\s+)"#,
            token_name!(),
            r#":)(?-i:[a-z0-9_.-]+)(?:[\s"',}@)\];]|$)"#,
            r#"|(?P<start>(?:^|[\s"'{,(])"#,
            token_name!(),
            r#"\s*:(?:[*_`]+\s+|[*_]{2,})?)(?:"[^"]*"|'[^']*'|[^\s"'\\,}=][^\s"'\\,}]*)"#
        ),
        "${start}[hidden]",
    ),
    // All of the line, or up to the quote around all of it. See `line` in [`replace`].
    (
        r#"(?i)(\b(?:set-)?cookie\s*:\s*)(?P<line>(?:=\\*"[^"\\\r\n]*\\*"|[^\r\n"'\\])+)"#,
        "${1}[hidden]",
    ),
    (
        r#"(?i)(\b(?:set-)?cookie\\*["']\s*:\s*\\*["'])(?P<line>[^\r\n"'\\=]+=(?:=\\*"[^"\\\r\n]*\\*"|[^\r\n"'\\])+)"#,
        "${1}[hidden]",
    ),
    (
        r#"(?i)(\bproxy_set_header[ \t]+cookie[ \t]+\\*["']?)[^\s"'\\;$][^"'\\;\r\n]*"#,
        "${1}[hidden]",
    ),
];
