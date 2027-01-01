//! Labels and sentences that people write, where the value has to look like a secret.

pub(super) const SENTENCES: &[(&str, &str)] = &[
    // Labels that people write. Such words can also stand in a sentence, so the value has to look like
    // a secret, or be the last word.
    //
    // password for admin: x, password (admin): x
    (
        concat!(
            "(?i)(?P<start>(?:",
            word!(),
            "|",
            any_key!(),
            r#")(?:[ \t]+(?:for|of|on)[ \t]+["'`]?(?:(?:[^\r\n:=："'(){}\[\]<>|]|\([^()\r\n"']*\)|'[a-z ]|:[^\s:=："'(){}\[\]<>|]){1,40}["'`]?[ \t]*[:：][ \t]|(?:[^\r\n:=："'(){}\[\]<>|,]|,[ \t]|\([^()\r\n"']*\)|:[^\s:=："'(){}\[\]<>|,]){1,40}["'`]?[ \t]*[:=：])|[ \t]+\([^()\r\n]{1,40}\)[ \t]*[:=：])[ \t]*\\*["'`]?)(?P<unsure>[^\s"'`\\:=][^\s"'`\\]*)(?P<last>[ \t]*(?:[\r\n]|\z))?"#
        ),
        "${start}[hidden]${last}",
    ),
    // Datadog key: x
    (
        concat!(
            "(?i)(?P<keep>(?:",
            public_key!(),
            // "sign the certificate for key: x", `let key = f(x)`, `const key = "uploads/a1.png"`. In
            // code, only something long in quotes counts. The word must not be the end of
            // one with an accent, and `\b` only knows ASCII.
            r#"|(?:^|[^\pL\pN_])(?:for|of|on|in|each|no|any)[ \t]+keys?)(?:[*_`]{1,3}[ \t]|(?:[*_`]{0,3}|\\*["'])[ \t]*[:=：])"#,
            r#"|\b(?:let|const|var|val|local)[ \t]+keys?[ \t]*=[ \t]*(?:[^\s"'`\\]|["'`][A-Za-z0-9_+=-]*[^A-Za-z0-9_+="'`-]|["'`][A-Za-z0-9_+=-]{0,15}["'`]))|"#,
            r#"(?P<start>\b[a-z0-9]+[ \t]+keys?(?:[ \t]+#?[0-9]+)?(?::[ \t]+|[ \t]+=[ \t]+|[ \t]*：[ \t]*|:?[*_`]{1,3}:?[ \t]+|\\*["'][ \t]*:[ \t]*)\\*["'`]?)(?P<unsure>[^\s"'`\\,;]+)"#
        ),
        "${start}[hidden]",
    ),
    (
        r#"(?i)(?P<start>\b(?:password|passwd|pwd)[ \t]*[:=：][ \t]*(?:\[hidden\]|[^\s/"']+)[ \t]+/[ \t]+)(?P<unsure>[^\s"'\\]+)"#,
        "${start}[hidden]",
    ),
    (
        r#"(?i)(?P<start>(?:^|[^a-z0-9])(?:jwt|bearer|clave|parola)\\*["']?[ \t]*[:=：][ \t]*\\*["']?|(?:^|[\s"'])--?jwt[ \t]+)(?P<unsure>[^\s"'\\,;&}]+)"#,
        "${start}[hidden]",
    ),
    // For a queue or a file, these keys are public. For some companies they are not, and then they are
    // long.
    (
        r#"(?i)(?P<start>(?:routing|event|query|upload|source|feature|param)[ _.-]?key\\*["']?[ \t]*[:=：][ \t]*\\*["']?)(?P<long>[^\s"'\\,;&}]+)"#,
        "${start}[hidden]",
    ),
    // password is x, password - x, password(x)
    (
        concat!(
            "(?i)(?P<start>(?:",
            word!(),
            "|",
            short!(),
            r"|\b(?:pass|pw|psk|(?:pre-?shared|activation|product|recovery|unseal)[ _-]key))",
            r#"(?:[ \t]+(?:keys?|value)\b){0,2}(?:\\*["'`])?(?:[ \t]+(?:(?:has|have|was|were|is|are)[ \t]+(?:now[ \t]+|been[ \t]+)?)?(?:set|changed|reset|updated|rotated)[ \t]+to[ \t]+|[ \t]+(?:is|was|are|were|ist|es|est|jest)(?:[ \t]*[:=])?[ \t]+|[ \t]+(?:--?>?|=>|[–—→])[ \t]+|[ \t]*;[ \t]+|\[[^\[\]\r\n]{1,20}\][ \t]*[:=][ \t]*)(?:\\*["'`]|[“‘„«]|\*{1,3})?)"#,
            r#"(?P<unsure>[^\s"'`\\()\[\]{}<>=#*“”‘’„«»][^\s"'`\\()\[\]{}<>=“”‘’„«»]*)"#
        ),
        "${start}[hidden]",
    ),
    // | password | x |
    (
        concat!(
            r"(?im)(?P<start>^[ \t]*\|[^\r\n]*?(?:",
            word!(),
            "|",
            short!(),
            "|",
            any_key!(),
            r#")[*_`]{0,3}[ \t]*\|[ \t]*[*_`"']{0,3})(?P<unsure>[^\s|*`"'\\]+)"#
        ),
        "${start}[hidden]",
    ),
    // What follows is the name of a registry, or a password in the wrong place.
    (
        r#"(?i)(?P<start>--[a-z0-9-]*-stdin(?:[ \t]+|\\*["'][ \t]*,[ \t]*\\*["']))(?P<unsure>[^\s"'`\\()\[\]{}<>=]+)"#,
        "${start}[hidden]",
    ),
    // password x. Behind `secret` and `token`, the name of one is more likely, so those have a pattern
    // of their own.
    (
        concat!(
            r"(?i)(?P<start>(?:\b[a-z0-9_]*(?:password|passwd|passphrase|passcode|passwort|pwd|contrase[ñn]a|senha)s?[0-9]*|",
            short!(),
            r"|\b(?:pass|pw|psk|(?:pre-?shared|activation|product|recovery|unseal|api)[ _-]key))",
            r#"(?:\\*["'`]|\*{1,3})?[ \t]+(?:to(?:[ \t]*[:=])?[ \t]+)?(?:\\*["'`]|[“‘„«]|\*{1,3})?)"#,
            r#"(?P<unsure>[^\s"'`\\()\[\]{}<>=#*“”‘’„«»][^\s"'`\\()\[\]{}<>=“”‘’„«»]*)"#
        ),
        "${start}[hidden]",
    ),
    (
        concat!(
            "(?i)(?P<start>",
            word!(),
            // In "secret key x", the name has one more word.
            r#"(?:[ \t]+(?:keys?|value)\b){0,2}(?:\\*["'`]|\*{1,3})?[ \t]+(?:to(?:[ \t]*[:=])?[ \t]+)?(?:\\*["'`]|[“‘„«]|\*{1,3})?)"#,
            r#"(?P<made>[^\s"'`\\()\[\]{}<>=#*“”‘’„«»][^\s"'`\\()\[\]{}<>=“”‘’„«»]*)"#
        ),
        "${start}[hidden]",
    ),
    (
        concat!(
            "(?i)(?P<start>(?:",
            word!(),
            r"|\b(?:pass|pw))[ \t]*[(（][ \t]*)",
            r#"(?P<odd>[^\s"'`\\()（）\[\]{}<>=]+)"#
        ),
        "${start}[hidden]",
    ),
    (
        r#"(?i)(?P<start>(?:^|[\s"'(,;])(?:pw|pass):)(?P<unsure>[^\s"'`\\,;)]+)"#,
        "${start}[hidden]",
    ),
    // password: "a", "x"
    (
        concat!(
            "(?i)(?P<start>",
            word!(),
            r#"\\*["']?[ \t]*[:=][ \t]*\\*["']?\[hidden\]\\*["']?[ \t]*(?:[,;/|]|\b(?:or|and)\b)[ \t]*\\*["']?)"#,
            r#"(?P<odd>[^\s"'`\\,;:=]+)"#
        ),
        "${start}[hidden]",
    ),
    // admin / x, basicAuth: name:x
    (
        r#"(?i)(?P<start>(?:(?:^|[\s"'`(,;=])(?:admin(?:istrator)?|root|user|guest|postgres|sa|ubuntu|ec2-user)[ \t]*[:/]|\bbasic[ _-]?auth\\*["']?[ \t]*[:=]?[ \t]*\\*["']?[^\s:"'\\]+:)[ \t]*)(?P<odd>[^\s"'`\\/:@,;]+)"#,
        "${start}[hidden]",
    ),
    // name:x@example.com
    (
        r#"(?i)(?P<start>(?:^|[\s"'`(,;=])[a-z0-9_.-]+:)(?P<odd>[^\s"'`\\/:@,;]+)(?P<end>@[a-z0-9-]+(?:\.[a-z0-9-]+)+)"#,
        "${start}[hidden]${end}",
    ),
    // Labels and options that mostly have no secret
    (
        r#"(?i)(?P<start>(?:\b(?:wi-?fi|hmac|codes?|licen[sc]e|serial|seed|mnemonic|keys?(?:[ \t]+(?:for|of)[ \t]+[^\r\n:="'(){}\[\]<>|]{1,40})?|psk[ \t]+(?:for|of)[ \t]+[^\r\n:="'(){}\[\]<>|]{1,40})|(?-i:\b[A-Z][A-Z0-9_]*_KEYS?))\\*["']?[ \t]*[:=：][ \t]*\\*["'`]?|(?:^|[\s"'])(?:--?(?:key|licen[sc]e)[ \t]+|-D[a-z0-9_.-]*(?:key|pass|pw)=)\\*["']?)(?P<odd>[^\s"'`\\,;&}:=]+)(?P<code>::|\()?"#,
        "${start}[hidden]",
    ),
    (
        r#"(?i)(?P<start>\b(?:requirepass|masterauth)[ \t]*\r?\n[ \t]*)(?P<odd>[^\s"'\\]+)"#,
        "${start}[hidden]",
    ),
    // An address that was cut off before its `@`
    (
        r#"(?P<start>:\\*/\\*/[^/\s:@"'<>\\]+:)(?P<unsure>[^\s"'<>@/$\{]+)\z"#,
        "${start}[hidden]",
    ),
];
