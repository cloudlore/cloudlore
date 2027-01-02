//! A name and its value, such as `password=x`, `--password x` and the same in XML and YAML.

pub(super) const NAMED: &[(&str, &str)] = &[
    // `ENV NAME value` of a Dockerfile takes the rest of the line.
    (
        concat!(set_variable!(r"^[ \t]*(?-i:ENV)"), r"[^\s=][^\r\n]*"),
        "${start}[hidden]",
    ),
    (
        concat!(
            set_variable!(r"\b(?:setx|setenv|set\s+-[a-z]*x[a-z]*)"),
            argument!()
        ),
        "${start}[hidden]",
    ),
    // "--password=a b", and a line of a list in YAML
    (
        concat!(whole_argument!(r#"(?:^|[\s\[(,{])""#), r#"(?:\\.|[^"\\])+"#),
        "${start}[hidden]",
    ),
    (
        concat!(whole_argument!(r"(?:^|[\s\[(,{])'"), "[^']+"),
        "${start}[hidden]",
    ),
    (
        concat!(whole_argument!(r"^[ \t]*-[ \t]+"), r#"[^\s"'\\][^\r\n]*"#),
        "${start}[hidden]",
    ),
    (
        concat!(
            r"(?i)(\bset\s+password\s+for\s+\S+\s*(?:=|\bto\b)\s*(?:password\s*\(\s*)?",
            open_quote!(),
            r#")[^"'\\]+"#
        ),
        "${1}[hidden]",
    ),
    // getenv("DB_PASSWORD", "x"), setHeader("x-api-key", "x")
    (
        concat!(
            r#"(?i)(?P<keep>(?:env|header|property|\.(?:set|put|add|append)|environ\.get|setdefault|define|option|config|fetch|getordefault|environmentvariable)\(\s*\\*["'][a-z0-9_.-]*"#,
            public_key!(),
            r#")\\*["']|(?P<start>(?:env|header|property|\.(?:set|put|add|append)|environ\.get|setdefault|define|option|config|fetch|getordefault|environmentvariable)\(\s*\\*["']"#,
            option_name!(),
            r#"\\*["']\s*,\s*"#,
            open_quote!(),
            r#")[^"'\\]+"#
        ),
        "${start}[hidden]",
    ),
    // <property name="db.password">x</property>. A script can have the start of such a line in a
    // search, so a value that starts with a quote has to end on its line.
    (
        concat!(
            xml_name!(),
            r#">\s*(?:<value>\s*)?(?:<!\[CDATA\[)?)(?:[^<\s"'\\][^<]*?|["'\\][^<\r\n]*?)(?P<end>\s*(?:\]\]>\s*)?<(?:\\*/|!--))"#
        ),
        "${start}[hidden]${end}",
    ),
    (
        concat!(xml_name!(), r#">[ \t]*(?:<value>)?)[^<\s"'\\/][^<\r\n"']*"#),
        "${start}[hidden]",
    ),
    (
        concat!(xml_name!(), r#">[ \t]*(?:<value>)?)/(?P<odd>[^<\s"'\\/]+)"#),
        "${start}[hidden]",
    ),
    // <password>x</password>
    (
        concat!(
            "(?i)(<[a-z0-9_.:-]*",
            word!(),
            r"(?:\s[^<>]*)?>(?:\s*<!\[CDATA\[)?)[^<]+"
        ),
        "${1}[hidden]",
    ),
    // <DBPass>x</DBPass>, <ServiceKey>x</ServiceKey>
    (
        r"(?i)(?P<start><(?:[a-z0-9_.:-]*[_.:-])?(?:(?:db|user|admin|root|old|new)?(?:pass|pw)|(?-i:[A-Za-z0-9]*[a-z0-9](?:Pass|Pw)))(?:\s[^<>]*)?>\s*)(?P<unsure>[^<\s]+)",
        "${start}[hidden]",
    ),
    (
        concat!(
            "(?i)(?P<keep><[a-z0-9_.:-]*",
            public_key!(),
            r"(?:\s[^<>]*)?>)|(?P<start><",
            any_key!(),
            r"(?:\s[^<>]*)?>\s*)(?P<odd>[^<\s]+)"
        ),
        "${start}[hidden]",
    ),
    (
        concat!(
            "(?i)(<[^<>]*",
            word!(),
            r"[^<>]*\svalue\s*=\s*",
            open_quote!(),
            r#")[^"'<>\\]+"#
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(?i)(\bconfigure(?:[ \t]+--?[a-z-]+(?:=|[ \t]+)[^\s-]\S*)*\s+set\s+[a-z0-9_.-]*",
            word!(),
            r"\s+)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    // A name and a value apart, as in `name: DB_PASSWORD, value: x`
    (
        concat!(
            r#"(?i)\b(?:parameter)?(?:name|key)\\*["']?\s*[:=]\s*\\*["']?(?P<keep>[a-z0-9_.-]*"#,
            public_key!(),
            r#")\\*["']?[\s,]"#,
            r#"|(?P<start>\b(?:parameter)?(?:name|key)\\*["']?\s*[:=]\s*\\*["']?(?:[a-z0-9_.-]*"#,
            word!(),
            "|[a-z0-9_.-]*(?:pass|pw|psk)|",
            any_key!(),
            r#")\\*["']?(?:[ \t]*\r?\n[ \t]*[a-z]+[ \t]*[:=][^\r\n]*){0,3}?[\s,]*\\*["']?(?:parameter)?val(?:ue)?\\*["']?\s*[:=]\s*(?:!!?[a-z][^\s"']*[ \t]+)*\\*["']?)"#,
            r#"[^\s"'\\][^\r\n"'\\]*"#
        ),
        "${start}[hidden]",
    ),
    // curl -u name:password
    (
        concat!(login!(), r#""[^:"\\]*:)(?:\\.|[^"\\])*"#),
        "${1}[hidden]",
    ),
    (
        concat!(login!(), r#"\\+"[^:"\\]*:)"#, escaped!()),
        "${1}[hidden]",
    ),
    (concat!(login!(), "'[^:']*:)[^']*"), "${1}[hidden]"),
    (concat!(login!(), r#"[^\s:"']+:)[^\s"']+"#), "${1}[hidden]"),
    // password=&quot;x&quot;
    (
        concat!(
            named!(),
            quote_code!(),
            r")[^\r\n]*?(?P<end>",
            quote_code!(),
            r"|[\r\n]|\z)"
        ),
        "${start}[hidden]${end}",
    ),
    // password=x, password: x, "password":"x" and \"password\":\"x\". A value in quotes ends at
    // the next quote, because it can have spaces and commas. Inside \" the quote is \\\".
    (
        concat!(named!(), r#"")(?:\\.|[^"\\])*"#),
        "${start}[hidden]",
    ),
    (
        concat!(named!(), r#"\\")(?:\\\\\\"|\\\\[^"\\]|\\[^"\\]|[^"\\])*"#),
        "${start}[hidden]",
    ),
    (
        concat!(named!(), r#"\\+")"#, escaped!()),
        "${start}[hidden]",
    ),
    (concat!(named!(), "')[^']*"), "${start}[hidden]"),
    (concat!(named!(), r"\\+')[^'\\]*"), "${start}[hidden]"),
    // A tag or the name of an anchor can come before a value in YAML.
    (
        concat!(
            named!(),
            yaml_tag!(),
            // The value of one more name can be on the next lines.
            r"[^\r\n]*(?:[|>][0-9+-]*|[:=])[ \t]*(?:\r?\n(?:[ \t]|-[ \t])[^\r\n]*)+"
        ),
        "${start}${tag}[hidden]",
    ),
    (
        concat!(
            named!(),
            yaml_tag!(),
            // All of the line, because it can have one more name in it.
            r"(?:[^\r\n]*[:=][ \t]*\r?\n)?[^\r\n]+"
        ),
        "${start}${tag}[hidden]",
    ),
    (
        concat!(
            named!(),
            r")(?P<tag>(?:(?:!!?[a-zA-Z][a-zA-Z0-9_:./-]*|&[a-zA-Z0-9_-]+)[ \t]*)+\r?\n[ \t]+)[^\r\n]+"
        ),
        "${start}${tag}[hidden]",
    ),
    // password = <<EOF. It goes on up to the line with its marker, see [`replace`].
    (
        concat!(
            named!(),
            r#")(?P<tag><<[~-]?\\?["']?(?P<marker>[A-Za-z_][A-Za-z0-9_]*)["']?[ \t]*\r?\n)"#
        ),
        "${start}${tag}[hidden]\n",
    ),
    // password: string = "x"
    (
        concat!(
            named!(),
            r")(?P<tag>(?:string|str)[ \t]*=[ \t]*",
            open_quote!(),
            r#")[^"'\\]+"#
        ),
        "${start}${tag}[hidden]",
    ),
    // YAML can have the value on the next lines.
    (
        concat!(
            named!(),
            r")[|>][0-9+-]*[ \t]*\r?\n(?:[ \t]+[^\r\n]*(?:\r?\n|\z))+"
        ),
        "${start}[hidden]\n",
    ),
    (
        concat!(named!(), r")(?:-[ \t]+[^\r\n]+(?:\s+|\z))+"),
        "${start}[hidden]\n",
    ),
    // A value in braces. It goes on up to the brace that belongs to the first, see [`replace`].
    // `{####}` is the place for a code in a message of Cognito.
    (
        concat!(named!(), r")(?P<open>\{)(?:[^}#]|#+[^}#])"),
        "${start}[hidden]",
    ),
    // A list, or the output of a command
    (
        concat!(named!(), r")(?:\[[^\]]+\]?|\([^)]+\)?|`[^`]+`?)"),
        "${start}[hidden]",
    ),
    // The value can look like one more name, as in `HASH_KEY=API_KEY: x`. Then the next word is hidden
    // too. An option can stand between them. A key in base64 can end in a `=` too, see [`replace`].
    (
        concat!(
            named!(),
            r#")(?:(?:(?P<first>[^\s&;,"'\\]*[:=])|[^\s&;,"'\\]*[ \t]+[:=])[ \t]+(?:--?[a-z][a-z0-9_-]*[ \t]+|[^\s&;,"'\\]*(?:[:=]|[ \t]+[:=])[ \t]+){0,5})?[^\s&;,"'\\]+"#
        ),
        "${start}[hidden]",
    ),
    // The value starts with a sign that can also end one.
    (
        concat!(named!(), r#")(?P<signs>[&;,\\][^\s"'\\][!-~]{1,100})"#),
        "${start}[hidden]",
    ),
    // --password x
    (
        concat!(option!(), r#"")(?:\\.|[^"\\])*"#),
        "${start}[hidden]",
    ),
    (
        concat!(option!(), r#"\\+")"#, escaped!()),
        "${start}[hidden]",
    ),
    (concat!(option!(), "')[^']*"), "${start}[hidden]"),
    // A value in several parts, as in ab'c'. Not the one of `Name="c"`, which is a list of settings.
    (
        concat!(
            option!(),
            r#")[^\s"'\\=-](?:[^\s"']*[^\s"'=])?(?:"[^"\s,:}\]{\[][^"\s]*"|'[^'\s,:}\]{\[][^'\s]*')+[^\s"']*"#
        ),
        "${start}[hidden]",
    ),
    (
        concat!(option!(), r#")[^\s"'\\-][^\s"']*"#),
        "${start}[hidden]",
    ),
    // What is left of a value that has several parts, as in 'a'"'"'b', a\ b or a'b'
    (
        concat!(
            named!(),
            r#"["']\[hidden\]["'])(?:[^\s"',;&}\])(=:<>/\\]+|"[^"\s,:}\]][^"\s]*"|'[^'\s,:}\]][^']*')+"#
        ),
        "${start}",
    ),
    (
        concat!(
            option!(),
            r#"["']\[hidden\]["'])(?:[^\s"',;&}\])(=:<>/\\]+|"[^"\s,:}\]][^"\s]*"|'[^'\s,:}\]][^']*')+"#
        ),
        "${start}",
    ),
    (
        concat!(
            named!(),
            r#"\[hidden\])(?:(?:\\[ $&;,!#()]|"[^"\s,:}\]][^"\s]*"|'[^'\s,:}\]][^'\s]*')(?:[^\s"',;&\\]|\\[^\s])*)+"#
        ),
        "${start}",
    ),
    // Without quotes, this can also be a sentence such as "users are identified by email".
    // Late, so that a name such as `password:` behind it still counts as one.
    (
        r#"(?i)(?P<keep>\bidentified\s+by\s+(?:values|password))\s+\\*["']|(?P<start>(?:(?-i:\bIDENTIFIED(?:\s+WITH\s+\S+)?)|\b(?:create|alter)\s+(?:user|role)\s+(?:if\s+(?:not\s+)?exists\s+)?\S+\s+identified(?:\s+with\s+\S+)?|\bto\s+\S+\s+identified)\s+by\s+)[^\s"'\\;,)]+"#,
        "${start}[hidden]",
    ),
];
