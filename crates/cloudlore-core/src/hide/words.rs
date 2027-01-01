//! Parts that many patterns share: names of secrets, names that are none, and pieces of commands.

/// What the names of secrets have in them, such as `DB_PASSWORD_2` or `clientSecretValue`. In other
/// languages, only words that mean nothing else.
macro_rules! word {
    () => {
        r"(?:password|passwd|pswd|pwd|passphrase|passcode|secret|token|credential|creds|access[ _.-]?signature|webhook[ _.-]?url|(?:api|access|private|priv|secret|encryption|enc|signing|master|auth|account|shared|session|crypto|cipher|hmac|jwt|ssh|license|fernet|stripe|app|pass)[ _.-]?key|passw(?:ort|örter)|kennwort|wachtwoord|contrase[nñ]a|mot[ _.-]?de[ _.-]?passe|(?:\b|_)senha|has[lł]o|пароль|heslo|l[öo]senord|salasana|passord|adgangskode|jelsz[óo]|şifre|סיסמ[הא]|كلمة[ _]?(?:المرور|السر)|m[ậa]t[ _]?kh[ẩa]u|kata[ _]?(?:sandi|laluan)|密码|密碼|パスワード|비밀번호|erlang[ _.-]?cookie)s?(?:[0-9]+|(?:value|string|text|plain|hash|data|old|new|current|previous|prod|production|staging|stage|dev|test|live|main|primary|secondary|base64|b64)[0-9]*|[_.-][a-z0-9_.-]+|(?-i:For[A-Z][A-Za-z0-9]*))?"
    };
}

/// Short names of secrets. They need something in front, because `compass` is not a secret.
macro_rules! short {
    () => {
        r"(?:(?:^|[^a-z]|db|user|admin|root|mysql|pg|postgres|redis|smtp|mail|ftp|require|old|new)(?:pass|pw|psw|p/w|mdp|auth|salt|pin|otp|psk|signature)|(?:mongo(?:db)?|ssh|sudo|ldap|sql|rabbit(?:mq)?|mqtt|amqp|imap|proxy|vpn|wifi|sftp|oracle|key|store|cert|svc|service|app|api|web|client|git|registry|docker|zip|my|bind|master|elastic(?:search)?|kibana|grafana|jenkins|nexus|super|repl(?:ication)?)(?:pass|pw)|(?-i:[a-z0-9](?:Pass|Pw|Psk|Salt|Otp))|[_-]pat)[0-9]*"
    };
}

/// What can follow the word `key` in a name. Not `_ID` or `_NAME`, which only name the key.
macro_rules! key_end {
    () => {
        r"(?:[_.-]?(?:[0-9]+|value|string|text|plain|hash|data|old|new|current|previous|prod|production|staging|stage|dev|test|live|main|primary|secondary|base64|b64|json))?"
    };
}

/// Any other name that ends in `key`, such as `SENDGRID_KEY`. Nobody can list all companies, so this
/// takes all of them, apart from `public_key!`.
macro_rules! any_key {
    () => {
        concat!(r"[a-z0-9_.-]*[a-z0-9](?:[_.-]+keys?|(?-i:Key))", key_end!())
    };
}

/// Words in front of `key` that say that it is no secret. Only a whole word counts: `tableRowKey` has
/// one, and `borrowKey` has none. So each has its first letter small and as a capital, because inside
/// a name only the capital starts a word.
macro_rules! public_word {
    ($($small:literal $capital:literal $rest:literal,)+) => {
        concat!(
            r"(?:(?:(?-u:\b)|[0-9_])(?:",
            $($small, $rest, "|",)+
            "kms)|(?-i:[a-z0-9](?:",
            $($capital, $rest, "|",)+
            "Kms)))"
        )
    };
}

/// Names that end in `key` and are no secret: parts of databases, files, tags, messages and caches,
/// and KMS keys, where the name only says which key it is. `S3_KEY` and `HASH_KEY` are often secrets
/// if they are variables, so these two do not count if all of the name is in capitals.
macro_rules! public_key {
    () => {
        concat!(
            "(?:",
            public_word!(
                "a" "A" "(?:ggregat(?:e|ion)|rtifact|ttribute)",
                "b" "B" "(?:inding|ucket)",
                "c" "C" "(?:ache|luster(?:ing)?|mk|olumn|omposite|ondition|ontext|orrelation)",
                "d" "D" "(?:edup(?:e|lication)?|estination|imension|ist|ocument)",
                "e" "E" "(?:ntity|vent)",
                "f" "F" "(?:eature|ield|ile|ilter|lag|older|oreign)",
                "g" "G" "(?:roup|rouping)",
                "h" "H" "eader",
                "i" "I" "(?:18n|dempoten(?:t|cy)|mage|ndex|nput|tem)",
                "j" "J" "oin",
                "l" "L" "(?:abel|eading|ocale|ock|ookup)",
                "m" "M" "(?:anifest|apping|essage|etadata)",
                "o" "O" "(?:bject|rder(?:ing)?|utput)",
                "p" "P" "(?:aram(?:eter)?|arent|artition|ath|refix|rimary|roperty|ub|ublic)",
                "q" "Q" "uery(?:string)?",
                "r" "R" "(?:ange|ecord|out(?:e|ing)|ow)",
                "s" "S" "(?:hard|ort|ource|urrogate)",
                "t" "T" "(?:ag|emplate|ranslation)",
                "u" "U" "(?:nique|pload)",
            ),
            r"[ _.:-]*keys?|(?-i:(?:(?-u:\b)|[0-9_])(?:[Ss]3|[Hh]ash|HASH)[ _.:-]*[Kk]eys?|[a-z0-9](?:S3|Hash)[ _.:-]*[Kk]eys?))",
            key_end!()
        )
    };
}

/// A label in Markdown, up to its colon. It can be an item of a list.
macro_rules! label {
    () => {
        r#"(?:[-+>][ \t]+)?["'*_`]{0,3}[a-z][^:\r\n]{0,60}:"#
    };
}

/// The quote in front of a value. The value itself can start with one of the other kind.
macro_rules! open_quote {
    () => {
        r#"\\*(?:"'?|'"?)"#
    };
}

/// A quote as HTML writes it.
macro_rules! quote_code {
    () => {
        "&(?:amp;)*(?:quot|apos|#0*3[49]|#x2[27]);"
    };
}

/// The name of a key and the path of a file with it. A key itself can start with a `/`, so the path
/// wants the ending of such a file. A known folder is enough if the name is about files or TLS. The
/// key of an object in S3 is a path too.
macro_rules! key_file {
    ($before:literal, $between:literal) => {
        concat!(
            "(?:",
            $before,
            "keys?(?:[_.-]?(?:file|path))?",
            $between,
            r"(?:~|\.{1,2})?/[a-z0-9_.@/-]+\.(?:pem|key|crt|cer|der|p8|p12|pfx|jks|ppk)|",
            $before,
            r"(?:(?:(?-u:\b)|[0-9_])(?:ssl|tls|cert(?:ificate)?s?)(?:[_.-][a-z0-9_.-]*|(?-i:[A-Z][A-Za-z0-9]*))?keys?(?:[_.-]?(?:file|path))?|keys?[_.-]?(?:file|path))",
            $between,
            r"(?:(?:~|\.{1,2})|/(?:etc|run|var|opt|home|usr|mnt|root|tmp|certs?|keys?|secrets?|ssl|tls))/[a-z0-9_.@/-]+|",
            $before,
            r"(?:(?-u:\b)|[0-9_])s3[_.-]?keys?",
            $between,
            r"(?-i:[A-Za-z0-9_.@/-]*[A-Za-z0-9_]\.[a-z][a-z0-9]{1,4}))"
        )
    };
}

/// What can follow a value that ends here.
macro_rules! value_end {
    () => {
        r#"(?:[\s"'\\,;)\]}]|$)"#
    };
}

/// A name that is followed by a secret, and what stands between the two. A colon needs a space or
/// quotes, because the ARN of a secret contains `:secret:name`.
///
/// `keep`, `kms`, `file` and `ssh` are what is no secret after all: see [`super::replace::replace`]. An SSH key is
/// long, so a few small words can only be its name. In a variable such as `SSH_KEY`, they can be a
/// passphrase.
macro_rules! named {
    () => {
        concat!(
            "(?i)(?P<keep>[a-z0-9_.-]*",
            public_key!(),
            r#")(?:\s*[:!]?=|%3d|\s*:\s|\\*["']\s*\]?\s*[:=]|[*_`]{1,3}\s*[:=])"#,
            r#"|(?P<kms>[a-z0-9_. -]*keys?(?:[_.-]?(?:file|path))?[*_`]{0,3}\\*["']?\s*[:=][*_`]{0,3}\s*\\*["']?)(?:arn:aws[a-z-]*:kms:|alias/)"#,
            "|(?P<file>",
            key_file!("[a-z0-9_. -]*", r#"\\*["']?\s*[:=]\s*\\*["']?"#),
            ")",
            value_end!(),
            r"|(?P<ssh>[a-z0-9_.-]*(?:ssh[ _.-]?keys?[ _.-]?(?:pair|name)|(?-i:(?:ssh|SSH|Ssh)[ _.-]?[Kk]eys?))\s*[:=]\s*)",
            r#"(?-i:[a-z]+(?:[_.-](?:[a-z]+|[0-9]{1,4}))+)(?:[\s"',;&)\]}]|$)"#,
            "|(?P<start>(?:",
            word!(),
            "|",
            short!(),
            "|",
            any_key!(),
            r#"|masterauth)(?:\s*[:!]?=+>?\s*|%3d|\s*：\s*|\s*:\s+|\s*:(?:[*_`]{1,3}\s+|[*_]{2,3})|[*_`]{1,3}\s*(?::[*_`]*|=+>?)\s*|\\*["']\s*\]?\s*(?::|=+>?)\s*|"#,
            quote_code!(),
            r"\s*[:=]\s*)\$?"
        )
    };
}

/// The names of options that are followed by a secret, without the dashes.
macro_rules! option_name {
    () => {
        concat!(
            "(?:[a-z0-9_.-]*",
            word!(),
            r"|[a-z0-9_.-]*(?:pass|auth|pw|psk)|(?:[a-z0-9_.-]*[_.-])?(?:pin|otp|salt|pat|bearer)|",
            any_key!(),
            ")"
        )
    };
}

/// An option that is followed by a secret, as in `--password x`, `"--password", "x"` or a list in YAML.
macro_rules! option {
    () => {
        concat!(
            r#"(?i)(?:^|[\s"'])(?P<keep>--?[a-z0-9_.-]*(?:-stdin|"#,
            public_key!(),
            r#"))(?:\s|\\*["']\s*,)"#,
            r#"|(?:^|[\s"'])(?P<file>--?"#,
            key_file!("[a-z0-9_.-]*", r#"(?:\s+|\\*["']\s*,\s*)\\*["']?"#),
            ")",
            value_end!(),
            r#"|(?P<start>(?:^|[\s"'])--?"#,
            option_name!(),
            r#"(?:\s+|\\*["']?\s*,\s*|\\*["']?\s*\n\s*-\s+)\$?"#
        )
    };
}

/// An option with its value in one argument, behind `$before`. So all of the argument is the value.
macro_rules! whole_argument {
    ($before:literal) => {
        concat!(
            "(?im)(?P<keep>",
            $before,
            "--?[a-z0-9_.-]*",
            public_key!(),
            "=)|(?P<file>",
            $before,
            "--?",
            key_file!("[a-z0-9_.-]*", "="),
            ")",
            value_end!(),
            "|(?P<start>",
            $before,
            "--?",
            option_name!(),
            "=)"
        )
    };
}

/// A command that takes a name and its value with only a space between them.
macro_rules! set_variable {
    ($command:literal) => {
        concat!(
            "(?im)(?P<keep>",
            $command,
            r"\s+[a-z0-9_.-]*",
            public_key!(),
            r")\s|(?P<start>",
            $command,
            r"\s+",
            option_name!(),
            // `\s` goes on into the next line, where a `=` can stand between the two.
            r"[ \t]+(?:=[ \t]*)?)"
        )
    };
}

/// A variable or a command where a host or a port can stand.
macro_rules! variable {
    () => {
        r#"(?:\$[a-z0-9_]+|[$\#%]?\{[^{}\s"'<>]*\}|\$?\{\{[^{}"'<>\r\n]*\}\}|\$\([^()"'\r\n]*\)|`[^`"'\r\n]*`|<[a-z0-9_ -]+>|%[a-z])"#
    };
}

/// The name of a host. Any part of it can be a variable.
macro_rules! host {
    () => {
        concat!("(?:[a-z0-9_.-]|", variable!(), ")")
    };
}

/// An option that is followed by a name and a password, as in `-u name:password`. curl allows
/// other letters in front, as in `-su`.
macro_rules! login {
    () => {
        r#"((?:^|[\s"'])(?:-[sSfkLvigN]{0,8}u[\s=]*|-[a-zA-Z]{1,8}u\s+|-U\s*|--(?:user|proxy-user|basic-auth)[\s=]+)"#
    };
}

/// The names of tokens and passwords that need no space behind the colon, and that an image can have
/// too.
macro_rules! token_name {
    () => {
        "(?:(?:[a-z0-9_-]*[_-]|access|auth|api|refresh|session|bearer|client|security|id|app|bot|user|deploy)?token|(?-i:[a-z]+(?:Token|Secret))|(?:[a-z0-9_-]*[_-]|client|app|shared)?secret|[a-z0-9_-]*(?:password|passwd|passphrase)|[a-z0-9_-]+-(?:pwd|psk|(?:api|access|secret|private|encryption|signing)[_-]?key))"
    };
}

/// The rest of a text in quotes that have a backslash themselves.
macro_rules! escaped {
    () => {
        r#"[^"\\]*(?:\\+[^"\\][^"\\]*)*"#
    };
}

/// The value of an option of a command, in quotes or not.
macro_rules! argument {
    () => {
        r#"(?:'\\''[^'\r\n]*'\\''|\$?"(?:\\.|[^"\\])*"|\$?'[^']*'|\\+"[^"\\]*\\+"|[^\s"'\\|;&]+)"#
    };
}

/// The same, but not a variable, an option or nothing. So `$PASSWORD` stays.
macro_rules! plain_argument {
    () => {
        r#"(?:"[^"$\\](?:\\.|[^"\\\r\n])*"|"[^"$\\][^"\r\n]*"|'[^'$][^'\r\n]*'|\\+"[^"$\\][^"\\]*\\+"|[^\s"'\\|;&<>$(){}-][^\s"'\\|;&]*)"#
    };
}

/// The programs of SNMP that talk to a device.
macro_rules! snmp {
    () => {
        "snmp(?:get(?:next)?|bulkget|walk|bulkwalk|set|table|trap|inform|status|df|netstat|delta|test)"
    };
}

/// A space inside one command. `\s` would go on into the next line, which is another command.
macro_rules! gap {
    () => {
        r"(?:[ \t]|\\\r?\n)+"
    };
}

/// `<property name="password"`, but not a field that a person fills in.
macro_rules! xml_name {
    () => {
        concat!(
            r"(?i)(?P<keep><(?:input|label|select|button|textarea|form|a|t[hd]|div|span)\s[^<>]*>)|",
            r#"(?P<start><[a-z][^<>]*\b(?:name|key)\s*=\s*["'][^"'<>]*"#,
            word!(),
            r#"["'](?:[^<>]*[^<>/])?"#
        )
    };
}

/// `sed 's/__PASSWORD__/x/'`, with this character between the parts. One command can have several, and
/// the first alternative goes on behind one that was found.
macro_rules! sed {
    ($sign:literal) => {
        concat!(
            r"(?i)(?P<start>(?:(?:\bsed\b|/[a-z0-9]{0,4}[\x22']?[ \t]*(?:;|(?:[ \t]|\\\r?\n)-e\b))",
            // In a list with one text for each argument, `sed` is another text.
            r"(?:\\\r?\n|[^\r\n])*?\b|\A)s",
            $sign,
            "(?:[^",
            $sign,
            r"\r\n]{0,40})",
            word!(),
            "[^",
            $sign,
            r"\r\n]{0,10}",
            $sign,
            r")(?P<path>(?:\\.|[^\\$\s",
            $sign,
            r"])(?:\\.|[^\\\r\n",
            $sign,
            "])*)"
        )
    };
}

/// Tags and names of anchors before a value in YAML.
macro_rules! yaml_tag {
    () => {
        r")(?P<tag>(?:(?:!!?[a-zA-Z][a-zA-Z0-9_:./-]*|&[a-zA-Z0-9_-]+)[ \t]+)+)"
    };
}

/// Anything inside one command. A query in quotes can have a `;` in it, and a command can go on in
/// the next line after a backslash.
macro_rules! words {
    () => {
        r#"(?:"[^"\r\n]*"|'[^'\r\n]*'|\\\r?\n|[^|;&\r\n])*?"#
    };
}

/// What stands between a program and one of its options.
macro_rules! between {
    () => {
        concat!(r"\b", words!())
    };
}
