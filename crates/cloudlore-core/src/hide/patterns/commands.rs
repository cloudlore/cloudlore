//! Passwords in commands, in what they read from their input, and in SQL.

pub(super) const COMMANDS: &[(&str, &str)] = &[
    // Commands whose option for a password has only one letter
    (
        concat!(
            r"(\b(?:redis|valkey|keydb)-cli",
            between!(),
            r"\s-a\s*)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    // `-b file` of curl reads the cookies from a file, so this wants a name in front.
    (
        concat!(
            r"(\bcurl",
            between!(),
            r"\s(?:-[sSfkLvigN]{0,8}b|--cookie)[\s=]*)",
            r#"(?:\\*"[^"=]*=[^"]*"|\$?'[^'=]*=[^']*'|[^\s"'=]+=(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'])+)"#
        ),
        "${1}[hidden]",
    ),
    (
        concat!(r"(\b7z[a-z]{0,2}", between!(), r"\s-p)", argument!()),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\blftp",
            between!(),
            r#"\s-u\s*\\*["']?[^\s,"'\\]+,)(?:"[^"]+"|'[^']+'|[^\s"'\\]+)"#
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bcargo[ \t]+login[ \t]+(?:--registry[ \t=]+\S+[ \t]+)?(?:--[ \t]+)?)",
            r#"(?:"[^"]+"|'[^']+'|[^\s"'\\|;&<>-][^\s"'\\|;&]*)"#
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r#"((?::|\bnpm[ \t]+(?:config[ \t]+)?set[ \t]+)_(?:authToken|auth|password)\\*["']?[ \t]+)"#,
            argument!()
        ),
        "${1}[hidden]",
    ),
    // `rootpw` of Kickstart
    (
        r#"(?m)(^\s*rootpw\s+(?:--\S+\s+)*)[^\s"'\\-]\S*"#,
        "${1}[hidden]",
    ),
    // `AUTH password` or `AUTH name password`
    (
        concat!(
            r"(\b(?:redis|valkey|keydb)-cli",
            between!(),
            r"\s(?i:auth)[ \t]+)",
            argument!(),
            r"(?:[ \t]+",
            argument!(),
            ")?"
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r#"(\b(?:echo|printf)\s[^|;&\r\n]*?\b(?i:auth)\s+)[^|"'\r\n]+(["']?\s*\|\s*"#,
            r"(?:redis|valkey|keydb)-cli)"
        ),
        "${1}[hidden]${2}",
    ),
    (
        concat!(
            r"(\b(?:sqlcmd|bcp|osql|isql|tsql|mosquitto_(?:sub|pub|rr)|(?:un)?zip)",
            between!(),
            r"\s-P\s*)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:mongo(?:sh|dump|restore|export|import|stat|top|files)?|twine|cqlsh|rabbitmqadmin|cypher-shell|couchbase-cli|cbq|beeline|elasticsearch-users|psexec(?:64)?|airflow\s+users\s+create)",
            // `mongo:6` is an image and not the program.
            r#"(?:\.exe)?["']?(?:\s"#,
            words!(),
            r")??",
            r"\s-p\s*)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bldap(?:search|add|modify|delete|whoami|passwd|compare|modrdn)",
            between!(),
            r"\s-[AcCLMnNQtuvVWxZ]*w\s*)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(r"(\bldappasswd", between!(), r"\s-s\s*)", argument!()),
        "${1}[hidden]",
    ),
    (
        concat!(r"(\bldappasswd", between!(), r"\s-a\s*)", argument!()),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bneo4j-admin",
            between!(),
            r"\sset-initial-password\s+)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    // `-b file name password`, or `-nb name password`
    (
        concat!(
            r"(\bhtpasswd(?:\s+-C\s+[0-9]+|\s+-[a-zA-Z]+)*?\s+-(?:[a-zA-Z]*n[a-zA-Z]*b|[a-zA-Z]*b[a-zA-Z]*n|n\s+-b)[a-zA-Z]*(?:\s+-C\s+[0-9]+|\s+-[a-zA-Z]+)*\s+[^\s-]\S*\s+)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:htpasswd|mosquitto_passwd)(?:\s+-C\s+[0-9]+|\s+-[a-mo-zA-Z]+)*?\s+-[a-mo-zA-Z]*b[a-mo-zA-Z]*(?:\s+-C\s+[0-9]+|\s+-[a-mo-zA-Z]+)*\s+[^\s-]\S*\s+\S+\s+)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bvault\s+(?:login|unwrap|operator\s+(?:unseal|rekey|generate-root)|token\s+(?:lookup|renew|revoke))(?:",
            gap!(),
            r"(?:--?(?:address|method|path|namespace|ns|format|field)[ \t]+\S+|--?[a-z0-9-]+(?:=\S+)?|[a-z0-9_]+=\S+))*",
            gap!(),
            ")",
            r#"(?:\\*"[^"\\]+\\*"|\\*'[^'\\]+\\*'|[^\s"'\\|;&=-][^\s"'\\|;&=]*)([\s"'\\|;&]|$)"#
        ),
        "${1}[hidden]${2}",
    ),
    (
        r#"(\bvault\s+(?:kv\s+(?:put|patch)|write)(?:\s+-\S+)*\s+[^\s-]\S*\s+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^|;&\r\n"'])+"#,
        "${1}[hidden]",
    ),
    // sqlplus name/password@database
    (
        concat!(
            r"(?i)(\b(?:sqlplus|sqlldr|sqlcl|expdp|impdp|rman)",
            between!(),
            r#"\s\\*["']?(?:userid=)?[a-z_][^\s/@"'=\\]*/)(?:\\*"[^"\\]+\\*"|[^\s"'\\]+)@"#
        ),
        "${1}[hidden]@",
    ),
    (
        concat!(
            r"(?i)(\b(?:sqlplus|sqlldr|sqlcl|expdp|impdp|rman)",
            between!(),
            r#"\s\\*["']?(?:userid=)?[a-z_][^\s/@"'=\\]*/)(?:\\*"[^"\\]+\\*"|[^\s"'\\@]+)([\s"'\\]|$)"#
        ),
        "${1}[hidden]${2}",
    ),
    (
        r#"(?i)(\bconn(?:ect)?\s+\\*["']?[a-z_][^\s/@"'=\\]*/)[^\s"'\\]+@"#,
        "${1}[hidden]@",
    ),
    (
        r#"((?:^|\s-pass(?:in|out|word)?\s+)\\*["']?pass:)(?:"[^"\\]+"?|'[^'\\]+'?|[^\s"'\\][^"'\\\s]*)"#,
        "${1}[hidden]",
    ),
    (
        concat!(r"(\bopenssl", between!(), r"\s-[kK]\s+)", argument!()),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bopenssl\s+passwd(?:",
            gap!(),
            r"(?:-(?:salt|in)[ \t]+\S+|-[a-z0-9]+))*",
            gap!(),
            r#")([^\s"'\\|;&-][^\s"'\\|;&]*|"[^"\r\n]*"|'[^'\r\n]*')"#
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:smbclient|rpcclient)",
            between!(),
            r#"\s(?:-U\s*=?|--user(?:=|\s+))\\*["']?[^\s%"'\\]+%)[^\s"'\\]+"#
        ),
        "${1}[hidden]",
    ),
    (
        r#"(--from-literal(?:=|\s+)\\*["']?[^\s="'\\]+=)(?:"[^"]*"|'[^']*'|["']?[^\s"'\\]+)"#,
        "${1}[hidden]",
    ),
    (r#"(\bPSK\s+\\*["'])[^"'\\]+"#, "${1}[hidden]"),
    (r#"(\bwpa-psk\s+\\*["']?)[^\s"'\\]+"#, "${1}[hidden]"),
    (
        concat!(
            r"(\brabbitmqctl",
            between!(),
            r"\s(?:add_user|change_password|authenticate_user)\s+",
            argument!(),
            r"\s+)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:mysql|mariadb)[a-z-]*",
            between!(),
            r"\s-p)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:sshpass|login)",
            between!(),
            r"\s-p\s*)",
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r#"(\bprintf[ \t]+["'][^"'\r\n]*:%s[^"'\r\n]*["'][ \t]+)(?:"#,
            argument!(),
            r"[ \t]+)*?",
            plain_argument!(),
            r"(?:[ \t]+",
            argument!(),
            r")*([ \t]*\|[^\r\n|;]*\bchpasswd)"
        ),
        "${1}[hidden]${2}",
    ),
    (
        r#"(:)[^\s"'|]+(\\*["']?\s*\|[^\r\n|;]*?\bchpasswd)"#,
        "${1}[hidden]${2}",
    ),
    (
        r"((?:\bchpasswd\b[^\r\n|]*<<|<<[^\r\n|]*\|[^\r\n|;]*?\bchpasswd\b)[^\r\n]*\r?\n)(?:[ \t]*[^\s:]+:[^\r\n]+(?:\r?\n|\z))+",
        "${1}[hidden]\n",
    ),
    (
        concat!(r"(\bchpasswd\b[^\r\n|]*<<<\s*)", argument!()),
        "${1}[hidden]",
    ),
    // (echo x; echo x) | passwd bob
    (
        concat!(
            r"([({][ \t]*(?:echo|printf)[ \t]+(?:-[a-z]+[ \t]+)?)",
            argument!(),
            r"(?:[ \t]*(?:;|&&)[ \t]*(?:sleep[ \t]+[0-9.]+|(?:echo|printf)(?:[ \t]+",
            argument!(),
            r"){1,2}))+([ \t]*;?[ \t]*[)}]?[ \t]*\|[ \t]*(?:sudo[ \t]+)?(?:/[^\s|;&]*/)?(?:smb)?passwd\b)"
        ),
        "${1}[hidden]${2}",
    ),
    (
        concat!(
            r"(?P<start>\b(?:echo|printf)[ \t]+(?:-[a-z]+[ \t]+)?)(?P<all>",
            argument!(),
            // All of it in one command, or everything since the first `echo` would be gone.
            r"(?:(?:[ \t]|\\\r?\n)*",
            argument!(),
            ")*)",
            // `{ echo x; } |` and `(echo x; cat f) |`
            r"(?P<end>(?:(?:[ \t]*;[^\r\n|;&]*)?[ \t]*[)}])?(?:\s|\\\r?\n)*\|\s*(?:(?:sudo[ \t]+)?(?:/[^\s|;&]*/)?(?:smb)?passwd\b|(?:[^|\r\n\\]|\\\r?\n|\\.)*?(?:--password-stdin|--with-token|\bpasswd\b[^|\r\n]*--stdin",
            // Behind the command that `sudo` runs, `-S` means something else.
            r"|\bsudo(?:",
            gap!(),
            r"(?:(?:-[a-zA-Z]*[CDghpRrTtUu]|--[a-z-]+)[ \t]+",
            argument!(),
            r"|-[^\s|;&]+))*?",
            gap!(),
            r"(?:--stdin|-[a-zA-Z]*S[a-zA-Z]*)\b)))"
        ),
        "${start}[hidden]${end}",
    ),
    // On the next line only in a list and in `.netrc`. Anywhere else, that is another line.
    (
        concat!(
            r"(?i)((?:(?:\b|\\n)(?:requirepass|masterauth|(?:root)?bindpw|login\s+\S+?(?:\s|\\r?\\?n)+password)[ \t]+(?:-[ \t]+)?",
            r#"|(?m:^)[ \t]*-[ \t]+["']?(?:requirepass|masterauth)["']?[ \t]*\r?\n[ \t]*-[ \t]+"#,
            r"|\b(?:machine\s+\S+|default)\s+login\s+\S+\s+password\s+))",
            // A quote behind a space can also be the end of a text.
            r#"(?:\\*"(?:>[^"\\\s>/&.~$]|[^"\\\s>])[^"\\\r\n]*\\*"|'(?:>[^'\s>/&.~$]|[^'\s>])[^'\r\n]*'|[^\s"'\\]+)"#
        ),
        "${1}[hidden]",
    ),
    // SQL
    (
        concat!(
            r"(?i)(\b(?:password|secret_access_key|session_token|identified\s+(?:with\s+\S+\s+)?(?:by(?:\s+values)?|as))\s+",
            open_quote!(),
            r#")(?:>[^"'\\\s>/&.~$]|[^"'\\\s>])[^"'\\\r\n]*"#
        ),
        "${1}[hidden]",
    ),
    // A space at the start. `"IDENTIFIED BY " + password` is code.
    (
        r#"(?i)(\bidentified\s+(?:with\s+\S+\s+)?(?:by(?:\s+values)?|as)\s+\\*["'])[ \t]+[^\s"'\\+|.,&%$;:=()<>][^\s"'\\]*(\\*["'])"#,
        "${1}[hidden]${2}",
    ),
    // PowerShell, Windows, ngrok
    (
        r#"(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force|String))*\s+)(?:"[^"\r\n]*"|'[^'\r\n]*'|\\+"[^"\\\r\n]*\\+"|[^\s"'\\|;&()$-][^\s"'\\|;&)]*)"#,
        "${1}[hidden]",
    ),
    (
        concat!(
            r#"(?i)((?:^|[\s"'])/(?:p:)?(?:[a-z]*(?:password|passwd|pwd|passphrase)|pass|pw|rp)[:=])"#,
            argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bngrok",
            between!(),
            r"\s(?:add-)?authtoken\s+)",
            argument!()
        ),
        "${1}[hidden]",
    ),
];
