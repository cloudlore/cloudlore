//! More commands, files and code, each with a word of its own.

/// Labels in front of a name and a password, or of several passwords.
macro_rules! names_of_logins {
    () => {
        r"(?:creds?|credentials?|(?:user(?:name)?|login|admin|account|e-?mail)[ \t]*/[ \t]*(?:password|passwd|passwort|pass|pwd|pw)|passwords|passwds|tokens|secrets|(?:api|access|secret)[ _-]?keys)"
    };
}

pub(super) const PROGRAMS: &[(&str, &str)] = &[
    // More commands and files, each with a word of its own
    // `host:port:database:user:password` of `.pgpass`
    (
        r#"((?::(?:[0-9]{1,5}|\*)):[^\s:"']+:[^\s:"']+:)(?:\\[:\\]|[^\s"'\\])+([^\r\n]*\bpgpass)"#,
        "${1}[hidden]${2}",
    ),
    (
        r"(\bpgpass\b[^\r\n]*<<[^\r\n]*\r?\n)(?:[^\s:]+:(?:[0-9]{1,5}|\*):[^\r\n]+(?:\r?\n|\z))+",
        "${1}[hidden]\n",
    ),
    (
        r"(?m)(^[a-zA-Z0-9_.*-]+:543[0-9]:[^\s:]+:[^\s:]+:)[^\s:]+$",
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bmc(?:[ \t]+--?\S+)*[ \t]+(?:alias[ \t]+set|config[ \t]+host[ \t]+add)[ \t]+(?:--(?:api|path)[ \t]+\S+[ \t]+|--\S+[ \t]+)*",
            argument!(),
            r"[ \t]+",
            argument!(),
            r"[ \t]+",
            argument!(),
            r"[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:usermod|useradd)",
            between!(),
            r"[ \t]-[mMrnNUolLD]*p[ \t]*)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\breset-admin-password(?:[ \t]+--(?:homepath|config)[ \t]+\S+|[ \t]+--\S+)*[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:mysql|mariadb-)admin",
            between!(),
            r"[ \t]password[ \t]+)",
            plain_argument!(),
            r#"([ \t]*(?:["';&|\r\n]|\z|[ \t]-))"#
        ),
        "${1}[hidden]${2}",
    ),
    // create_superuser('name', 'email', 'x')
    (
        r#"(\bcreate_(?:super)?user\(\s*\\*["'][^"'\\]*\\*["']\s*,\s*(?:\\*["'][^"'\\]*\\*["']|None)\s*,\s*\\*(?:"'?|'"?))[^"'\\]+"#,
        "${1}[hidden]",
    ),
    // db.auth('name', 'x')
    (
        r#"((?:\bdb(?:\.getSiblingDB\([^()]*\))?\.auth|\bchangeUserPassword|\bsp_addlogin)[ \t(]+\\*["'][^"'\\]*\\*["']\s*,\s*\\*(?:"'?|'"?))[^"'\\]+"#,
        "${1}[hidden]",
    ),
    // process.env.DB_PASSWORD || 'x'. A space first means that SQL goes on there. In a sentence, `or`
    // can follow a name, but not a bracket.
    (
        concat!(
            "(?i)(?P<keep>[a-z0-9_.-]*",
            public_key!(),
            r#")\\*["']?[ \t]*[)\]|?]|(?P<start>(?:"#,
            word!(),
            "|",
            short!(),
            "|",
            any_key!(),
            r#")\\*["']?[ \t]*(?:[)\]]*[ \t]*(?:\|\||\?\?|\?:)|[)\]]+[ \t]*or)[ \t]*"#,
            open_quote!(),
            r#")[^\s"'\\$][^"'\\$]*"#
        ),
        "${start}[hidden]",
    ),
    (sed!("/"), "${start}[hidden]"),
    (sed!(r"\|"), "${start}[hidden]"),
    (sed!("#"), "${start}[hidden]"),
    // echo x > /run/secrets/db_password
    (
        concat!(
            r#"((?:^|[\s;&|(])(?:echo|printf)[ \t]+(?:-[a-zA-Z]+[ \t]+)*(?:["']?%s(?:\\+n)?["']?[ \t]+)?)"#,
            plain_argument!(),
            r#"((?:[ \t]|\\\r?\n)*(?:>>?|\|[ \t]*(?:sudo[ \t]+(?:-[a-zA-Z]+[ \t]+)*)?tee(?:[ \t]+-[a-z]+)*)[ \t]*\\*["']?[^\s"'\\|;&<>]*/(?:run/secrets/[^\s"'\\|;&<>]+|(?:[A-Za-z0-9_.-]*[_.-])?(?i:password|passwd|passphrase|secret|token|api[_-]?key))(?:\.txt)?(?:[\s"'\\|;&)]|$))"#
        ),
        "${1}[hidden]${2}",
    ),
    // Clients of web services, databases and packages
    (
        concat!(
            r"(\b(?:https?|xhs?)[ \t]",
            words!(),
            r#"(?:-a|--auth)(?:=|[ \t]+)\\*["']?[^\s:$"'\\]+:)[^\s"'\\$][^\s"'\\]*"#
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bcomposer\b",
            words!(),
            r"[ \t](?:[a-z]+-(?:oauth|token)|bearer)\.\S+[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bcomposer\b",
            words!(),
            r"[ \t]http-basic\.\S+[ \t]+\S+[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bbundler?[ \t]+config\b",
            words!(),
            r#"[ \t][a-z0-9-]+(?:\.[a-z0-9_-]+)+[ \t]+\\*["']?[^\s:"'\\/]+:)[^\s"'\\/$][^\s"'\\]*"#
        ),
        "${1}[hidden]",
    ),
    (
        r#"(?P<start>\bisql[ \t]+(?:-[a-z]+[ \t]+)*[^\s-]\S*[ \t]+[^\s-]\S*[ \t]+\\*["']?)(?P<unsure>[^\s"'\\|;&]+)"#,
        "${start}[hidden]",
    ),
    (
        concat!(
            r"(\bsmbclient[ \t]+\\*[\x22']?//\S+[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:un)?rar\b",
            words!(),
            r"[ \t]-h?p)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        r#"(?P<start>\bsend[ \t]+(?:--[ \t]+)?\\*["'])(?P<odd>[^\s"'\\]+)"#,
        "${start}[hidden]",
    ),
    (
        r#"(\\*"[^"\\\r\n]+\\*"[ \t]+\\*")[^"\\\r\n]+(\\*"[^\r\n]*\buserlist\.txt)"#,
        "${1}[hidden]${2}",
    ),
    // What CloudFront sends, so that a server only answers to it
    (
        r#"(?i)(?P<start>\bx-[a-z0-9-]*verif(?:y|ied|ication)\\*["']?[ \t]*[:=][ \t]*\\*["']?)(?P<unsure>[^\s"'\\,;]+)"#,
        "${start}[hidden]",
    ),
    // Headers in the settings of nginx
    (
        r#"(?i)(?P<keep>\bproxy_set_header[ \t]+authorization[ \t]+\\*["']?[a-z]+[ \t]+\$)|(?P<start>\bproxy_set_header[ \t]+(?:authorization|x-[a-z0-9-]*(?:key|token|secret|auth|password))[ \t]+\\*["']?(?:(?:basic|bearer|token)[ \t]+)?)[^\s"'\\;$][^\s"'\\;]*"#,
        "${start}[hidden]",
    ),
    (
        concat!(
            r"(\b(?:consul|nomad|serf)",
            between!(),
            r"[ \t]--?encrypt(?:=|[ \t]+))",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bamazon-ssm-agent",
            between!(),
            r"[ \t]-code[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bgitlab-runner",
            between!(),
            r"[ \t]-[rt][ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bslappasswd",
            between!(),
            r"[ \t]-s[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(r"(-setcookie[ \t]+)", plain_argument!()),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(?i)(\bnet(?:\.exe)?[ \t]+user[ \t]+[^\s/]\S*[ \t]+)",
            plain_argument!(),
            r"([ \t]+/add)"
        ),
        "${1}[hidden]${2}",
    ),
    (
        r#"(?i)(\bnet(?:\.exe)?[ \t]+use[ \t]+(?:[a-z*]:?[ \t]+)?\\\\\S+[ \t]+(?:/user:\S+[ \t]+)?)[^\s/*"'][^\s"']*"#,
        "${1}[hidden]",
    ),
    // What reads a password from its input
    (
        concat!(
            r"((?:--with-token|--password-stdin|\bpasswd\b[^|;&\r\n]*--stdin|\bsudo[ \t][^|;&\r\n]*?-[a-zA-Z]*S\b[^|;&\r\n]*?|\bkinit\b[^|;&\r\n]*?)[ \t]*<<<[ \t]*)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    // HAProxy, Redis and SNMP
    (
        r"((?m:^|[\n;:])[ \t]*stats[ \t]+auth[ \t]+[^\s:]+:)[^\s]+",
        "${1}[hidden]",
    ),
    (r#"(\binsecure-password[ \t]+)[^\s"'\\]+"#, "${1}[hidden]"),
    (
        r#"(?i)(\b(?:set)?user[ \t]+\S+[ \t]+(?:on|off)[ \t](?:[^\r\n"'>]*[ \t])?>)[^\s"'\\]+(?:[ \t]+>[^\s"'\\]+)*"#,
        "${1}[hidden]",
    ),
    (
        // Every example has these two words.
        r"(?P<keep>\br[ow]community6?[ \t]+(?:public|private)\b)|(?P<start>\bsnmp-server[ \t]+community[ \t]+|\br[ow]community6?[ \t]+)\S+",
        "${start}[hidden]",
    ),
    (
        concat!(
            r"(\b",
            snmp!(),
            words!(),
            r"[ \t]-c[ \t]*)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b",
            snmp!(),
            words!(),
            r"[ \t]-A[ \t]*)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\b",
            snmp!(),
            words!(),
            r"[ \t]-X[ \t]*)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    // Remote desktops and tasks of Windows
    (
        concat!(
            r"(?i)(\b(?:[a-z]{0,3}freerdp[0-9]?",
            words!(),
            r"[ \t]/p:|schtasks(?:\.exe)?",
            words!(),
            r"[ \t]/rp[ \t]+))",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    // What stores secrets for a server. One command can have several, so all of the rest goes.
    (
        r"(\b(?:fly|flyctl|supabase|doppler)[ \t]+secrets[ \t]+set[ \t]+(?:--?[a-z-]+(?:=|[ \t]+)[^\s=]+[ \t]+)*[A-Za-z0-9_]+=)[^\r\n|;&]+",
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(\bgh[ \t]+secret[ \t]+set\b",
            words!(),
            r"[ \t](?:-b|--body)(?:=|[ \t]+))",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    // jq --arg password x
    (
        concat!(
            r"(?i)(--arg[ \t]+[a-z0-9_]*",
            word!(),
            r"[ \t]+)",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    // Other programs that store a name and a value. Many of these names are no secret, so the value
    // has to look like one.
    (
        concat!(
            r"(?i)(?P<start>\b(?:consul[ \t]+kv|etcdctl|redis-cli|config|variables|remote|rclone)\b",
            words!(),
            r"[ \t](?:set|put|modify|create)[ \t]",
            words!(),
            r"[a-z0-9_./-]*",
            word!(),
            r#"[ \t]+\\*["']?)(?P<unsure>[^\s"'\\|;&]+)"#
        ),
        "${start}[hidden]",
    ),
    // variable "db_password" { default = "x" }
    (
        concat!(
            r#"(?i)(?P<start>\bvariable\s+"[a-z0-9_-]*"#,
            word!(),
            r#""\s*\{[^{}]*?\bdefault\s*=\s*")[^"]+"#
        ),
        "${start}[hidden]",
    ),
    (
        concat!(
            r#"(?i)(?P<keep>\bvariable\s+"[a-z0-9_.-]*"#,
            public_key!(),
            r#"")|(?P<start>\bvariable\s+""#,
            any_key!(),
            r#""\s*\{[^{}]*?\bdefault\s*=\s*")(?P<unsure>[^"\s]+)"#
        ),
        "${start}[hidden]",
    ),
    // <Name>DB_PASSWORD</Name><Value>x</Value>
    (
        concat!(
            "(?i)(<(?:name|key|parameterkey)>[^<>]*",
            word!(),
            r"</[a-z]+>\s*<(?:value|string|parametervalue)>)[^<]+"
        ),
        "${1}[hidden]",
    ),
    // creds: admin / x. In `table/auth-tokens:policyName/x`, which is a part of an ARN, the name is in
    // a path and no space follows the colon.
    (
        concat!(
            r#"(?i)(?P<start>(?:\b"#,
            names_of_logins!(),
            r#"[*_`]{0,3}(?:[ \t]*[=：]|[ \t]+:|:[ \t])|(?:^|[^a-z0-9/_.:-])(?:[a-z0-9_.-]*[.-])?"#,
            names_of_logins!(),
            r#"[*_`]{0,3}:)[ \t]*)(?P<any>[^\r\n"'<>{}\[\]\\;]{3,200})"#
        ),
        "${start}[hidden]",
    ),
    // login: admin / x. The first word is only a name.
    (
        r#"(?i)(?P<start>\blog-?ins?[*_`]{0,3}[ \t]*[:=：][ \t]*(?:https?://[^\s"'<>{}\[\]\\;]+[ \t]|[^\s/:=|,"'<>{}\[\]\\;]{1,64}[ \t]*[ /:=|,])[ \t]*)(?P<any>[^\s/"'<>{}\[\]\\;][^\r\n"'<>{}\[\]\\;]{2,200})"#,
        "${start}[hidden]",
    ),
    // The questions of Debian's installer, as in `mysql-server/root_password password x`
    (
        r#"(?i)(\b[a-z0-9_.-]+/[a-z0-9_/-]*pass[a-z0-9_/-]*[ \t]+password[ \t]+)[^\s"'\\]+"#,
        "${1}[hidden]",
    ),
    // aws ssm put-parameter
    (
        concat!(
            r"(?i)(\bput-parameter\b",
            words!(),
            r"[ \t](?:(?:--type=)?[\x22']?SecureString\b|--name(?:=|[ \t]+)[^\s|;&]*",
            word!(),
            ")",
            words!(),
            r"[ \t]--value(?:=|[ \t]+))",
            plain_argument!()
        ),
        "${1}[hidden]",
    ),
    (
        concat!(
            r"(?i)(\bput-parameter\b",
            words!(),
            r"[ \t]--value(?:=|[ \t]+))",
            plain_argument!(),
            "(",
            words!(),
            r"[ \t](?:--type(?:=|[ \t]+)[\x22']?SecureString\b|--name(?:=|[ \t]+)[^\s|;&]*",
            word!(),
            "))"
        ),
        "${1}[hidden]${2}",
    ),
];
