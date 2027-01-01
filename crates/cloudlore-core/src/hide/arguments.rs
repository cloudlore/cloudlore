//! Secrets in the arguments of a command that is a list, as in `["--password", "x"]`.

use std::borrow::Cow;

use serde_json::Value;

use super::looks::is_made_up;
use super::{HIDDEN, Hider};

/// An option whose value is the next item of the list, as in `["--password", "x"]`.
pub(super) const SECRET_OPTION: &str = concat!("(?i)^--?", option_name!(), "$");
pub(super) const PUBLIC_OPTION: &str =
    concat!("(?i)^(?:--?)?[a-z0-9_.-]*(?:-stdin|", public_key!(), ")$");

/// The start of an item with the name and the value, as in `["--password=x"]`.
pub(super) const SECRET_ARGUMENT: &str = concat!(
    "(?i)^(?:(?:--?)?(?:",
    option_name!(),
    r")(?:=|:\s+)|/(?:p:)?(?:[a-z]*(?:password|passwd|pwd|passphrase)|pass|pw|rp)[:=])"
);

/// Any option or variable with its value in the same item, and any option alone.
pub(super) const ANY_ARGUMENT: &str = r"^(?:--?)?([A-Za-z][A-Za-z0-9_.-]*)(?:=|:\s+)";
pub(super) const ANY_OPTION: &str = "^--?([A-Za-z][A-Za-z0-9_.-]+)$";

/// An option and its value, if the value is only the path of a file with a key.
pub(super) const KEY_FILE: &str = concat!(
    "(?i)^(?:--?)?",
    key_file!("[a-z0-9_.-]*", "[ =]"),
    value_end!()
);

/// Options whose value is a name and a password, as in `["-u", "name:password"]`.
pub(super) const LOGIN_OPTION: &str = "^(?:-[a-zA-Z]{0,8}u|-U|--user|--proxy-user|--basic-auth)$";

/// The same with the name in the same item, up to the password, as in `["--user=name:password"]`.
pub(super) const LOGIN_ARGUMENT: &str =
    r"^(?:-[sSfkLvigN]{0,8}u=?|-U=?|--(?:user|proxy-user|basic-auth)=)[^\s:]+:";

impl Hider {
    /// A list can be a command, and then an option says what the next item is. `is_command` is for
    /// one that has the name of a command.
    pub(super) fn scan_list(&self, list: &mut [&mut Value], is_command: bool) {
        // More than one item can look like a command.
        let short: Vec<ShortOption> = list
            .iter()
            .filter_map(|item| item.as_str())
            .filter_map(short_option)
            .collect();
        let is_curl = list
            .iter()
            .any(|item| item.as_str().is_some_and(|text| file_name(text) == "curl"));
        let is_http = list.iter().any(|item| {
            let name = item.as_str().map(file_name);
            name.is_some_and(|name| ["http", "https", "xh", "xhs"].contains(&name))
        });
        let mut after_option = false;
        let mut after_login = false;
        let mut last = String::new();
        for item in &mut *list {
            let text = item.as_str().unwrap_or_default();
            // `--no-password` has no value. Behind other options, a value can start with a dash.
            let is_next = text.starts_with('-') && turns_off(&last);
            // Where the password starts, if it is in the same item.
            let attached = short.iter().find_map(|short| short.value_in(text));
            let attached = attached
                .or_else(|| cookie_in(text, &last).filter(|_| is_curl))
                .or_else(|| password_of_openssl(text, &last))
                .or_else(|| self.password_of_login_argument(text))
                .or_else(|| password_of_httpie(text).filter(|_| is_http));
            let is_option = self.secret_option.is_match(text) && !self.public_option.is_match(text)
                || short.iter().any(|short| short.is_followed(text));
            let is_login = self.login_option.is_match(text);
            let is_file = after_option
                && (self.key_file.is_match(&format!("{last} {text}"))
                    || self.plain.is_setting(&last, text));
            let next = text.to_owned();
            let is_misplaced = last.ends_with("-stdin") && is_made_up(text);
            if after_option && item.is_string() && !is_option && !is_file && !is_next
                || is_misplaced
            {
                **item = HIDDEN.into();
            } else if let Some(at) = attached.or_else(|| self.value_of_argument(text, &last)) {
                **item = format!("{}{HIDDEN}", &text[..at]).into();
            } else if let Some(at) = password_of_login(text).filter(|_| after_login) {
                let (name, sign) = text[..at].split_at(at - 1);
                **item = format!("{}{sign}{HIDDEN}", self.scan(name)).into();
            } else if let Some(at) = self.value_by_name(text, &last) {
                let clean = self.scan(text).into_owned();
                // `Authorization: Bearer [hidden]` says more than `Authorization: [hidden]`.
                let is_whole = clean.ends_with(HIDDEN);
                let hidden = || format!("{}{HIDDEN}", &text[..at]);
                **item = if is_whole { clean } else { hidden() }.into();
            } else {
                self.scan_value(item);
            }
            after_option = is_option;
            after_login = is_login;
            last = next;
        }
        self.hide_arguments(list, is_command);
    }

    /// Where the password starts in `--user=name:x`.
    fn password_of_login_argument(&self, text: &str) -> Option<usize> {
        let end = self.login_argument.find(text)?.end();
        (end < text.len()).then_some(end)
    }

    /// Where the value starts, if an item is a name and a secret. One item is one argument, so all of
    /// it is the value. Only a shell reads its argument as a whole command.
    fn value_of_argument(&self, text: &str, last: &str) -> Option<usize> {
        let end = self.secret_argument.find(text)?.end();
        let is_secret = end < text.len()
            && !self
                .public_option
                .is_match(text[..end].trim_end().trim_end_matches(['=', ':']))
            && !self.key_file.is_match(text)
            && !self.plain.is_setting(&text[..end], &text[end..])
            && (text.starts_with(['-', '/']) || !is_shell(last));
        is_secret.then_some(end)
    }

    /// Where the value starts, if a text with the same name and value would lose it. That covers the
    /// names that are no option of their own, such as `jwt=x`, and those of other keys.
    fn value_by_name(&self, text: &str, last: &str) -> Option<usize> {
        if is_shell(last) {
            return None;
        }
        if let Some(found) = self.any_argument.captures(text) {
            let end = found.get(0)?.end();
            return self
                .is_secret_in_text(&found[1], &text[end..])
                .then_some(end);
        }
        let name = self.any_option.captures(last)?;
        let is_secret = !text.starts_with('-')
            && !last.ends_with("-stdin")
            && self.is_secret_in_text(&name[1], text);
        is_secret.then_some(0)
    }

    /// What the patterns find in a command that is written as one text, they have to find in a list
    /// too, as in `["rabbitmqctl", "add_user", "a", "x"]`. A word that they take out of it is hidden.
    fn hide_arguments(&self, list: &mut [&mut Value], is_command: bool) {
        let words = || list.iter().filter_map(|item| item.as_str());
        let is_option = |word: &str| {
            let name = word.strip_prefix('-').unwrap_or_default();
            name.starts_with(|c: char| c == '-' || c.is_ascii_alphabetic())
        };
        let mut words_of_command =
            words().filter(|word| is_option(word) || WITH_ARGUMENTS.contains(&file_name(word)));
        if !is_command && words_of_command.next().is_none() {
            return;
        }
        let before = std::iter::once("").chain(words());
        let plain: Vec<Cow<'_, str>> = words()
            .zip(before)
            .map(|(word, last)| self.one_word(word, last))
            .collect();
        let clean = self.scan_plain(&plain.join(" ")).into_owned();
        let clean: Vec<&str> = clean.split(' ').collect();
        // Both in step. One `[hidden]` can stand for several words.
        let mut at = 0;
        let mut found = Vec::new();
        for (position, word) in plain.iter().enumerate() {
            let left = clean.get(at).copied().unwrap_or(HIDDEN);
            let next = plain.get(position + 1).map(AsRef::as_ref);
            let after = clean.get(at + 1).copied();
            let is_kept = left == word;
            if is_kept || after.is_some() && (next == after || after.is_some_and(is_hidden)) {
                at += 1;
            }
            found.push((!is_kept).then(|| what_is_left(word, left)));
        }
        let items = list.iter_mut().filter(|item| item.is_string());
        for (item, found) in items.zip(found) {
            let text = item.as_str().unwrap_or_default();
            let name = text.split('=').next().unwrap_or(text);
            if let Some(found) = found.filter(|_| !OTHER_OPTIONS.contains(&name)) {
                // Only what is still as it was can be cut.
                let is_same = !text.contains(is_odd);
                **item = if is_same { found } else { HIDDEN.to_owned() }.into();
            }
        }
    }

    /// An item of a command as one word, so that a space or a quote in it does not end it. `last` is
    /// the item in front.
    fn one_word<'a>(&self, item: &'a str, last: &str) -> Cow<'a, str> {
        // A block in YAML ends with a new line.
        let item = item.trim_end();
        // The folder of another computer, as in `net use Z: \\server\folder`.
        let is_share = item.starts_with(r"\\")
            && (last.eq_ignore_ascii_case("use") || last == "*" || last.ends_with(':'))
            && !item.contains(|c| is_odd(c) && c != '\\');
        if !item.contains(is_odd) && !item.is_empty() || is_share {
            return item.into();
        }
        let word = item.replace(is_odd, "_");
        let spaces = item.matches(char::is_whitespace).count();
        // A script has its own names and values, and was checked by itself. So was what already lost a
        // secret. As one word, all of it would be gone.
        let is_script = is_shell(last)
            || is_hidden(item) && spaces > 0
            || spaces > 3 && self.scan_plain(&word) != word;
        if item.is_empty() || is_script {
            return "_".into();
        }
        word.into()
    }
}

/// Where the password starts in `name:x`, `name,x:y` or `name%x:y`.
fn password_of_login(text: &str) -> Option<usize> {
    let signs = [':', ',', '%'];
    text.find(signs)
        .filter(|_| text.contains(':'))
        .map(|at| at + 1)
}

/// Where the password starts in `-aname:x`, for `http` and the programs like it. `-addr=:80` is another
/// option.
fn password_of_httpie(text: &str) -> Option<usize> {
    let (name, password) = text.strip_prefix("-a")?.split_once(':')?;
    let is_name = !name.is_empty() && !name.contains(['=', ' ']);
    (is_name && !password.is_empty()).then(|| text.len() - password.len())
}

/// Whether a shell reads what follows as a whole command, as behind `-c`.
fn is_shell(last: &str) -> bool {
    last.starts_with(['-', '/']) && last.ends_with(['c', 'C']) && last.len() < 6
        || last == "CMD-SHELL"
}

/// What ends a word in a command, or starts something else.
fn is_odd(c: char) -> bool {
    c.is_whitespace() || "\"'\\|;&".contains(c)
}

fn is_hidden(word: &str) -> bool {
    word.contains(HIDDEN)
}

/// `name:[hidden]` of `name:x`, if `left` is that. Otherwise all of the word is hidden.
fn what_is_left(word: &str, left: &str) -> String {
    let start = left.strip_suffix(HIDDEN).unwrap_or_default();
    if !start.is_empty() && word.len() > start.len() && word.starts_with(start) {
        left.to_owned()
    } else {
        HIDDEN.to_owned()
    }
}

/// Whether an option such as `--no-password` turns something off, so that it has no value.
fn turns_off(option: &str) -> bool {
    let name = option.trim_start_matches('-');
    name.len() < option.len()
        && ["no-", "disable-", "skip-"]
            .iter()
            .any(|no| name.starts_with(no))
}

/// Programs that take a password without an option in front of it. With these, a list is a command
/// also if it has neither a name nor an option.
const WITH_ARGUMENTS: &[&str] = &[
    "7z",
    "7za",
    "airflow",
    "aws",
    "bundle",
    "bundler",
    "cargo",
    "composer",
    "consul",
    "etcdctl",
    "expdp",
    "grafana",
    "grafana-cli",
    "htpasswd",
    "impdp",
    "isql",
    "keydb-cli",
    "lftp",
    "mariadb-admin",
    "mc",
    "mosquitto_passwd",
    "mysqladmin",
    "neo4j-admin",
    "net",
    "net.exe",
    "ngrok",
    "nomad",
    "npm",
    "openssl",
    "rabbitmqctl",
    "rclone",
    "redis-cli",
    "rman",
    "setx",
    "smbclient",
    "sqlcl",
    "sqlldr",
    "sqlplus",
    "useradd",
    "usermod",
    "valkey-cli",
    "vault",
];

/// Whether the patterns know a command with this name.
pub(super) fn is_program(name: &str) -> bool {
    WITH_ARGUMENTS.contains(&file_name(name)) || short_option(name).is_some()
}

/// The options for a password of commands where they have only one letter.
#[derive(Clone, Copy)]
struct ShortOption {
    /// Many programs have a command with this name.
    any_program: bool,
    letters: &'static str,
    /// The password can be in the same item, as in `-psecret`.
    same_item: bool,
    /// The password can be the next item. For `mysql`, that is the name of a database.
    next_item: bool,
}

/// Options of a `login` command that are not `-p` with a password behind it.
const OTHER_OPTIONS: &[&str] = &[
    "-path",
    "-port",
    "-prefix",
    "-profile",
    "-project",
    "-provider",
    "-proxy",
];

/// Options of the LDAP programs that have no value. `-xw` is `-x` and `-w`.
const LDAP_FLAGS: &str = "AcCLMnNQtuvVWxZ";

impl ShortOption {
    /// Where the option ends, if `text` starts with it.
    fn end(self, text: &str) -> Option<usize> {
        let options = text.strip_prefix('-')?;
        let options = if self.letters.starts_with('w') {
            options.trim_start_matches(|c| LDAP_FLAGS.contains(c))
        } else {
            options
        };
        let rest = options.strip_prefix(|c| self.letters.contains(c))?;
        Some(text.len() - rest.len())
    }

    /// Where the password starts, if it is in the same item.
    fn value_in(self, text: &str) -> Option<usize> {
        let name = text.split('=').next().unwrap_or(text);
        let is_other = self.any_program && OTHER_OPTIONS.contains(&name);
        self.end(text)
            .filter(|end| self.same_item && *end < text.len() && !is_other)
    }

    /// Whether the password is the next item.
    fn is_followed(self, text: &str) -> bool {
        self.next_item && self.end(text) == Some(text.len())
    }
}

/// Where a cookie starts in an argument of `curl`. Without a `=`, it is the name of a file.
fn cookie_in(text: &str, last: &str) -> Option<usize> {
    let option_end = |text: &str| {
        let rest = match text.strip_prefix("--cookie") {
            Some(rest) if rest.is_empty() => rest,
            Some(rest) => rest.strip_prefix('=')?,
            None => {
                let options = text.strip_prefix('-')?;
                let flags = |c| "sSfkLvigN".contains(c);
                options.trim_start_matches(flags).strip_prefix('b')?
            }
        };
        Some(text.len() - rest.len())
    };
    let is_next = option_end(last) == Some(last.len());
    let start = if is_next { 0 } else { option_end(text)? };
    text[start..].contains('=').then_some(start)
}

/// Where the password starts in `["-passin", "pass:a b"]`.
fn password_of_openssl(text: &str, last: &str) -> Option<usize> {
    let start = "pass:";
    (last.starts_with("-pass") && text.starts_with(start)).then_some(start.len())
}

/// A program without its folder.
fn file_name(command: &str) -> &str {
    command.rsplit('/').next().unwrap_or(command)
}

fn short_option(command: &str) -> Option<ShortOption> {
    let name = file_name(command);
    let (letters, next_item) = match name {
        "redis-cli" | "valkey-cli" | "keydb-cli" => ("a", true),
        "sqlcmd" | "bcp" | "osql" | "isql" | "tsql" | "zip" | "unzip" | "mosquitto_sub"
        | "mosquitto_pub" | "mosquitto_rr" => ("P", true),
        "sshpass"
        | "login"
        | "twine"
        | "cqlsh"
        | "rabbitmqadmin"
        | "cypher-shell"
        | "couchbase-cli"
        | "cbq"
        | "beeline"
        | "elasticsearch-users"
        | "mongo"
        | "mongosh"
        | "mongodump"
        | "mongorestore"
        | "mongoexport"
        | "mongoimport"
        | "mongostat"
        | "mongotop"
        | "mongofiles" => ("p", true),
        "ldappasswd" => ("wsa", true),
        "ldapsearch" | "ldapadd" | "ldapmodify" | "ldapdelete" | "ldapwhoami" | "ldapcompare"
        | "ldapmodrdn" => ("w", true),
        "openssl" => ("kK", true),
        "snmpget" | "snmpgetnext" | "snmpbulkget" | "snmpwalk" | "snmpbulkwalk" | "snmpset"
        | "snmptable" | "snmptrap" | "snmpinform" | "snmpstatus" | "snmpdf" | "snmpnetstat"
        | "snmpdelta" | "snmptest" => ("AXc", true),
        _ if name.starts_with("mysql") || name.starts_with("mariadb") => ("p", false),
        _ => return None,
    };
    Some(ShortOption {
        any_program: name == "login",
        letters,
        // `-key` of openssl is another option.
        same_item: name != "openssl",
        next_item,
    })
}
