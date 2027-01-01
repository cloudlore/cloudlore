//! Secrets in the options of a command, as a list or over several lines.

use cloudlore_core::Hider;
use serde_json::{Value, json};

use crate::examples::{ORDINARY, ORDINARY_SENTENCES, every_secret};
use crate::{SECRET, config, filled, resource};

/// `--no-password` has no value, so what follows is the next option.
#[test]
fn an_option_that_turns_something_off_does_not_hide_the_next_one() {
    for (command, wanted) in [
        (
            json!(["app", "--no-password", "--port", "80"]),
            json!(["app", "--no-password", "--port", "80"]),
        ),
        (
            json!(["app", "--disable-auth", "-v"]),
            json!(["app", "--disable-auth", "-v"]),
        ),
        (
            json!(["curl", "-H", "Accept: text/plain", "-d", "a b"]),
            json!(["curl", "-H", "Accept: text/plain", "-d", "a b"]),
        ),
        (
            json!(["curl", "-H", "Authorization: Bearer Zq7mRk2Lp9Xw"]),
            json!(["curl", "-H", "Authorization: Bearer [hidden]"]),
        ),
        (
            json!(["curl", "-b", "cookies.txt", "http://x"]),
            json!(["curl", "-b", "cookies.txt", "http://x"]),
        ),
        (
            json!(["curl", "-sb", "sid=Zq7mRk2Lp9Xw", "x"]),
            json!(["curl", "-sb", "[hidden]", "x"]),
        ),
        (
            json!(["/bin/curl", "--cookie", "sid=Zq7mRk2Lp9Xw", "x"]),
            json!(["/bin/curl", "--cookie", "[hidden]", "x"]),
        ),
        (
            json!(["curl", "--cookie=sid=Zq7mRk2Lp9Xw", "x"]),
            json!(["curl", "--cookie=[hidden]", "x"]),
        ),
        // Elsewhere, a password can start with a dash.
        (
            json!(["app", "--password", "-Zq7mRk2Lp9Xw"]),
            json!(["app", "--password", "[hidden]"]),
        ),
    ] {
        assert_eq!(config(json!({ "Command": command }))["Command"], wanted);
    }
}

#[test]
fn passwords_in_a_command_that_is_a_list() {
    for (command, wanted) in [
        (
            json!(["redis-server", "--requirepass", SECRET]),
            json!(["redis-server", "--requirepass", "[hidden]"]),
        ),
        (
            json!(["/usr/bin/redis-cli", "-a", SECRET, "ping"]),
            json!(["/usr/bin/redis-cli", "-a", "[hidden]", "ping"]),
        ),
        (
            json!(["mysqld", "-pZq7mRk2Lp9Xw"]),
            json!(["mysqld", "-p[hidden]"]),
        ),
        (
            json!(["mysql", "-p", "orders"]),
            json!(["mysql", "-p", "orders"]),
        ),
        (
            json!(["docker", "login", "-u", "a", "-p", SECRET]),
            json!(["docker", "login", "-u", "a", "-p", "[hidden]"]),
        ),
        (
            json!(["curl", "-su", "a:Zq7mRk2Lp9Xw"]),
            json!(["curl", "-su", "a:[hidden]"]),
        ),
        (json!(["app", "-p", "8080"]), json!(["app", "-p", "8080"])),
        (
            json!(["finch", "login", "-pZq7mRk2Lp9Xw"]),
            json!(["finch", "login", "-p[hidden]"]),
        ),
        (
            json!(["/app/login", "mysql", "-u", "root", "-pZq7mRk2Lp9Xw"]),
            json!(["/app/login", "mysql", "-u", "root", "-p[hidden]"]),
        ),
        (
            json!(["login", "redis-cli", "-a", SECRET, "-p", "6379"]),
            json!(["login", "redis-cli", "-a", "[hidden]", "-p", "[hidden]"]),
        ),
        (
            json!(["node", "login", "-port=80", "-profile"]),
            json!(["node", "login", "-port=80", "-profile"]),
        ),
    ] {
        assert_eq!(
            config(json!({"command": command})),
            json!({"command": wanted})
        );
    }
}

/// A container runs both lists as one command.
#[test]
fn a_program_and_its_password_can_be_in_two_lists() {
    for (program, options, wanted) in [
        (
            json!(["mysql"]),
            json!(["-uroot", "-pZq7mRk2Lp9Xw"]),
            json!(["-uroot", "-p[hidden]"]),
        ),
        (
            json!(["docker", "login"]),
            json!(["-u", "x", "-p", SECRET]),
            json!(["-u", "x", "-p", "[hidden]"]),
        ),
        (
            json!(["redis-server", "--requirepass"]),
            json!([SECRET, "--port", "1"]),
            json!(["[hidden]", "--port", "1"]),
        ),
        (json!(["app"]), json!(["-p", "80"]), json!(["-p", "80"])),
    ] {
        for (first, second) in [("entryPoint", "command"), ("EntryPoint", "Command")] {
            assert_eq!(
                config(json!({"Get": {first: program, second: options, "cpu": 1}})),
                json!({"Get": {first: program, second: wanted, "cpu": 1}})
            );
        }
    }
}

/// Whether the secret is gone from a command that is a list, and what is left.
fn command(list: &[&str]) -> (bool, String) {
    let list: Vec<String> = list.iter().map(|item| filled(item)).collect();
    let Value::Object(config) = json!({"Get": {"healthCheck": {"command": list}}}) else {
        unreachable!()
    };
    let safe = Hider::new(Vec::new())
        .unwrap()
        .config(&resource(config))
        .to_string();
    (!safe.contains(SECRET), safe)
}

#[test]
fn passwords_in_commands_that_are_lists_are_hidden() {
    for list in [
        &["CMD", "sqlcmd", "-U", "sa", "-P", "@"][..],
        &["CMD", "sqlcmd", "-U", "sa", "-P@"],
        &["CMD", "mongosh", "-u", "root", "-p", "@", "--eval", "1"],
        &["cqlsh", "-u", "c", "-p", "@"],
        &["rabbitmqadmin", "-p", "@"],
        &["ldapsearch", "-w", "@"],
        &["valkey-cli", "-a", "@"],
        &["CMD", "redis-cli", "AUTH", "@"],
        &["redis-cli", "auth", "app", "@"],
        &["rabbitmqctl", "add_user", "app", "@"],
        &["rabbitmqctl", "add_user", "app", "a b'@"],
        &["rabbitmqctl", "change_password", "app", "@"],
        &["rabbitmqctl", "add_user", "", "@"],
        &["aws", "configure", "set", "aws_secret_access_key", "@"],
        &["app", "--db.password", "@"],
        &["app", "-redis.password", "@"],
        &["app", "--pw", "@"],
        &["app", "--stripe-key", "@"],
        &["app", "--sort-key", "--stripe-key", "@"],
        &["CMD", "ldapsearch", "-xw", "@"],
        &["ldapsearch", "-LLLxw@"],
        &["ldappasswd", "-x", "-s", "@"],
        &["cypher-shell", "-u", "neo4j", "-p", "@"],
        &["cypher-shell", "-p@"],
        &["neo4j-admin", "dbms", "set-initial-password", "@"],
        &["mosquitto_sub", "-u", "a", "-P", "@"],
        &["mosquitto_passwd", "-b", "/etc/p", "a", "@"],
        &["htpasswd", "-b", "/etc/p", "a", "@"],
        &["vault", "login", "@"],
        &["vault", "login", "-no-print", "@"],
        &["vault", "kv", "put", "secret/x", "a=@"],
        &["sqlplus", "-s", "scott/@@db"],
        &["sqlplus", "scott/@"],
        &["openssl", "rsa", "-passin", "pass:@"],
        &["openssl", "enc", "-k", "@"],
        &["unzip", "-P", "@", "x.zip"],
        &["kubectl", "create", "--from-literal=a=@"],
        &["sh", "-c", "sqlplus scott/@@db"],
        &["app", "root:@@tcp(db:3306)/app"],
        &["mc", "alias", "set", "s3", "http://m:9000", "a", "@"],
        &["usermod", "-p", "@", "root"],
        &["useradd", "-m", "-p", "@", "app"],
        &["grafana-cli", "admin", "reset-admin-password", "@"],
        &["mysqladmin", "-u", "root", "password", "@"],
        &["couchbase-cli", "server-list", "-u", "a", "-p", "@"],
        &["consul", "agent", "-encrypt", "@"],
        &["consul", "agent", "-encrypt=@"],
        &["etcdctl", "put", "/app/password", "@"],
        &[
            "aws",
            "configure",
            "--profile",
            "p",
            "set",
            "aws_secret_access_key",
            "@",
        ],
    ] {
        let (is_gone, safe) = command(list);
        assert!(is_gone, "{list:?}: {safe}");
        assert!(safe.contains(list[0]), "{safe}");
    }
    // The name and the password are the same word.
    let (_, safe) = command(&["rabbitmqctl", "add_user", "guest", "guest"]);
    assert!(
        safe.contains(r#"["rabbitmqctl","add_user","guest","[hidden]"]"#),
        "{safe}"
    );
    let (_, safe) = command(&["rabbitmqctl", "change_password", "a", "x1", "--node", "x1"]);
    assert!(safe.contains(r#""a","[hidden]","--node","x1"]"#), "{safe}");
    for list in [
        &["rabbitmqctl", "list_queues", "name"][..],
        &["redis-cli", "-p", "6379", "ping"],
        &["aws", "s3", "ls"],
        &["sqlcmd", "-p", "1", "-S", "db"],
        &["app", "--sort-key", "id"],
        &["ldapsearch", "-x", "-s", "sub"],
        &["mosquitto_sub", "-p", "1883"],
        &["vault", "server", "-config", "/x"],
        &["sqlplus", "/nolog"],
        &["openssl", "rsa", "-passin", "env:X"],
        &["unzip", "-o", "x.zip"],
        &["app", "user@host:22", "token:1.2"],
    ] {
        let (_, safe) = command(list);
        assert!(!safe.contains("[hidden]"), "{safe}");
    }
}

#[test]
fn passwords_in_commands_over_several_lines_are_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    for text in [
        "sqlcmd -S db \\\n  -U sa -P @",
        "mongosh -u root \\\n  -p @",
        "redis-cli -h x \\\r\n  -a @",
        "mysql -e 'select 1; select 2' -p@",
        "sshpass -v 'a;b' -p @",
        "echo 'AUTH @' | redis-cli",
        "echo AUTH @ | redis-cli -h x",
        "/usr/bin/mongo -p @",
    ] {
        let safe = hider.text(&text.replace('@', SECRET));
        let safe = safe.as_str();
        assert!(
            !safe.contains(SECRET) && safe.contains("[hidden]"),
            "{safe}"
        );
    }
    // An image, and the options of another program.
    for text in [
        "mongo:6 with a volume, then mkdir -p /data/db",
        "sqlcmd -S db\nmkdir -P x",
    ] {
        assert_eq!(hider.text(text).as_str(), text);
    }
}

#[test]
fn any_program_can_have_a_secret_in_a_command_that_is_a_list() {
    for list in [
        &["openssl", "pkcs12", "-passout", "pass:a @"][..],
        // A block in YAML ends with a new line.
        &["etcdctl", "put", "/app/password", "@\n"],
        &["consul", "agent", "-encrypt=@\n"],
        &["sqlplus", "a/@§db\n"],
        &["app", "--key", "@\n"],
        &["app", "--license", " @"],
        &["expdp", "admin/Zq7m;@§db"],
        &["sqlplus", "sa/Zq7m'@§db"],
        &["etcdctl", "put", "/app/password", "a b @"],
        &["net", "use", "\\\\h\\s", "@", "/user:a"],
        &["app", "--key", "@"],
        &["app", "--license", "@"],
        &["app", "--jwt", "@"],
        &["airflow", "users", "create", "-u", "a", "-p", "@"],
        &["airflow", "variables", "set", "api_key", "@"],
        &["erl", "-setcookie", "@"],
        &["gitlab-runner", "register", "-r", "@"],
        &["slappasswd", "-s", "@"],
        &["kubectl", "create", "--from-literal", "a=@"],
        &["composer", "config", "http-basic.x.example.com", "a", "@"],
        &[
            "rclone",
            "config",
            "create",
            "r",
            "s3",
            "secret_access_key",
            "@",
        ],
        &["bundle", "config", "gems.example.com", "bob:@"],
        &["unrar", "x", "-p@", "a.rar"],
    ] {
        let (is_gone, safe) = command(list);
        assert!(is_gone, "{list:?}: {safe}");
        assert!(safe.contains(list[0]), "{safe}");
    }
}

/// The words of a command in one line. Nothing if a shell would do more than split it.
fn split(text: &str) -> Option<Vec<String>> {
    if text.contains(['\n', '|', '<', '>', ';', '$', '\\', '{', '[', '`']) || !text.contains(' ') {
        return None;
    }
    let mut words = vec![String::new()];
    let mut quote = None;
    for c in text.chars() {
        match (c, quote) {
            (c, Some(open)) if c == open => quote = None,
            ('"' | '\'', None) => quote = Some(c),
            (' ', None) => words.push(String::new()),
            _ => words.last_mut()?.push(c),
        }
    }
    quote.is_none().then_some(words)
}

/// ECS has a command as a list. It must not matter which program that is.
#[test]
fn what_is_hidden_in_a_text_is_hidden_in_a_command_that_is_a_list() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut leaks = Vec::new();
    let mut count = 0;
    for text in every_secret() {
        let Some(words) = split(&filled(text)) else {
            continue;
        };
        // In code, the quotes that are gone now can matter. In Markdown, a word alone can look like a
        // name and its value. Both are about texts.
        let is_ordinary =
            |word: &String| word.contains(SECRET) || hider.text(word).as_str() == word;
        let joined = hider.text(&words.join(" ")).as_str().to_owned();
        if joined.contains(SECRET) || text.contains('&') || !words.iter().all(is_ordinary) {
            continue;
        }
        count += 1;
        let safe = in_command(&hider, &words);
        if safe.contains(SECRET) {
            leaks.push(format!("{words:?}\n    {safe}"));
        }
    }
    assert!(count > 250, "{count}");
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

#[test]
fn what_is_ordinary_in_a_text_is_ordinary_in_a_command_that_is_a_list() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut wrong = Vec::new();
    for text in ORDINARY.iter().chain(ORDINARY_SENTENCES) {
        let Some(words) = split(text) else {
            continue;
        };
        // One word alone can look like a secret. That is about texts and not about lists.
        if words.iter().any(|word| hider.text(word).as_str() != word) {
            continue;
        }
        let safe = in_command(&hider, &words);
        if safe.contains("[hidden]") {
            wrong.push(format!("{words:?}\n    {safe}"));
        }
    }
    for list in [
        &["sh", "-c", "echo the password; run --port 80", "app1"][..],
        &["sh", "-c", "set -e\necho token\nrun --port 80", "app1"],
        &["app", "--key", "id"],
        &["app", "--key", "/etc/tls/a.key", "--cert", "/etc/tls/a.crt"],
        &["app", "--license", "accept"],
        &["app", "--jwt", "enabled"],
        &["airflow", "variables", "set", "region", "eu-west-1"],
        &["gitlab-runner", "run", "--config", "/etc/a1.toml"],
        &["kubectl", "get", "secret", "app1"],
        &["node", "server.js", "--port", "8080"],
        &[
            "java",
            "-jar",
            "app-1.2.3.jar",
            "--spring.profiles.active=prod2",
        ],
    ] {
        let words: Vec<String> = list.iter().map(|word| (*word).to_owned()).collect();
        let safe = in_command(&hider, &words);
        let same = json!({ "command": words }).to_string();
        if safe != same {
            wrong.push(format!("{words:?}\n    {safe}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn in_command(hider: &Hider, words: &[String]) -> String {
    let Value::Object(config) = json!({ "command": words }) else {
        unreachable!()
    };
    hider.config(&resource(config)).to_string()
}

/// Only the secret goes. What stands around it stays, also if there are several.
#[test]
fn the_rest_of_a_command_that_is_a_list_stays() {
    for (command, wanted) in [
        (
            json!(["app", "--key", SECRET, "--port", "80"]),
            json!(["app", "--key", "[hidden]", "--port", "80"]),
        ),
        (
            json!(["app", "--license", SECRET, "--jwt", SECRET, "-v", "run"]),
            json!([
                "app",
                "--license",
                "[hidden]",
                "--jwt",
                "[hidden]",
                "-v",
                "run"
            ]),
        ),
        (
            json!([
                "kubectl",
                "create",
                "--from-literal",
                "a=Zq7mRk2Lp9Xw",
                "-n",
                "x"
            ]),
            json!([
                "kubectl",
                "create",
                "--from-literal",
                "a=[hidden]",
                "-n",
                "x"
            ]),
        ),
        (
            json!(["redis-cli", "auth", "app", SECRET, "--key", SECRET, "ping"]),
            json!([
                "redis-cli",
                "auth",
                "[hidden]",
                "[hidden]",
                "--key",
                "[hidden]",
                "ping"
            ]),
        ),
    ] {
        assert_eq!(
            config(json!({"command": command})),
            json!({"command": wanted})
        );
    }
    // A script keeps all but its secret.
    assert_eq!(
        config(
            json!({"command": ["sh", "-c", "export TOKEN=Zq7mRk2Lp9Xw; run --port 80", "app1"]})
        ),
        json!({"command": ["sh", "-c", "export TOKEN=[hidden]; run --port 80", "app1"]})
    );
    // A list in the text of a Dockerfile, which has no name.
    let hider = Hider::new(Vec::new()).unwrap();
    let text = r#"CMD ["app","--key","Zq7mRk2Lp9Xw","-v"]"#;
    assert_eq!(
        hider.text(text).as_str(),
        r#"CMD ["app","--key","[hidden]","-v"]"#
    );
    // Names in a list are no command.
    for list in [
        json!(["DB_PASSWORD", "user1"]),
        json!(["token", "v1beta2x"]),
    ] {
        assert_eq!(config(json!({"names": list})), json!({"names": list}));
    }
}

/// One item is one argument, however it looks inside.
#[test]
fn a_secret_with_spaces_or_signs_is_hidden_in_a_command_that_is_a_list() {
    let phrase = "correct horse battery staple tiger";
    let lines = "Zq7mRk2Lp9Xw\nZq7mRk2Lp9Xw\nZq7mRk2Lp9Xw\nZq7mRk2Lp9Xw\nZq7mRk2Lp9Xw";
    let mut leaks = Vec::new();
    for (list, parts) in [
        (
            json!([
                "aws",
                "ssm",
                "put-parameter",
                "--name=/x",
                "--type=SecureString",
                format!("--value={phrase}")
            ]),
            &["horse", "tiger"][..],
        ),
        (
            json!([
                "aws",
                "ssm",
                "put-parameter",
                "--name=/x",
                "--type=SecureString",
                format!("--value={lines}")
            ]),
            &["Zq7m"],
        ),
        (
            json!(["7z", "a", format!("-p{phrase}"), "b.7z"]),
            &["horse", "tiger"],
        ),
        (
            json!([
                "etcdctl",
                "put",
                "/app/password",
                "a1b2 c3d4 e5f6 g7h8 i9j0"
            ]),
            &["a1b2", "i9j0"],
        ),
        (
            json!(["lftp", "-u", "bob,Zq7m;Rk2L:p9Xw", "sftp://h"]),
            &["Zq7m", "p9Xw"],
        ),
        (
            json!(["smbclient", "-U", "bob%Zq7m;Rk2L:p9Xw", "//h/s"]),
            &["Zq7m", "p9Xw"],
        ),
        (
            json!(["mysqladmin", "password", "\\\\Zq7mRk2Lp9Xw"]),
            &["Zq7m"],
        ),
        (
            json!(["mysqladmin", "password", " $Zq7mRk2Lp9Xw"]),
            &["Zq7m"],
        ),
        (
            json!(["net", "use", "\\\\h\\s", "Zq7mRk2Lp9Xw", "/user:a"]),
            &["Zq7m"],
        ),
        (
            json!(["net", "use", "Z:", "\\\\h\\s", "Zq7mRk2Lp9Xw", "/user:a"]),
            &["Zq7m"],
        ),
    ] {
        let safe = config(json!({ "command": list })).to_string();
        if parts.iter().any(|part| safe.contains(part)) {
            leaks.push(safe);
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// One item is one argument, so all of it behind the name belongs to the password.
#[test]
fn a_name_and_a_password_in_one_argument_can_have_a_space() {
    for (program, start) in [
        ("curl", "--user=ann:"),
        ("curl", "--proxy-user=ann:"),
        ("curl", "-uann:"),
        ("curl", "-suann:"),
        ("curl", "-u=ann:"),
        ("curl", "-Uann:"),
        ("http", "-aann:"),
        ("/usr/bin/xh", "-aann:"),
    ] {
        for password in ["my pass", "my 'pass", "my\"pa ss", ":my pa:ss", "pa ss --x"] {
            let clean = config(json!({"Command": [program, format!("{start}{password}"), "x"]}));
            let wanted = format!("{start}[hidden]");
            assert_eq!(clean, json!({"Command": [program, wanted, "x"]}));
        }
    }
    for (program, option, name) in [
        ("curl", "-u", "ann:"),
        ("curl", "-su", "ann:"),
        ("curl", "--user", "ann:"),
        ("curl", "--proxy-user", "ann:"),
        ("curl", "-U", "ann:"),
        ("app", "--basic-auth", "ann:"),
        ("http", "-a", "ann:"),
        ("https", "--auth", "ann:"),
        ("lftp", "-u", "ann,"),
        ("smbclient", "-U", "ann%"),
        ("smbclient", "--user", "ann%"),
    ] {
        for command in [
            json!([program, option, format!("{name}my pa'ss"), "x"]),
            json!([program, format!("{option}={name}my pa'ss"), "x"]),
        ] {
            let clean = config(json!({"Command": command})).to_string();
            assert!(!clean.contains("my") && !clean.contains("ss"), "{clean}");
        }
    }
    // Without a password there is nothing to hide.
    for command in [
        json!(["curl", "--user=ann", "x"]),
        json!(["curl", "-uann", "x"]),
        json!(["wget", "--user=ann", "x"]),
        json!(["server", "http", "-addr=0.0.0.0:80"]),
        json!(["http", "-address", "x"]),
    ] {
        assert_eq!(config(json!({"Command": command}))["Command"], command);
    }
}
