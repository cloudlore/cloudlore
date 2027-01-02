//! Secrets in a text of any kind, and ordinary text that has to stay.

use cloudlore_core::Hider;
use serde_json::json;

use crate::examples::{
    NOT_ORDINARY, NOT_ORDINARY_THRICE, ORDINARY, ORDINARY_SENTENCES, ORDINARY_THRICE,
    ORDINARY_TWICE, every_secret,
};
use crate::tokens::tokens;
use crate::{SECRET, filled};

/// Without a secret in it, a list of small words looks like a name.
#[test]
fn words_are_only_a_name_behind_a_name_in_small_letters() {
    let hider = Hider::new(Vec::new()).unwrap();
    for text in [
        "SSH_KEY=correct-horse-battery-staple",
        "DEPLOY_SSH_KEY: correct-horse-battery-staple",
        "export SSH_KEY='correct-horse-battery-staple'",
    ] {
        let clean = hider.text(text);
        assert!(!clean.as_str().contains("horse"), "{}", clean.as_str());
    }
}

#[test]
fn marks_of_markdown_are_not_the_secret() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        ("**Admin password:** x", "**Admin password:** [hidden]"),
        ("**Password:** x", "**Password:** [hidden]"),
        ("**DB token:** x", "**DB token:** [hidden]"),
        ("*password:* x", "*password:* [hidden]"),
        ("__password__: x", "__password__: [hidden]"),
        ("__DB token:__ x", "__DB token:__ [hidden]"),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}

#[test]
fn finds_secrets_however_they_are_written() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut leaks = Vec::new();
    for text in every_secret() {
        let mut text = filled(text);
        assert!(text.contains(SECRET), "{text}");
        // As it is, and inside JSON inside JSON.
        for _ in 0..4 {
            let clean = hider.text(&text);
            if clean.as_str().contains(SECRET) {
                leaks.push(format!("{text}\n    {}", clean.as_str()));
                break;
            }
            text = json!({"a": text, "b": 1}).to_string();
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// `diff` hides the copy before once more, so a second time must change nothing.
#[test]
fn hiding_twice_is_the_same_as_hiding_once() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut wrong = Vec::new();
    let tokens = tokens();
    let examples = every_secret();
    let examples = examples.map(filled);
    let ordinary = ORDINARY
        .iter()
        .chain(ORDINARY_SENTENCES)
        .chain(ORDINARY_THRICE)
        .map(|text| (*text).to_owned());
    let mixed = tokens.iter().map(|token| format!("a {token}, b {token}"));
    let texts: Vec<String> = examples.chain(ordinary).chain(mixed).collect();
    let scripts = texts
        .iter()
        .map(|t| format!("echo start\n{t}\necho a | sudo -S x"));
    // A bracket can stand right behind a secret.
    let inside = texts.iter().map(|t| format!("(x {t})\n[{t}],\ny"));
    for mut text in texts.iter().cloned().chain(scripts).chain(inside) {
        for _ in 0..3 {
            let once = hider.text(&text);
            let twice = hider.text(once.as_str());
            if once != twice {
                wrong.push(format!(
                    "{text}\n    {}\n    {}",
                    once.as_str(),
                    twice.as_str()
                ));
                break;
            }
            text = json!({"a": text, "b": 1}).to_string();
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn only_the_line_that_sends_a_password_is_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    let text = "echo start\nexport QUEUE=jobs\napt-get update\necho a b | sudo -S apt upgrade";
    let wanted = text.replace("a b |", "[hidden] |");
    assert_eq!(hider.text(text).as_str(), wanted);
    let text = "echo hi\nDB_PASSWORD=x\necho a | sudo -S x";
    let wanted = "echo hi\nDB_PASSWORD=[hidden]\necho [hidden] | sudo -S x";
    assert_eq!(hider.text(text).as_str(), wanted);
    let clean = hider.text("echo ok | tee /x\ndocker login --password-stdin < /run/file");
    assert!(clean.as_str().starts_with("echo ok | tee /x\ndocker login"));
}

#[test]
fn leaves_ordinary_text_alone() {
    let hider = Hider::new(Vec::new()).unwrap();
    let hidden: Vec<String> = ORDINARY
        .iter()
        .chain(ORDINARY_THRICE)
        .map(|text| (text, hider.text(text)))
        .filter(|(text, clean)| clean.as_str() != **text)
        .map(|(text, clean)| format!("{text}\n    {}", clean.as_str()))
        .collect();
    assert!(hidden.is_empty(), "{}", hidden.join("\n"));
}

/// The rules name these one by one, so a test has to do the same.
#[test]
fn every_name_and_program_that_the_rules_list_counts() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut texts = Vec::new();
    // Another rule knows every name that ends in `_key`, but not these.
    for name in [
        "auth", "session", "crypto", "cipher", "hmac", "master", "shared",
    ] {
        for text in [
            format!("{name}key=hunterhunter"),
            format!("{name} key: hunterhunter"),
        ] {
            let clean = hider.text(&text);
            assert!(!clean.as_str().contains("hunter"), "{}", clean.as_str());
        }
    }
    for name in [
        "mqtt", "amqp", "imap", "proxy", "vpn", "wifi", "sftp", "oracle", "ssh", "ldap", "rabbitmq",
    ] {
        texts.push(format!("{name}pass={SECRET}"));
        texts.push(format!("{}PASS: {SECRET}", name.to_uppercase()));
    }
    for program in ["sqlcmd", "bcp", "osql", "isql", "tsql"] {
        texts.push(format!("{program} -S db -U sa -P {SECRET}"));
    }
    for program in [
        "mongo",
        "mongosh",
        "mongodump",
        "mongorestore",
        "mongoexport",
        "mongoimport",
        "mongostat",
        "mongotop",
        "mongofiles",
    ] {
        texts.push(format!("{program} --host db -u app -p {SECRET}"));
    }
    for program in ["smbclient", "rpcclient"] {
        texts.push(format!("{program} -U app%{SECRET} //server/share"));
    }
    for text in &texts {
        let clean = hider.text(text);
        assert!(
            !clean.as_str().contains(SECRET),
            "{text}: {}",
            clean.as_str()
        );
    }
    // The same without a secret.
    for text in [
        "auth_key_file=/etc/app/id",
        "vpnpassthrough=true",
        "osql -S db -E -Q 'SELECT 1'",
        "tsql -H db -p 1433 -U app",
        "mongorestore --port 27017 dump/",
        "mongostat --host db 5",
        "rpcclient -U app -N server",
    ] {
        assert_eq!(hider.text(text).as_str(), text);
    }
}

#[test]
fn settings_about_secrets_are_shown_and_secrets_are_not() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut wrong = Vec::new();
    for text in ORDINARY_TWICE.iter().chain(ORDINARY_SENTENCES) {
        let clean = hider.text(text);
        if clean.as_str() != *text {
            wrong.push(format!("{text}\n    {}", clean.as_str()));
        }
    }
    for text in NOT_ORDINARY.iter().chain(NOT_ORDINARY_THRICE) {
        let clean = hider.text(&filled(text));
        if clean.as_str().contains(SECRET) {
            wrong.push(format!("{text}\n    {}", clean.as_str()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Of a sentence behind such a label, only the first word goes.
#[test]
fn a_sentence_behind_a_label_is_not_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        (
            "Credentials: see the page about access on the wiki",
            "Credentials: [hidden] the page about access on the wiki",
        ),
        (
            "credentials: see https://wiki.example.com/page2024/a1b2c3d4 or /opt/app2024/creds",
            "credentials: [hidden] https://wiki.example.com/page2024/a1b2c3d4 or /opt/app2024/creds",
        ),
        (
            "creds: admin / Zq7mRk2Lp9Xw, for all\nnext line",
            "creds: [hidden]\nnext line",
        ),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}

/// Passwords that look like the name of a server, a variable or a path.
#[test]
fn a_password_that_looks_like_a_name_is_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, secret) in [
        ("Datadog key: @", "summer-12345"),
        ("creds: admin / @", "tiger-90210"),
        ("postgres://u:@", "horse-12345"),
        ("unseal key: @", "hunter-1.2.3"),
        ("The recovery key: @", "summer-12345"),
        ("password is @", "summer-12345"),
        ("Datadog key: @", "summer-26.04"),
        ("docker login --password-stdin @ example.com", "hunter2"),
        ("[\"app\",\"--password-stdin\",\"@\"]", "hunter2"),
        ("db_password @", "hunter2"),
        ("password1 @", "hunter2"),
        ("passwords @", "hunter2"),
        ("contrase\u{f1}a @", "hunter2"),
        ("api key @", "abc123def"),
        ("echo '@' | sudo -S ls", "$uperSecret1"),
        ("echo '@' | docker login --password-stdin", "$uperSecret1"),
        ("sed -i 's|__PASSWORD__|@|g' x", "/hunterhunter"),
    ] {
        let clean = hider.text(&text.replace('@', secret));
        assert!(!clean.as_str().contains(secret), "{}", clean.as_str());
    }
    let variable = "echo \"$PW\" | sudo -S ls";
    assert_eq!(hider.text(variable).as_str(), variable);
}

/// Everything in the text belongs to the secret, and nothing behind it.
#[test]
fn a_text_of_several_lines_ends_where_it_should() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        (
            "auth_token = <<-json\n  { \"a\": \"x\" }\n  json\n\nx {\n  data = <<-EOF\n    ls\n  EOF\n}",
            "\n  json\n\nx {\n  data = <<-EOF\n    ls\n  EOF\n}",
        ),
        (
            "- name: A_TOKEN\n  value: >-\n    x\n    y: z\n  secure: true\n- name: HOST\n  value: b\n",
            "\n  secure: true\n- name: HOST\n  value: b\n",
        ),
        (
            "echo Logging in to ECR... && echo abc | docker login -u AWS --password-stdin $URI",
            "echo Logging in to ECR... && echo [hidden] | docker login -u AWS --password-stdin $URI",
        ),
        (
            "echo \"user=app\" > /etc/a.conf; echo \"abc\" | passwd --stdin app",
            "echo \"user=app\" > /etc/a.conf; echo [hidden] | passwd --stdin app",
        ),
    ] {
        let clean = hider.text(text);
        assert!(clean.as_str().contains(wanted), "{}", clean.as_str());
        assert_ne!(clean.as_str(), text);
        assert_eq!(hider.text(clean.as_str()).as_str(), clean.as_str());
    }
}

/// Behind `token` and `secret`, a name is more likely. So the value has to look like a program made it.
#[test]
fn codes_behind_a_token_or_a_secret_are_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (label, value) in [
        ("Slack token", "3f9a1c7be2d84f6a9b0c1d2e3f4a5b6c"),
        ("client secret", "3F9A1C7BE2D84F6A9B0C1D2E3F4A5B6C"),
        ("encryption key", "Zq7mRk+/Lp9XwTb5Q=="),
        ("secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ] {
        let clean = hider.text(&format!("{label} {value} for the app"));
        assert_eq!(clean.as_str(), format!("{label} [hidden] for the app"));
    }
    for text in [
        "the secret prod/MyApp/Database1 is in Secrets Manager",
        "KMS encryption key 1234abcd-12ab-34cd-56ef-1234567890ab",
        "secret store3 and token v1beta1",
        "the token endpoint/v2/Login",
    ] {
        assert_eq!(hider.text(text).as_str(), text);
    }
}

/// Behind a value in a sentence, a bracket, a comma or one more name still ends it.
#[test]
fn what_follows_a_value_stays() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        ("(password is @)", "(password is [hidden])"),
        (
            "(password is @), port 80",
            "(password is [hidden]), port 80",
        ),
        ("password is @<br>next", "password is [hidden]<br>next"),
        ("password is **@** now", "password is **[hidden]** now"),
        ("password is “@” now", "password is “[hidden]” now"),
        ("jwt: @;port=80", "jwt: [hidden];port=80"),
        ("password is ab1cde=@ now", "password is [hidden] now"),
        (
            "password is @=,token=cd,@",
            "password is [hidden],token=[hidden]",
        ),
        ("DB password（@）is old", "DB password（[hidden]）is old"),
        ("token（@）abc", "token（[hidden]）abc"),
        ("the password is a1b2*c3", "the password is [hidden]"),
        ("password is a1b2=c3", "password is [hidden]"),
        (
            "TOKEN_URL=https://x.example.com/auth/realms/myRealm/token",
            "TOKEN_URL=https://x.example.com/auth/realms/myRealm/token",
        ),
        (
            "stringData:\n  foo: @\n  bar: ${BAR}\ntype: Opaque",
            "stringData:\n  foo: [hidden]\n  bar: ${BAR}\ntype: Opaque",
        ),
        (
            "TOKEN_URL=https://x.example.com/oauth2/v1/token",
            "TOKEN_URL=https://x.example.com/oauth2/v1/token",
        ),
    ] {
        assert_eq!(hider.text(&filled(text)).as_str(), wanted);
    }
}

/// Anyone can write a tag, so no text may stop the program. A pattern can end in front of any of these.
#[test]
fn signs_that_are_not_ascii_are_no_problem_anywhere() {
    let hider = Hider::new(Vec::new()).unwrap();
    for text in every_secret() {
        for sign in ["）", "é", "”", "，", "\u{a0}", "𝄞"] {
            let text = filled(text);
            for text in [
                text.replace(SECRET, &format!("{SECRET}{sign}a")),
                text.replace(SECRET, &format!("{sign}{SECRET}")),
                text.replace(' ', sign),
            ] {
                let _ = hider.text(&text);
            }
        }
    }
}
