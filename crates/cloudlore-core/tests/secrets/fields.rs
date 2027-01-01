//! Fields and tags whose name decides whether the value is hidden.

use cloudlore_core::Hider;
use serde_json::json;

use crate::{SECRET, config};

#[test]
fn conditions_of_aws_that_only_sound_secret_are_shown() {
    let policy = json!({"Policy": {"Statement": [{"Effect": "Deny", "Condition": {
        "StringNotEquals": {"autoscaling:MetadataHttpTokens": "required"},
        "Null": {"ec2:MetadataHttpTokens": "required"},
        "StringEquals": {"iam:RegisterSecurityKey": "Activate"},
    }}]}});
    assert_eq!(config(policy.clone()), policy);
}

#[test]
fn a_tag_about_a_secret_is_shown_if_its_value_is_none() {
    let hidden = "[hidden]";
    for (name, value, is_shown) in [
        ("auth-type", "iam", true),
        ("AuthType", "iam", true),
        ("secret-rotation", "enabled", true),
        ("password-policy", "strong", true),
        ("SecretName", "prod/db", true),
        (
            "SecretArn",
            "arn:aws:secretsmanager:us-east-1:1:secret:x",
            true,
        ),
        ("token-rotation-days", "30", true),
        ("project-key", "OPS", true),
        ("jira-key", "OPS-12", true),
        ("ssh-key-name", "prod", true),
        ("tokenizer", "fast", true),
        ("secretary", "Ann", true),
        ("auth-type", SECRET, false),
        ("SecretName", SECRET, false),
        ("project-key", SECRET, false),
        ("project-key", "hunter", false),
        ("tokenizer-api-key", "hunter", false),
        ("auth", "hunter", false),
    ] {
        let wanted = if is_shown { value } else { hidden };
        assert_eq!(
            config(json!({"Get": {"Tags": [{"Key": name, "Value": value}]}})),
            json!({"Get": {"Tags": [{"Key": name, "Value": wanted}]}})
        );
        assert_eq!(
            config(json!({"Get": {"Tags": {name: value}}})),
            json!({"Get": {"Tags": {name: wanted}}})
        );
    }
}

/// An image can have a capital letter in its version. Otherwise, its link to the repository is lost.
#[test]
fn the_version_of_an_image_can_have_capital_letters() {
    for image in [
        "auth-token:PR-12",
        "secret:Release_1",
        "password:Latest",
        "auth-token:v1.2-RC3",
    ] {
        let one = json!({"Get": {"image": image}});
        assert_eq!(config(one.clone()), one);
    }
    let one = config(json!({"Get": {"image": format!("password:{SECRET}")}}));
    assert_eq!(one, json!({"Get": {"image": "password:[hidden]"}}));
}

#[test]
fn names_count_in_what_users_write_but_not_in_what_aws_writes() {
    let hidden = "[hidden]";
    assert_eq!(
        config(json!({"Get": {
            "HttpTokens": "required",
            "SecretList": [{"Name": "prod/db"}],
            "EventPattern": {"detail": {
                "password": [SECRET, {"prefix": SECRET}, {"exists": true}],
                "api-key": SECRET,
                "state": ["on"],
            }},
            "Settings": [{"Name": "DB_PASSWORD", "Value": SECRET}, {"Name": "size", "Value": "2"}],
            // Only a condition in a policy has names by the user.
            "Rule": {"Effect": "Allow", "Metadata": {"HttpTokens": "a"}},
            "Policy": {"Statement": [{"Effect": "Allow", "Condition": {"StringEquals": {
                "aws:RequestTag/api_token": SECRET, "aws:RequestTag/team": "a",
            }}}]},
        }})),
        json!({"Get": {
            "HttpTokens": "required",
            "SecretList": [{"Name": "prod/db"}],
            "EventPattern": {"detail": {
                "password": [hidden, {"prefix": hidden}, {"exists": true}],
                "api-key": hidden,
                "state": ["on"],
            }},
            "Settings": [{"Name": "DB_PASSWORD", "Value": hidden}, {"Name": "size", "Value": "2"}],
            "Rule": {"Effect": "Allow", "Metadata": {"HttpTokens": "a"}},
            "Policy": {"Statement": [{"Effect": "Allow", "Condition": {"StringEquals": {
                "aws:RequestTag/api_token": hidden, "aws:RequestTag/team": "a",
            }}}]},
        }})
    );
}

/// AWS passes these on as the user wrote them, with names that the user chose.
#[test]
fn names_count_in_every_field_that_users_fill() {
    for field in [
        "driverOpts",
        "EventPattern",
        "FilterPolicy",
        "options",
        "requestParameters",
        "responseParameters",
    ] {
        let name = "integration.request.header.api-key";
        assert_eq!(
            config(json!({"Get": {field: {name: SECRET, "size": "2"}}})),
            json!({"Get": {field: {name: "[hidden]", "size": "2"}}})
        );
    }
}

/// A service to sign in with decides which settings it has. AWS can add one at any time.
#[test]
fn names_count_in_the_settings_of_a_service_to_sign_in_with() {
    let kept = json!({
        "client_id": "shop-web",
        "authorize_scopes": "openid email",
        "oidc_issuer": "https://login.example.com",
        "IDPSignout": "true",
    });
    let mut details = kept.clone();
    let mut expected = kept;
    // The last one is only an address. Its name sounds like a secret, and hiding it does no harm.
    for name in ["client_secret_2", "Client_Secret", "api_key", "token_url"] {
        details[name] = SECRET.into();
        expected[name] = "[hidden]".into();
    }
    assert_eq!(
        config(json!({"Get": {"ProviderDetails": details}})),
        json!({"Get": {"ProviderDetails": expected}})
    );
}

/// Names that count as secret in a text if the value looks like one.
const NAMES: &[&str] = &[
    "jwt",
    "JWT",
    "bearer",
    "clave",
    "parola",
    "Authorization",
    "Proxy-Authorization",
    "Cookie",
    "Set-Cookie",
    "x-origin-verify",
    "X-Shop-Verify",
    "key",
    "keys",
    "license",
    "licence",
    "serial",
    "seed",
    "mnemonic",
    "code",
    "wifi",
    "FILE_KEY",
    "KMS_KEY",
    "CACHE_KEY",
    "S3_KEY",
    "ROUTING_KEY",
    "creds",
    "credentials",
    "pin",
    "psk",
    "pat-token",
    "requirepass",
    "masterauth",
    "password",
    "Datadog key",
    "signing key",
];

/// There is one list of names, so a name that counts in a text counts everywhere.
#[test]
fn a_name_that_counts_in_a_text_counts_everywhere() {
    let hider = Hider::new(Vec::new()).unwrap();
    let code = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
    let login = format!("bob:{SECRET}");
    let names = NAMES.iter().map(|name| (*name, SECRET));
    let long = [
        "routing_key",
        "routingKey",
        "PagerDutyRoutingKey",
        "event_key",
    ];
    let names = names.chain(long.map(|name| (name, code)));
    let names = names.chain(["BasicAuth", "basic_auth"].map(|name| (name, login.as_str())));
    let mut shown = Vec::new();
    for (name, value) in names {
        let secret = value.trim_start_matches("bob:");
        let text = hider.text(&format!("{name}: {value}"));
        assert!(!text.as_str().contains(secret), "{}", text.as_str());
        let option = format!("--{}", name.replace(' ', "-"));
        for json in [
            json!({name: value}),
            json!({"a": {name: value}}),
            json!({"a": {name: [value, "b"]}}),
            json!([{"name": name, "value": value}]),
            json!([[name, value], ["a", "b"]]),
        ] {
            let text = json.to_string();
            if hider.text(&text).as_str().contains(secret) {
                shown.push(format!("as a text: {text}"));
            }
        }
        for json in [
            json!({"Tags": {name: value}}),
            json!({"Tags": [{"Key": name, "Value": value}]}),
            json!({"Environment": [{"name": name, "value": value}]}),
            json!({"Parameters": [{"ParameterKey": name, "ParameterValue": value}]}),
            json!({"options": {name: value}}),
            json!({"Command": ["app", format!("{option}={value}")]}),
            json!({"Command": ["app", format!("{name}: {value}")]}),
            json!({"Command": ["app", option, value]}),
        ] {
            if config(json.clone()).to_string().contains(secret) {
                shown.push(json.to_string());
            }
        }
        let yaml = format!("- name: {name}\n  value: {value}\n- name: a\n  value: b");
        if hider.text(&yaml).as_str().contains(secret) {
            shown.push(yaml);
        }
    }
    assert!(shown.is_empty(), "{}", shown.join("\n"));
}

/// The same names with something that is no secret.
#[test]
fn an_ordinary_value_behind_such_a_name_is_shown() {
    for (name, value) in [
        ("jwt", "true"),
        ("code", "E1001"),
        ("license", "Apache-2.0"),
        ("key", "uploads/a1.png"),
        ("key", "myOwnName2"),
        ("serial", "2024123101"),
        ("routing_key", "orders.v1.created"),
        ("KMS_KEY", "1234abcd-12ab-34cd-56ef-1234567890ab"),
        ("encryption_key", "alias/main"),
        ("encryption-key", "arn:aws:kms:us-east-1:0:key/1"),
        ("secret_name", "prod/db"),
        ("token_ttl", "3600"),
        ("max_tokens", "4096"),
        ("password_policy", "strong"),
        ("token_type", "refresh"),
    ] {
        let hider = Hider::new(Vec::new()).unwrap();
        for json in [
            json!({name: value}),
            json!([{"name": name, "value": value}]),
            json!([[name, value], ["a", "b"]]),
            json!({"a": {name: [value]}}),
        ] {
            let text = json.to_string();
            assert_eq!(hider.text(&text).as_str(), text);
        }
        for json in [
            json!({"Tags": {name: value}}),
            json!({"Tags": [{"Key": name, "Value": value}]}),
            json!({"G": {"Environment": [{"name": name, "value": value}]}}),
        ] {
            assert_eq!(config(json.clone()), json);
        }
    }
}

/// One argument is one value, also if a text would only lose its first word.
#[test]
fn an_argument_with_such_a_name_is_hidden_as_a_whole() {
    for argument in [
        "Cookie=a b @",
        "--cookie=a b @",
        "jwt=@ b @",
        "Authorization: a b @",
    ] {
        let argument = argument.replace('@', SECRET);
        let clean = config(json!({"Command": ["app", argument]})).to_string();
        assert!(!clean.contains(SECRET), "{clean}");
    }
}

/// As `kubectl get secret -o json` prints it. In YAML, the same is hidden.
#[test]
fn a_secret_of_kubernetes_in_json_shows_only_its_names() {
    let hider = Hider::new(Vec::new()).unwrap();
    for field in ["data", "stringData"] {
        let list = |kind: &str, value: &str| {
            let one = json!({"kind": kind, "metadata": {"name": "db"}, field: {"a": value}});
            json!({"kind": "List", "items": [one]}).to_string()
        };
        let clean = hider.text(&list("Secret", SECRET));
        assert_eq!(clean.as_str(), list("Secret", "[hidden]"));
        let other = list("ConfigMap", SECRET);
        assert_eq!(hider.text(&other).as_str(), other);
    }
}
