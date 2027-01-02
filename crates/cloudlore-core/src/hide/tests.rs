//! Tests of the hider as a whole. More are in `tests/secrets.rs`.

use std::path::Path;

use serde_json::json;

use super::*;
use crate::FoundLink;

/// An access key ID that nobody has. In one piece, tools that look for leaked keys would find it
/// in this file.
fn key(number: &str) -> String {
    format!("{}CANARY{number}A7Q2M9XK", "AKIA")
}

fn hider(paths: &[&str]) -> Hider {
    let fields = paths
        .iter()
        .map(|path| SensitiveField {
            service: "sqs".into(),
            kind: "queue".into(),
            path: (*path).into(),
            keep_host: false,
        })
        .collect();
    Hider::new(fields).unwrap()
}

/// Each name is harmless alone, and hiding them together takes a mark from the second and the fourth.
#[test]
fn hiding_never_moves_a_name_out_of_its_mark() {
    let hider = hider(&[]);
    let said = "a. Nothing is missing";
    let text = format!("not read: `mysql -p`, `{said}`, Cookie:, `b '` and 2 more");
    let safe = hider.sentence(&text);
    assert_eq!(safe.as_str().matches('`').count(), 2, "{safe:?}");
    assert!(safe.as_str().starts_with('`') && safe.as_str().ends_with('`'));
    assert!(safe.as_str().contains(said) && safe.as_str().contains(HIDDEN));
    // Without that, it stays as it is, also if something is hidden.
    let text = "not read: `password=hunter2x9 a` of `a b`";
    let expected = "not read: `password=[hidden] a` of `a b`";
    assert_eq!(hider.sentence(text).as_str(), expected);
}

fn raw(config: Value, tags_path: Option<&str>) -> RawResource {
    let Value::Object(config) = config else {
        panic!("config is an object")
    };
    RawResource {
        account: "000000000000".into(),
        region: "us-east-1".into(),
        service: "sqs".into(),
        kind: "queue".into(),
        name: "jobs".into(),
        arn: None,
        unique_id: None,
        config,
        tags_path: tags_path.map(Into::into),
        links: Vec::new(),
        summary: Vec::new(),
    }
}

fn hide(hider: &Hider, raw: RawResource) -> SafeResource {
    hider.resources(vec![raw]).remove(0)
}

#[test]
fn hiding_never_breaks_a_link_between_collected_resources() {
    let name = "sk-payments-dead-letters";
    let mut target = raw(json!({}), None);
    target.arn = Some(format!("arn:aws:sqs:us-east-1:000000000000:{name}"));
    let mut source = raw(json!({}), None);
    source.links.push(FoundLink {
        kind: "sends_failures_to".into(),
        to_ref: target.id(),
        source_field: "x".into(),
        detail: String::new(),
        by_wildcard: false,
    });
    let safe = hider(&[]).resources(vec![source, target]);
    assert_eq!(safe[0].links()[0].to_ref, safe[1].id());
}

#[test]
fn hides_listed_fields_whatever_they_contain() {
    let safe = hide(
        &hider(&["Get.Env.*"]),
        raw(
            json!({"Get": {"Env": {"A": "plain", "B": ["x"]}, "Size": 3}}),
            None,
        ),
    );
    assert_eq!(
        Value::Object(safe.config().clone()),
        json!({"Get": {"Env": {"A": HIDDEN, "B": [HIDDEN]}, "Size": 3}})
    );
}

#[test]
fn a_rule_only_counts_for_its_own_service_and_type() {
    for (service, kind) in [("sqs", "other"), ("other", "queue")] {
        let mut hider = hider(&["Get.Size"]);
        hider.fields[0].service = service.into();
        hider.fields[0].kind = kind.into();
        let safe = hide(&hider, raw(json!({"Get": {"Size": "big"}}), None));
        assert_eq!(safe.config()["Get"]["Size"], "big");
    }
}

#[test]
fn hides_secrets_in_text_names_and_links() {
    let mut resource = raw(
        json!({"Get": {"note": format!("key {} here", key("08")), key("09"): "v"}}),
        None,
    );
    resource.links.push(FoundLink {
        kind: "mentions".into(),
        to_ref: format!("arn:aws:s3:::{}", key("10")),
        source_field: format!("Get.{}", key("11")),
        detail: format!("s3:* {}", key("14")),
        by_wildcard: false,
    });
    let safe = hide(&hider(&[]), resource);
    assert!(!format!("{safe:?}").contains("CANARY"));
    assert_eq!(safe.config()["Get"]["note"], "key [hidden] here");
}

#[test]
fn the_summary_is_short_and_made_after_hiding() {
    let config = json!({"Get": {
        "Env": {"A": "hunter2"},
        "Note": format!("key {}", key("13")),
        "Long": "x".repeat(200),
        "Ports": [1, 2, 3, 4, 5, 6, 7],
        "On": true, "Empty": "", "None": null, "NoItems": [],
    }});
    let mut resource = raw(config, None);
    resource.summary = [
        "Env.*", "Note", "Long", "Ports", "On", "Empty", "None", "NoItems", "Missing",
    ]
    .map(|field| format!("Get.{field}"))
    .into();
    let safe = hide(&hider(&["Get.Env.*"]), resource);
    let long = format!("{}...", "x".repeat(80));
    let shown: Vec<(&str, &str)> = safe
        .summary()
        .iter()
        .map(|(label, value)| (label.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        shown,
        [
            ("Env", HIDDEN),
            ("Note", "key [hidden]"),
            ("Long", long.as_str()),
            ("Ports", "1, 2, 3, 4, 5, 2 more"),
            ("On", "true"),
        ]
    );
}

#[test]
fn hides_tags_named_like_a_secret() {
    let safe = hide(
        &hider(&[]),
        raw(
            json!({"Tags": {"team": "blue", "compass": "north", "author": "me"}}),
            Some("Tags"),
        ),
    );
    assert_eq!(
        *safe.tags(),
        json!({"team": "blue", "compass": "north", "author": "me"})
    );
    for name in [
        "db-password",
        "db_pwd",
        "dbPwd",
        "DB_PASS",
        "passphrase",
        "aws_access_key",
        "auth",
    ] {
        let safe = hide(
            &hider(&[]),
            raw(json!({"Tags": {name: "hunter2"}}), Some("Tags")),
        );
        assert_eq!(*safe.tags(), json!({name: HIDDEN}));
    }
}

#[test]
fn tags_in_a_list_become_a_map() {
    for (name, value) in [("Key", "Value"), ("key", "value"), ("TagKey", "TagValue")] {
        let tags = json!([
            {name: "team", value: "blue"},
            {name: "db-password", value: "hunter2"},
        ]);
        let safe = hide(
            &hider(&[]),
            raw(json!({"Get": {"Tags": tags}}), Some("Get.Tags")),
        );
        assert_eq!(*safe.tags(), json!({"team": "blue", "db-password": HIDDEN}));
        assert!(!format!("{safe:?}").contains("hunter2"));
    }
}

#[test]
fn tags_can_have_more_fields_than_a_name_and_a_value() {
    // Auto Scaling writes them like this.
    let tags = json!([
        {"Key": "db-password", "Value": "hunter2", "PropagateAtLaunch": true, "ResourceId": "g"},
        {"Key": "team", "Value": "blue", "PropagateAtLaunch": true, "ResourceId": "g"},
        // A map of tags, with names that look like the fields of one tag.
        {"Key": "a", "Value": "b", "token": "hunter3"},
    ]);
    for path in [Some("Get.Tags"), None] {
        let safe = hide(&hider(&[]), raw(json!({"Get": {"Tags": tags}}), path));
        let text = format!("{safe:?}");
        assert!(!text.contains("hunter") && text.contains("blue"), "{text}");
    }
    let safe = hide(&hider(&[]), raw(json!({"Tags": tags}), Some("Tags")));
    assert_eq!(safe.tags()["team"], "blue");
    assert_eq!(safe.tags()["db-password"], HIDDEN);
}

#[test]
fn a_tag_can_have_no_value_and_a_map_can_have_a_tag_named_key() {
    for (tags, wanted) in [
        (json!([{"Key": "team"}]), json!({"team": ""})),
        (
            json!({"key": "a", "team": "blue"}),
            json!({"key": "a", "team": "blue"}),
        ),
    ] {
        let safe = hide(&hider(&[]), raw(json!({"Tags": tags}), Some("Tags")));
        assert_eq!(*safe.tags(), wanted);
    }
}

#[test]
fn a_map_of_tags_is_never_read_as_a_name_and_a_value() {
    for tags in [
        json!({"key": "prod"}),
        json!({"Key": "prod"}),
        json!({"TagKey": "prod"}),
        json!({"Key": "a", "Value": "b"}),
        json!({"key": "a", "value": "b", "team": "blue"}),
        json!({"key": "password"}),
    ] {
        for (config, path) in [
            (json!({"Get": {"Tags": tags}}), "Get.Tags"),
            (json!({"Get": [{"Tags": tags}]}), "Get.Tags"),
            (json!({"tags": tags}), "tags"),
        ] {
            let safe = hide(&hider(&[]), raw(config, Some(path)));
            assert_eq!(*safe.tags(), tags);
        }
    }
    // XML with one tag, as from CloudFront.
    let tag = json!({"Items": {"Tag": {"Key": "a", "Value": "b"}}});
    let safe = hide(&hider(&[]), raw(tag, Some("Items.Tag")));
    assert_eq!(*safe.tags(), json!({"a": "b"}));
    // In a list, it is one tag.
    let tags = json!([{"key": "prod"}, {"key": "a", "value": "b"}]);
    let safe = hide(&hider(&[]), raw(json!({"T": tags}), Some("T")));
    assert_eq!(*safe.tags(), json!({"prod": "", "a": "b"}));
}

#[test]
fn tags_can_have_a_space_or_a_dot_in_their_name() {
    for name in [
        "API Key",
        "Access Key",
        "api.key",
        "Stripe Key",
        "stripe-key",
        "STRIPE_KEY",
        "Pre Shared Key",
        "sshpass",
        "mongoPass",
        "PSK",
    ] {
        for tags in [
            json!({name: "hunter2"}),
            json!([{"Key": name, "Value": "hunter2"}]),
        ] {
            let safe = hide(&hider(&[]), raw(json!({"Tags": tags}), Some("Tags")));
            assert_eq!(*safe.tags(), json!({name: HIDDEN}));
            assert!(!format!("{safe:?}").contains("hunter2"));
        }
    }
    for name in [
        "Key",
        "key",
        "Sort Key",
        "partition-key",
        "kms-key",
        "kms-key-id",
        "KmsKeyId",
        "s3Key",
        "cache_key",
        "public key",
        "keyboard",
        "monkey",
        "keys",
        "Name",
        "team",
    ] {
        let safe = hide(&hider(&[]), raw(json!({"Tags": {name: "x"}}), Some("Tags")));
        assert_eq!(*safe.tags(), json!({name: "x"}));
    }
    // It only says which key it is.
    let tags = json!({"encryption-key": "arn:aws:kms:us-east-1:0:key/1", "signing key": "alias/x"});
    let safe = hide(&hider(&[]), raw(json!({"Tags": tags}), Some("Tags")));
    assert_eq!(*safe.tags(), tags);
}

#[test]
fn a_full_summary_does_not_say_that_there_is_more() {
    let mut resource = raw(json!({"Get": {"Ports": [1, 2, 3, 4, 5]}}), None);
    resource.summary = vec!["Get.Ports".into()];
    let safe = hide(&hider(&[]), resource);
    assert_eq!(safe.summary()[0].1, "1, 2, 3, 4, 5");
}

#[test]
fn hides_fields_that_only_hold_a_secret() {
    let config = json!({"List": [{"Oidc": {"ClientSecret": "hunter2", "ClientId": "me"}}]});
    let safe = hide(&hider(&[]), raw(config, None));
    assert_eq!(
        Value::Object(safe.config().clone()),
        json!({"List": [{"Oidc": {"ClientSecret": HIDDEN, "ClientId": "me"}}]})
    );
    for field in [
        "AuthToken",
        "MasterUserPassword",
        "Password",
        "PreSharedKey",
        "PrivateKey",
        "SecretAccessKey",
        "SecretString",
        "SharedSecret",
    ] {
        // Also as a number, and further down.
        for secret in [
            json!("hunter2"),
            json!("hunter2 arn:aws:iam::1:role/x"),
            json!(48_151_623),
            json!([{"a": 48_151_623}]),
        ] {
            let config = json!({"Get": {"Tunnel": {field: secret}}});
            let safe = hide(&hider(&[]), raw(config, None));
            let text = Value::Object(safe.config().clone()).to_string();
            let is_gone = !text.contains("hunter2") && !text.contains("48151623");
            assert!(is_gone && text.contains(HIDDEN), "{text}");
        }
    }
}

#[test]
fn a_name_and_a_value_can_be_written_apart_in_many_ways() {
    for (name, value) in [
        ("Key", "Value"),
        ("key", "value"),
        ("TagKey", "TagValue"),
        ("Name", "Value"),
        ("name", "value"),
        ("ParameterKey", "ParameterValue"),
    ] {
        let config = json!({"Get": {"List": [
            {name: "DbPassword", value: "hunter2"}, {name: "Size", value: "large"},
        ]}});
        let safe = hide(&hider(&[]), raw(config, None));
        let expected = json!({"List": [
            {name: "DbPassword", value: HIDDEN}, {name: "Size", value: "large"},
        ]});
        assert_eq!(safe.config()["Get"], expected);
    }
}

#[test]
fn hides_tags_that_no_rule_mentions() {
    let config = json!({"List": {"Roles": [
        {"Tags": [{"Key": "db-password", "Value": "hunter2"}]},
        {"tagSet": {"token": "hunter3", "team": "blue"}},
    ]}});
    let text = format!("{:?}", hide(&hider(&[]), raw(config, None)));
    assert!(!text.contains("hunter") && text.contains("blue"), "{text}");
    for field in ["Tags", "Tag", "TagSet", "TagList", "Labels", "DockerLabels"] {
        let config = json!({"Get": {field: {"db-password": "hunter2", "team": "blue"}}});
        let safe = hide(&hider(&[]), raw(config, None));
        let expected = json!({field: {"db-password": HIDDEN, "team": "blue"}});
        assert_eq!(safe.config()["Get"], expected);
    }
}

#[test]
fn hides_labels_options_and_header_conditions() {
    let config = json!({"Get": {
        "dockerLabels": {"db-password": "hunter1", "team": "blue"},
        "Filter": {"Tag": {"Key": "password", "Value": "hunter2"}},
        "command": ["serve", "--db-password", "hunter3", "--port", "80", "--token", "--quiet"],
        "script": "run --api-key hunter4 --port 80",
        "Policy": {"Statement": [{"Condition": {
            "StringLike": {"aws:Referer": ["hunter5"], "SNS:Endpoint": "hunter6", "aws:SourceArn": "arn:x"},
        }}]},
    }});
    let safe = hide(&hider(&[]), raw(config, None));
    let text = format!("{safe:?}");
    assert!(!text.contains("hunter"), "{text}");
    let get = &safe.config()["Get"];
    assert_eq!(get["dockerLabels"]["team"], "blue");
    assert_eq!(get["script"], "run --api-key [hidden] --port 80");
    let command = [
        "serve",
        "--db-password",
        HIDDEN,
        "--port",
        "80",
        "--token",
        // Nobody can tell whether `--quiet` is the token, so it goes too.
        HIDDEN,
    ];
    assert_eq!(get["command"], json!(command));
    let condition = &get["Policy"]["Statement"][0]["Condition"]["StringLike"];
    assert_eq!(condition["aws:SourceArn"], "arn:x");
}

#[test]
fn recognizes_common_formats() {
    let hider = hider(&[]);
    let temporary = key("12").replace("AKIA", "ASIA");
    let github = format!("ghp_{}", "a1".repeat(18));
    let google = format!("AIza{}", "b".repeat(35));
    let hugging_face = format!("hf_{}", "aB3".repeat(11));
    for (secret, text) in [
        (temporary.as_str(), temporary.clone()),
        (
            "MIIabc",
            concat!("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIabc\n").to_owned(),
        ),
        (github.as_str(), format!("x{github}")),
        (google.as_str(), google.clone()),
        (hugging_face.as_str(), format!("use {hugging_face} here")),
        ("hunter2", "postgres://app:hunter2@db:5432/x".to_owned()),
        ("hunter2", "serve --password=hunter2 --port=80".to_owned()),
        ("abcdefghij", concat!("xoxb", "-abcdefghij").to_owned()),
        ("hunter5", "note, password: hunter5".to_owned()),
        ("hunter6", r#"{"Password":"hunter6"}"#.to_owned()),
        ("abcdefghijklmnop", "Bearer abcdefghijklmnop".to_owned()),
        ("dXNlcjpo", "-H 'Authorization: Basic dXNlcjpo'".to_owned()),
        ("hunter", "authorization=hunter2".to_owned()),
        ("hunter", r#"{"Authorization":"token hunter2"}"#.to_owned()),
        ("hunter", "DB_PASS=hunter2 run".to_owned()),
        ("hunter", "pass: hunter2".to_owned()),
        ("hunter", "https://a.example.com/?pass=hunter2".to_owned()),
        (
            "hunter",
            "curl -u admin:hunter2 https://a.example.com".to_owned(),
        ),
        ("hunter", "curl --user 'admin:hunter2' x".to_owned()),
        ("ter2", "postgres://app:hun/ter2@db".to_owned()),
        ("ter2", "postgres://app:hun@ter2@db/x".to_owned()),
        ("hunter", "https://hunter2@sentry.example.com/1".to_owned()),
        (
            "hunter",
            concat!("https://hooks.slack.com", "/services/T0/B0/hunter2").to_owned(),
        ),
        (
            "hunter",
            "https://a.example.com/?a=1&amp;sig=hunter2".to_owned(),
        ),
        (
            "hunter",
            r"https://a.example.com/?a=1\u0026sig=hunter2".to_owned(),
        ),
        ("hunter", r#"{"Password":"abc,hunter2;x"}"#.to_owned()),
        ("hunter", r#"{"Password":"a\"b hunter2"}"#.to_owned()),
        ("hunter", r#""{\"password\":\"abc,hunter2;x\"}""#.to_owned()),
        ("hunter", "password='correct hunter2'".to_owned()),
        ("hunter", "run --password 'correct hunter2' x".to_owned()),
        ("hunter", "run --password \"correct hunter2\" x".to_owned()),
        ("hunter", "run -pass hunter2".to_owned()),
        ("hunter", "SECRET_KEY=hunter2".to_owned()),
        ("hunter", "ENCRYPTION_KEY=hunter2 x".to_owned()),
        ("hunter", "password1=hunter2".to_owned()),
        ("hunter", "DBPASS=hunter2".to_owned()),
        ("hunter", "tokenValue: hunter2".to_owned()),
        ("hunter", "https://hunter2:@api.example.com/v1".to_owned()),
        ("hunter", "https://db:5432/hunter2@x.example.com".to_owned()),
        ("hunter", r"https:\/\/a:hunter2@db".to_owned()),
        (
            "hunter",
            concat!(r"https:\/\/hooks.slack.com", r"\/services\/T0\/B0\/hunter2").to_owned(),
        ),
        ("hunter", "curl -u 'admin:abc hunter2' x".to_owned()),
        ("hunter", r#"curl -u \"admin:abc hunter2\" x"#.to_owned()),
        ("hunter", r#"run --password \"abc hunter2\" x"#.to_owned()),
        (
            "hunter",
            r#"-H 'Authorization: Digest username="a", response="hunter2"' x"#.to_owned(),
        ),
        (
            "hunter",
            "Authorization: AWS4-HMAC-SHA256 Credential=a, Signature=hunter2".to_owned(),
        ),
        (
            "hunter",
            r#"{\"password\": \"a\\\"b hunter2\", \"port\": 1}"#.to_owned(),
        ),
    ] {
        let clean = hider.text(&text);
        assert!(!clean.as_str().contains(secret), "{}", clean.as_str());
    }
}

/// How each company starts its keys, by its own documentation.
#[test]
fn every_known_kind_of_key_is_hidden() {
    let hider = hider(&[]);
    let body = "a1b2".repeat(16);
    for start in [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xapp-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "whsec_",
        "sk-",
        "sk-proj-",
        "sk-ant-",
        "sk-svcacct-",
        "sk-admin-",
        "sk-or-v1-",
        "sk-lf-",
        "glpat-",
        "gldt-",
        "glrt-",
        "glcbt-",
        "glptt-",
        "glft-",
        "glsoat-",
        "npm_",
        "pypi-",
        "dckr_pat_",
        "hf_",
        "dop_v1_",
        "doo_v1_",
        "dor_v1_",
        "shpat_",
        "shpca_",
        "shppa_",
        "shpss_",
        "glsa_",
        "glc_",
        "hvs.",
        "hvb.",
        "hvr.",
        "ya29.",
        "SG.a1b2a1b2a1b2a1b2.",
        "eyJa1b2a1b2.eyJa1b2a1b2.",
    ] {
        let clean = hider.text(&format!("use {start}{body} here"));
        assert_eq!(clean.as_str(), "use [hidden] here", "{start}");
    }
    for start in ["AKIA", "ASIA"] {
        let clean = hider.text(&format!("use {start}A1B2C3D4E5F6G7H8 here"));
        assert_eq!(clean.as_str(), "use [hidden] here", "{start}");
    }
}

#[test]
fn only_the_secret_part_of_a_text_is_hidden() {
    let hider = hider(&[]);
    for (text, wanted) in [
        (
            r#"{"Password":"abc,hunter2;x","Port":80}"#,
            r#"{"Password":"[hidden]","Port":80}"#,
        ),
        (
            r#"{\"password\":\"a,b\",\"port\":80}"#,
            r#"{\"password\":\"[hidden]\",\"port\":80}"#,
        ),
        (
            "run --password 'a b' --port 80",
            "run --password '[hidden]' --port 80",
        ),
        (
            "Host=db;Password=a;Port=1",
            "Host=db;Password=[hidden];Port=1",
        ),
        (
            "curl -u admin:a https://b.example.com",
            "curl -u admin:[hidden] https://b.example.com",
        ),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}

#[test]
fn a_login_in_a_list_is_hidden() {
    let config = json!({"Get": {"command": ["curl", "-u", "admin:hunter2", "a:b"]}});
    let safe = hide(&hider(&[]), raw(config, None));
    assert_eq!(
        safe.config()["Get"]["command"],
        json!(["curl", "-u", "admin:[hidden]", "a:b"])
    );
}

#[test]
fn hides_what_works_like_a_password_in_an_address() {
    let hider = hider(&[]);
    let signed = format!(
        "AWSAccessKeyId={}&Expires=17&Signature=hunter2%2Babc%3D",
        key("15")
    );
    for query in [
        signed.as_str(),
        "X-Amz-Expires=9&X-Amz-Signature=hunter2&X-Amz-Security-Token=hunter3",
        "sv=2022&sig=hunter2",
        "code=hunter2==",
        "api_key=hunter2&apikey=hunter3&access_token=hunter4",
    ] {
        let clean = hider.text(&format!("https://x.example.com/a?{query}"));
        let clean = clean.as_str();
        assert!(
            !clean.contains("hunter") && !clean.contains("abc"),
            "{clean}"
        );
        assert!(clean.starts_with("https://x.example.com/a?"), "{clean}");
    }
}

#[test]
fn some_addresses_only_keep_their_host() {
    let mut hider = hider(&["Get.Uri"]);
    hider.fields[0].keep_host = true;
    for (text, wanted) in [
        (
            "https://a.example.com/T1/hunter2",
            "https://a.example.com/[hidden]",
        ),
        (
            "https://a.example.com:8443?x=hunter2",
            "https://a.example.com:8443/[hidden]",
        ),
        ("http://a.example.com", "http://a.example.com"),
        ("https://me:hunter2@a.example.com/", HIDDEN),
        ("https://${stageVariables.hunter2}/x", HIDDEN),
        ("hunter2", HIDDEN),
        (
            "arn:aws:sqs:us-east-1:000000000000:jobs",
            "arn:aws:sqs:us-east-1:000000000000:jobs",
        ),
        (
            "arn:aws:apigateway:us-east-1:sqs:action/SendMessage&MessageBody=hunter2",
            "arn:aws:apigateway:us-east-1:sqs:action/SendMessage[hidden]",
        ),
    ] {
        let safe = hide(&hider, raw(json!({"Get": {"Uri": text}}), None));
        assert_eq!(safe.config()["Get"]["Uri"], wanted);
    }
}

#[test]
fn leaves_ordinary_values_alone() {
    let hider = hider(&[]);
    for text in [
        "arn:aws:secretsmanager:us-east-1:000000000000:secret:db",
        "https://sqs.us-east-1.amazonaws.com/000000000000/jobs",
        "2026-12-27T21:56:42Z",
        "https://db.example.com:5432/path",
        "https://db.example.com:5432/a,https://b.example.com/x",
        "tokenizer=fast secretary: Ann passwordless: yes",
        "partition_key=id",
        "bypass: on, compass = north",
        "000000000000.dkr.ecr.us-east-1.amazonaws.com/app@sha256:0f",
        "arn:aws:iam::aws:policy/AWSKeyManagementServicePowerUser",
    ] {
        assert_eq!(hider.text(text).as_str(), text);
    }
}

#[test]
fn every_file_with_rules_counts_for_what_a_copy_says_about_them() {
    fn count(folder: &Path) -> usize {
        let files = std::fs::read_dir(folder).unwrap();
        let count = |file: std::fs::DirEntry| match file.path() {
            path if path.is_dir() => count(&path),
            path => usize::from(path.file_name() != Some("tests.rs".as_ref())),
        };
        files.map(|file| count(file.unwrap())).sum()
    }
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/hide");
    assert_eq!(SOURCES.len(), count(&folder) + 1);
}
