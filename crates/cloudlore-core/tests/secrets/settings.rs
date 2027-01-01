//! Names that say that the value is no secret, and values that are one after all.

use cloudlore_core::Hider;
use serde_json::{Value, json};

use crate::{SECRET, config, resource};

/// `TOKEN_FILE=/run/token` is the place of a secret. A password can start with a slash too.
#[test]
fn a_secret_that_looks_like_a_path_is_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    for name in ["PASSWORD_PATH", "TOKEN_FILE", "SECRET_DIR"] {
        let clean = hider.text(&format!("{name}=/{SECRET}"));
        assert!(!clean.as_str().contains(SECRET), "{}", clean.as_str());
        let path = format!("{name}=/run/secrets/app");
        assert_eq!(hider.text(&path).as_str(), path);
    }
}

/// With more text behind it, the value does more than name a KMS key.
#[test]
fn a_tag_that_says_more_than_which_kms_key_is_hidden() {
    let tag = |value: &str| {
        let Value::Object(config) = json!({"Tags": {"encryption-key": value}}) else {
            unreachable!()
        };
        let mut raw = resource(config);
        raw.tags_path = Some("Tags".into());
        let all = Hider::new(Vec::new()).unwrap().resources(vec![raw]);
        all[0].tags()["encryption-key"].clone()
    };
    let arn = "arn:aws:kms:us-east-1:000000000000:key/1";
    for key in ["alias/app", arn] {
        assert_eq!(tag(key), key);
        for more in [" sunshine", "\tsunshine", "\nsunshine"] {
            assert_eq!(tag(&format!("{key}{more}")), "[hidden]");
        }
    }
}

/// What is left of such an item would not be what it was, so nobody can say what is safe in it.
#[test]
fn an_item_of_a_command_with_a_quote_is_hidden_whole() {
    let command =
        |login: &str| config(json!({"Command": ["smbclient", "-U", login]}))["Command"][2].clone();
    assert_eq!(command(&format!("ann%{SECRET}")), "ann%[hidden]");
    for login in ["ann%it's mine", "ann%my pass", "ann%a\"b"] {
        assert_eq!(command(login), "[hidden]", "{login}");
    }
}
