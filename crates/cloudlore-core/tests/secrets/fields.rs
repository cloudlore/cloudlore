//! Fields and tags whose name decides whether the value is hidden.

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
