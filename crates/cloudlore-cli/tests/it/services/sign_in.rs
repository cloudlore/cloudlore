//! User pools and identity pools of Cognito.

use super::{gaps, nothing_leaks, query};
use crate::common::FakeAws;
use serde_json::{Value, json};

const ACCOUNT: &str = "us-east-1:111122223333";

/// Two pools with a provider of the same name, and two apps of one name. Only the first has an own domain.
fn cognito(call: &str, input: &Value) -> (u16, String) {
    let pool = input["UserPoolId"].as_str().unwrap_or_default();
    let app = input["ClientId"].as_str().unwrap_or_default();
    let body = match call {
        "ListUserPools" => json!({"UserPools": [
            {"Id": "us-east-1_A", "Name": "people"}, {"Id": "us-east-1_B", "Name": "people"}]}),
        "ListUserPoolClients" if pool == "us-east-1_A" => json!({"UserPoolClients": [
            {"ClientId": "c1", "UserPoolId": pool, "ClientName": "web"},
            {"ClientId": "c2", "UserPoolId": pool, "ClientName": "web"}]}),
        "ListUserPoolClients" => json!({"UserPoolClients": []}),
        "ListIdentityProviders" => {
            json!({"Providers": [{"ProviderName": "Google", "ProviderType": "Google"}]})
        }
        "DescribeUserPool" if pool == "us-east-1_A" => json!({"UserPool": {
            "Id": pool, "Name": "people", "UserPoolTags": {"team": "blue"},
            "CustomDomain": "login.example.com",
            "LambdaConfig": {"PreSignUp": super::FUNCTION},
            "SmsConfiguration": {"ExternalId": "CANARY1"}}}),
        "DescribeUserPool" => json!({"UserPool": {"Id": pool, "Name": "people"}}),
        "DescribeUserPoolDomain" => {
            // The name of the domain is in the answer before.
            assert_eq!(*input, json!({"Domain": "login.example.com"}));
            let arn = format!("arn:aws:acm:{ACCOUNT}:certificate/1");
            json!({"DomainDescription": {"CustomDomainConfig": {"CertificateArn": arn}}})
        }
        "DescribeUserPoolClient" => json!({"UserPoolClient": {"ClientId": app,
            "ClientName": "web", "UserPoolId": pool, "ClientSecret": "CANARY2"}}),
        "DescribeIdentityProvider" => json!({"IdentityProvider": {
            "ProviderName": "Google", "UserPoolId": pool, "ProviderDetails": {
                "client_id": "g", "client_secret": "CANARY3", "private_key": "CANARY4",
                "MetadataURL": "https://login.example.com/saml?key=CANARY5",
                "MetadataFile": "<x>CANARY6</x>"}}}),
        "ListIdentityPools" => {
            json!({"IdentityPools": [{"IdentityPoolId": "us-east-1:1", "IdentityPoolName": "app"}]})
        }
        "DescribeIdentityPool" => json!({"IdentityPoolId": "us-east-1:1",
            "SupportedLoginProviders": {"api.twitter.com": "id;CANARY7"},
            "CognitoIdentityProviders": [{"ClientId": "c1",
                "ProviderName": "cognito-idp.us-east-1.amazonaws.com/us-east-1_A"}]}),
        _ => json!({}),
    };
    (200, body.to_string())
}

#[test]
fn apps_and_providers_with_the_same_name_are_kept_apart() {
    let aws = FakeAws::start(cognito);
    let sql = "SELECT type || ' ' || name || ' ' || id FROM resources ORDER BY 1";
    let found = query("cognito-idp", &aws, sql, nothing_leaks);
    let own = "aws/111122223333/us-east-1/cognito-idp";
    assert_eq!(
        found,
        [
            format!("identity-provider Google {own}/identity-provider/us-east-1_A/Google"),
            format!("identity-provider Google {own}/identity-provider/us-east-1_B/Google"),
            format!("user-pool people arn:aws:cognito-idp:{ACCOUNT}:userpool/us-east-1_A"),
            format!("user-pool people arn:aws:cognito-idp:{ACCOUNT}:userpool/us-east-1_B"),
            format!("user-pool-client web {own}/user-pool-client/c1"),
            format!("user-pool-client web {own}/user-pool-client/c2"),
        ]
    );
    // Each provider has the answer about its own pool.
    let sql = "SELECT config ->> '$.DescribeIdentityProvider.IdentityProvider.UserPoolId'
        FROM resources WHERE type = 'identity-provider' ORDER BY id";
    assert_eq!(
        query("cognito-idp", &aws, sql, |_| {}),
        ["us-east-1_A", "us-east-1_B"]
    );
}

#[test]
fn a_pool_leads_to_what_it_uses_and_an_identity_pool_to_it() {
    let aws = FakeAws::start(cognito);
    let sql = "SELECT from_type || ' ' || kind || ' ' || coalesce(to_type, to_ref) FROM connections
        WHERE from_type IN ('user-pool', 'identity-pool') ORDER BY 1";
    assert_eq!(
        query("cognito-identity,cognito-idp", &aws, sql, nothing_leaks),
        [
            "identity-pool invokes user-pool",
            "identity-pool invokes user-pool-client",
            &format!("user-pool invokes {}", super::FUNCTION),
            &format!("user-pool uses_certificate arn:aws:acm:{ACCOUNT}:certificate/1"),
        ]
    );
    let sql = "SELECT tags FROM resources WHERE id LIKE '%userpool/us-east-1_A'";
    assert_eq!(
        query("cognito-idp", &aws, sql, |_| {}),
        [r#"{"team":"blue"}"#]
    );
}

/// The ID of an app can have its secret behind it. The names of the providers say who can sign in.
#[test]
fn an_identity_pool_shows_its_login_providers_without_their_apps() {
    let aws = FakeAws::start(cognito);
    let sql = "SELECT config ->> '$.DescribeIdentityPool.SupportedLoginProviders' FROM resources
        WHERE type = 'identity-pool'";
    assert_eq!(
        query("cognito-identity", &aws, sql, nothing_leaks),
        [r#"{"api.twitter.com":"[hidden]"}"#]
    );
}

/// The name of the domain comes from another call. Without its answer, nobody knows whether there is one.
#[test]
fn a_domain_is_only_asked_for_if_there_is_one() {
    let aws = FakeAws::start(cognito);
    assert_eq!(gaps("cognito-idp", &aws), [""; 0]);
    let asked = aws.calls();
    let asked = asked
        .iter()
        .filter(|call| *call == "DescribeUserPoolDomain");
    assert_eq!(asked.count(), 1);

    let aws = FakeAws::start(|call, input| match call {
        "DescribeUserPool" if input["UserPoolId"] == "us-east-1_A" => (400, String::new()),
        _ => cognito(call, input),
    });
    let pool = format!("arn:aws:cognito-idp:{ACCOUNT}:userpool/us-east-1_A");
    let mut found = gaps("cognito-idp", &aws);
    found.sort();
    assert_eq!(
        found,
        [
            format!("DescribeUserPool failed {pool}"),
            format!("DescribeUserPoolDomain failed {pool}"),
        ]
    );
}
