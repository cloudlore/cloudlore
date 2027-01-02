//! Strict mode: a login that can do more than read configuration is refused.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use super::common::{FakeAws, TempDir, cloudlore, contains, workspace};
use serde_json::{Value, json};

/// An account with the role `reader`, which the fake login uses, and no other resources.
fn aws(policy: &Value) -> FakeAws {
    let policy = policy.to_string().replace('"', "&quot;");
    FakeAws::start(move |call, _| match call {
        "GetAccountAuthorizationDetails" => (
            200,
            format!(
                "<{call}Response><{call}Result><RoleDetailList><member>\
                 <RoleName>reader</RoleName><Arn>arn:aws:iam::111122223333:role/reader</Arn>\
                 <RolePolicyList><member><PolicyName>x</PolicyName>\
                 <PolicyDocument>{policy}</PolicyDocument></member></RolePolicyList>\
                 <AttachedManagedPolicies/>\
                 </member></RoleDetailList></{call}Result></{call}Response>"
            ),
        ),
        "ListInstanceProfiles" => (
            200,
            format!("<{call}Response><{call}Result></{call}Result></{call}Response>"),
        ),
        "ListQueues" => (200, "{}".to_owned()),
        _ => (400, String::new()),
    })
}

fn read_only() -> Value {
    let statements = ["allow", "deny"].map(|name| {
        let path = workspace(&format!("policy/{name}.json"));
        let policy: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        policy["Statement"].as_array().unwrap().clone()
    });
    json!({"Version": "2012-10-17", "Statement": statements.concat()})
}

fn can_write() -> Value {
    json!({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
}

fn sync(home: &Path, url: &str, options: &[&str]) -> Output {
    let mut command: Command = cloudlore(home, url);
    command
        .args(["sync", "--out", "out", "--test-allowlist"])
        .arg(workspace("testdata/allowlist.toml"))
        .args(options)
        .output()
        .unwrap()
}

#[test]
fn strict_mode_refuses_a_login_that_can_write() {
    let (home, aws) = (TempDir::new(), aws(&can_write()));
    let output = sync(home.path(), &aws.url, &["--only", "sqs", "--strict"]);
    assert!(!output.status.success());
    assert!(
        contains(&output.stderr, "strict mode refuses"),
        "{output:?}"
    );
    // Both policies, for a role that works.
    for part in ["secretsmanager:GetSecretValue", "ec2:DescribeRegions"] {
        assert!(contains(&output.stdout, part), "{output:?}");
    }
    // Nothing else was asked for.
    let calls = ["GetCallerIdentity", "GetAccountAuthorizationDetails"];
    assert_eq!(aws.calls(), calls);
    assert!(!home.path().join("out").exists());
}

#[test]
fn strict_mode_accepts_our_own_policy() {
    let (home, aws) = (TempDir::new(), aws(&read_only()));
    let output = sync(home.path(), &aws.url, &["--only", "sqs", "--strict"]);
    assert!(output.status.success(), "{output:?}");
    assert!(aws.calls().contains(&"ListQueues".to_owned()));
}

#[test]
fn strict_mode_stops_when_it_cannot_tell() {
    for (status, body) in [(403, ""), (200, "<x/>"), (500, "")] {
        let home = TempDir::new();
        let aws = FakeAws::start(move |_, _| (status, body.to_owned()));
        let output = sync(home.path(), &aws.url, &["--only", "sqs", "--strict"]);
        assert!(!output.status.success());
        assert!(contains(&output.stderr, "cannot tell"), "{output:?}");
        assert!(!aws.calls().contains(&"ListQueues".to_owned()));
    }
}

/// The next page could hold a role that lets the login take over its rights.
#[test]
fn strict_mode_stops_when_a_later_page_fails() {
    let policy = read_only().to_string().replace('"', "&quot;");
    let first = format!(
        "<RoleDetailList><member><RoleName>reader</RoleName>\
         <Arn>arn:aws:iam::111122223333:role/reader</Arn><RolePolicyList><member>\
         <PolicyName>x</PolicyName><PolicyDocument>{policy}</PolicyDocument></member>\
         </RolePolicyList><AttachedManagedPolicies/></member></RoleDetailList><IsTruncated>true</IsTruncated>\
         <Marker>2</Marker>"
    );
    for (next_works, is_accepted) in [(true, true), (false, false)] {
        let home = TempDir::new();
        let first = first.clone();
        let aws = FakeAws::start(move |call, input| {
            let result = match (call, input["Marker"].as_str()) {
                ("GetAccountAuthorizationDetails", None) => first.as_str(),
                ("GetAccountAuthorizationDetails", _) if !next_works => {
                    return (400, "<x/>".to_owned());
                }
                ("GetAccountAuthorizationDetails", _) => "<IsTruncated>false</IsTruncated>",
                _ => return (200, "{}".to_owned()),
            };
            let result = format!("<{call}Result>{result}</{call}Result>");
            (200, format!("<{call}Response>{result}</{call}Response>"))
        });
        let output = sync(home.path(), &aws.url, &["--only", "sqs", "--strict"]);
        assert_eq!(output.status.success(), is_accepted, "{output:?}");
        assert_eq!(contains(&output.stderr, "cannot tell"), !is_accepted);
        let has_read = aws.calls().contains(&"ListQueues".to_owned());
        assert_eq!(has_read, is_accepted);
    }
}

#[test]
fn without_strict_mode_any_login_works_and_no_role_is_suggested() {
    let home = TempDir::new();
    let output = sync(home.path(), &aws(&can_write()).url, &["--only", "iam"]);
    assert!(output.status.success(), "{output:?}");
    assert!(!contains(&output.stdout, "strict"), "{output:?}");
}

#[test]
fn a_dry_run_shows_the_call_that_strict_mode_adds() {
    let home = TempDir::new();
    let calls = |options: &[&str]| {
        let mut all = vec!["--only", "sqs", "--dry-run"];
        all.extend(options);
        let output = sync(home.path(), "http://127.0.0.1:1", &all);
        assert!(output.status.success(), "{output:?}");
        contains(&output.stdout, "iam:GetAccountAuthorizationDetails")
    };
    assert!(calls(&["--strict"]));
    assert!(!calls(&[]));
}

/// The profile is in another region than `AWS_REGION`.
#[test]
fn a_named_profile_brings_its_region() {
    let (home, account) = (TempDir::new(), aws(&can_write()));
    fs::create_dir(home.path().join(".aws")).unwrap();
    let config = "[profile dev]\nregion = eu-west-1\naws_access_key_id = TESTKEY\n\
                  aws_secret_access_key = TESTSECRETKEY\naws_session_token = TESTSESSION\n";
    fs::write(home.path().join(".aws/config"), config).unwrap();
    let run = |options: &[&str]| {
        let all = [&["--only", "sqs", "--profile", "dev"], options].concat();
        sync(home.path(), &account.url, &all)
    };
    let output = run(&["--strict"]);
    let refused = "strict mode refuses";
    assert!(contains(&output.stderr, refused), "{output:?}");
    let output = run(&[]);
    assert!(output.status.success(), "{output:?}");
    assert!(account.scopes().contains(&"eu-west-1/sqs".to_owned()));
}

#[test]
fn only_the_regions_that_were_named_are_read() {
    let (home, account) = (TempDir::new(), aws(&can_write()));
    let options = ["--only", "sqs", "--region", "us-east-1, eu-west-1"];
    let output = sync(home.path(), &account.url, &options);
    assert!(output.status.success(), "{output:?}");
    // It does not look for regions in use.
    assert!(!contains(&output.stdout, "Looking"), "{output:?}");
    let scopes = account.scopes();
    for region in ["eu-west-1/sqs", "us-east-1/sqs"] {
        assert!(scopes.contains(&region.to_owned()), "{scopes:?}");
    }
}
