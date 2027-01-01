//! Settings that would send the login somewhere else, and hints for a login that fails.

mod addresses;
mod hints;
mod renewal;
mod sources;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{fs, thread};

use super::common::{FakeAws, TempDir, cloudlore, contains, workspace};

/// Counts the connections to an address that is not AWS. Nothing may ever connect to it.
fn stranger() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    thread::spawn(move || {
        for stream in listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = stream.unwrap().read(&mut [0; 1024]);
        }
    });
    (url, count)
}

/// Runs a sync with only this config and these variables.
fn run(config: &str, variables: &[(&str, &str)], arguments: &[&str]) -> Output {
    let home = TempDir::new();
    let mut command = command(home.path(), config, variables);
    command.args(arguments).output().unwrap()
}

fn command(home: &Path, config: &str, variables: &[(&str, &str)]) -> Command {
    fs::create_dir_all(home.join(".aws")).unwrap();
    fs::write(home.join(".aws/config"), config).unwrap();
    let mut command = cloudlore(home, "");
    // Only the profile may log in.
    for key in [
        "AWS_ENDPOINT_URL",
        "AWS_REGION",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        command.env_remove(key);
    }
    command
        .envs(variables.iter().copied())
        .args(["sync", "--only", "sqs", "--out", "out"])
        .arg("--test-allowlist")
        .arg(workspace("testdata/allowlist.toml"));
    command
}

/// Runs a sync that must fail before it sends anything. Returns the error.
fn refused(config: &str, variables: &[(&str, &str)]) -> String {
    refused_with(config, variables, &[])
}

fn refused_with(config: &str, variables: &[(&str, &str)], arguments: &[&str]) -> String {
    let output = run(config, variables, arguments);
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    // The user decides how to log in.
    assert!(!error.contains("aws login") && !error.contains("sso login"));
    error
}

/// Runs a sync that must work. Returns what it says.
fn synced(config: &str, variables: &[(&str, &str)], arguments: &[&str]) -> String {
    let output = run(config, variables, arguments);
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

const ROLE: &str = "[profile base]\naws_access_key_id = TESTKEY\naws_secret_access_key = TEST\n\
    [profile role]\nrole_arn = arn:aws:iam::111122223333:role/x\nsource_profile = base\n\
    region = us-east-1\n";

/// `FakeAws` only accepts these keys.
const KEYS: &str = "aws_access_key_id = TESTKEY\naws_secret_access_key = TEST\n\
    aws_session_token = TESTSESSION\nregion = us-east-1\n";

const NO_QUEUES: &str = r#"{"QueueUrls": []}"#;

fn aws() -> FakeAws {
    FakeAws::start(|_, _| (200, NO_QUEUES.to_owned()))
}

#[test]
fn the_profile_is_the_one_that_the_aws_cli_would_use() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let wrong = "aws_access_key_id = OTHER\naws_secret_access_key = OTHER\n";
    let config = format!("[default]\n{wrong}[profile work]\n{KEYS}[profile other]\n{wrong}");
    let default = ("AWS_DEFAULT_PROFILE", "work");
    let text = synced(&config, &[url, default], &[]);
    let expected = "Account 111122223333, with the login of the profile \"work\".";
    assert!(text.contains(expected), "{text}");
    // It has to be there before the first line about the copy.
    assert!(text.find(expected) < text.find("Looking for"), "{text}");
    synced(
        &config,
        &[
            url,
            ("AWS_PROFILE", "work"),
            ("AWS_DEFAULT_PROFILE", "other"),
        ],
        &[],
    );
    synced(
        &config,
        &[url, ("AWS_DEFAULT_PROFILE", "other")],
        &["--profile", "work"],
    );
    // An empty one means the profile called "default".
    let only = format!("[default]\n{wrong}[profile work]\nregion = us-east-1\n");
    let error = refused(&only, &[url, ("AWS_PROFILE", ""), default]);
    assert!(error.contains("status 403"), "{error}");
    // And if there are others, nothing says that this one is meant.
    let error = refused(&config, &[url, ("AWS_PROFILE", ""), default]);
    assert!(error.contains("several AWS profiles"), "{error}");
    let error = refused(&config, &[url, ("AWS_DEFAULT_PROFILE", "nope")]);
    assert!(error.contains("no AWS profile called \"nope\""), "{error}");
    // Its address counts too.
    let config = format!("[profile work]\n{KEYS}endpoint_url = {}\n", aws.url);
    synced(&config, &[default], &[]);
}

/// The AWS CLI would take the one called `default`, but it may not be the account that the user
/// means.
#[test]
fn a_sync_does_not_guess_which_of_several_profiles_is_meant() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let config = format!("[default]\n{KEYS}[profile dev]\n{KEYS}[profile region]\nregion = x\n");
    // Nobody is there to ask.
    let error = refused(&config, &[url]);
    let expected = "there are several AWS profiles, and nothing says which one to use: default, \
        dev. Name one with --profile or AWS_PROFILE";
    assert!(error.contains(expected), "{error}");
    assert!(aws.calls().is_empty(), "{:?}", aws.calls());

    // Each of these says it.
    synced(&config, &[url], &["--profile", "default"]);
    synced(&config, &[url, ("AWS_PROFILE", "dev")], &[]);
    let keys = [
        url,
        ("AWS_ACCESS_KEY_ID", "TESTKEY"),
        ("AWS_SECRET_ACCESS_KEY", "TESTSECRETKEY"),
        ("AWS_SESSION_TOKEN", "TESTSESSION"),
    ];
    let text = synced(&config, &keys, &[]);
    assert!(text.contains("the keys in AWS_ACCESS_KEY_ID"), "{text}");
    // A profile without a login is no choice.
    let one = format!("[default]\n{KEYS}[profile region]\nregion = us-east-1\n");
    synced(&one, &[url], &[]);
    // Nothing is sent, so it does not matter.
    let plan = synced(&config, &[url], &["--dry-run"]);
    assert!(plan.contains("Nothing was sent."), "{plan}");
}

#[test]
fn a_login_that_is_not_from_a_profile_is_named() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let keys = [
        url,
        ("AWS_REGION", "us-east-1"),
        ("AWS_ACCESS_KEY_ID", "TESTKEY"),
        ("AWS_SECRET_ACCESS_KEY", "TESTSECRETKEY"),
        ("AWS_SESSION_TOKEN", "TESTSESSION"),
    ];
    let text = synced("", &keys, &[]);
    let expected = "Account 111122223333, with the login of the keys in AWS_ACCESS_KEY_ID.";
    assert!(text.contains(expected), "{text}");
    assert!(!text.contains("TEST"), "{text}");

    let container = container();
    let text = synced(
        "",
        &[
            url,
            ("AWS_REGION", "us-east-1"),
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &container),
        ],
        &[],
    );
    assert!(text.contains("with the login of this container."), "{text}");
}

/// Gives out a login, like the address that a container in AWS has.
fn container() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let body = r#"{"AccessKeyId": "TESTKEY", "SecretAccessKey": "TEST",
                "Token": "TESTSESSION", "Expiration": "2099-01-01T00:00:00Z"}"#;
            let length = body.len();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 content-length: {length}\r\nconnection: close\r\n\r\n{body}"
            );
        }
    });
    url
}

#[test]
fn an_empty_region_counts_as_not_set() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let config = format!("[default]\n{}", KEYS.replace("us-east-1", "eu-west-1"));
    for name in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
        synced(&config, &[url, (name, "")], &[]);
    }
    let empty = format!("[default]\n{}", KEYS.replace("us-east-1", ""));
    let variables = [url, ("AWS_REGION", "eu-west-1")];
    synced(&empty, &variables, &["--profile", "default"]);
    assert_eq!(aws.scopes()[0], "eu-west-1/sts");
}

/// The AWS CLI and the AWS library do not look in the same order, and each could be of another
/// account.
#[test]
fn a_profile_with_two_logins_is_refused_if_the_aws_cli_takes_the_other_one() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let two = format!("[default]\n{KEYS}credential_process = /usr/bin/false canary-text\n");
    // The CLI takes the program here, and so does the library.
    let error = refused(&two, &[url]);
    assert!(
        error.contains("the program in credential_process"),
        "{error}"
    );
    let both = "source_profile = base\ncredential_source = Environment";
    let role = ROLE.replace("source_profile = base", both);
    let error = refused(&role, &[url, ("AWS_PROFILE", "role")]);
    assert!(error.contains("settings for the login"), "{error}");

    let base = "[profile base]\ncredential_process = /usr/bin/false canary-text\n";
    let role = ROLE.replace("[profile base]\n", base);
    let error = refused(&role, &[url, ("AWS_PROFILE", "role")]);
    let expected = "the profile \"base\" has two logins, credential_process and aws_access_key_id";
    assert!(error.contains(expected), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
    assert!(aws.calls().is_empty());
}

/// The documentation of the AWS CLI: a role with a web identity comes before the logins of a profile,
/// but "With `--profile`, the AWS CLI ignores these environment variables".
#[test]
fn a_role_in_variables_next_to_a_login_in_the_profile_is_refused() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let role = [
        url,
        ("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/pod"),
        ("AWS_WEB_IDENTITY_TOKEN_FILE", "/nowhere/canary-text"),
    ];
    let config = format!("[default]\n{KEYS}[profile work]\n{KEYS}");
    let expected = "there are two logins, the role in AWS_ROLE_ARN and the profile \"default\"";
    let error = refused(&config, &role);
    assert!(error.contains(expected), "{error}");
    let named = [&role[..], &[("AWS_PROFILE", "work")]].concat();
    let error = refused(&config, &named);
    assert!(error.contains("and the profile \"work\""), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
    assert!(aws.calls().is_empty(), "{:?}", aws.calls());
    // Both take the profile that the user picked.
    let text = synced(&config, &role, &["--profile", "work"]);
    assert!(text.contains("login of the profile \"work\""), "{text}");
    // Both take the keys in variables first.
    let keys = [
        ("AWS_ACCESS_KEY_ID", "TESTKEY"),
        ("AWS_SECRET_ACCESS_KEY", "TESTSECRETKEY"),
        ("AWS_SESSION_TOKEN", "TESTSESSION"),
    ];
    let text = synced(&config, &[&role[..], &keys].concat(), &[]);
    assert!(text.contains("the keys in AWS_ACCESS_KEY_ID"), "{text}");
}

/// On a server with a role, people often only set the region. And without the role, the user has to know
/// which profiles would work.
#[test]
fn without_a_default_login_the_other_profiles_are_named() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let region = "[default]\nregion = us-east-1\n";
    let error = refused(region, &[url]);
    assert!(error.contains("you are not logged in to AWS"), "{error}");
    let config = format!("{region}[profile dev]\n{KEYS}[profile work]\n{KEYS}");
    for config in [&config, &config[region.len()..]] {
        let error = refused(config, &[url]);
        let expected = "Name one of these with --profile or AWS_PROFILE: dev, work";
        assert!(error.contains(expected), "{error}");
    }
    assert!(aws.calls().is_empty(), "{:?}", aws.calls());
    // A container has a login of its own.
    let container = container();
    let variables = [url, ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &*container)];
    let text = synced(&config, &variables, &[]);
    assert!(text.contains("with the login of this container."), "{text}");
}

/// The AWS library leaves them out, and then nobody knows why their account is not there.
#[test]
fn the_profiles_that_cannot_be_used_are_named() {
    let aws = aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let unusual = format!(
        "[profile my shop]\n{KEYS}[sso-session our login]\nsso_region = us-east-1\n\
         # [profile old one]\n[ profile b\u{fc}ro ] ; note\n{KEYS}"
    );
    let config = format!("[default]\n{KEYS}{unusual}");
    let output = run(&config, &[url], &[]);
    assert!(output.status.success(), "{output:?}");
    let expected =
        "Left out: \"my shop\", \"b\u{fc}ro\". cloudlore cannot use a profile with a space";
    assert!(contains(&output.stderr, expected), "{output:?}");
    assert!(!contains(&output.stderr, "our login"), "{output:?}");
    // Without any other, it is the reason why there is none.
    let error = refused(&unusual, &[url]);
    assert!(error.contains(expected), "{error}");
    // Not if they do not matter.
    let output = run(&config, &[url], &["--profile", "default"]);
    assert!(!contains(&output.stderr, "Left out"), "{output:?}");
    let output = run(&format!("[default]\n{KEYS}"), &[url], &[]);
    assert!(!contains(&output.stderr, "Left out"), "{output:?}");
}

#[test]
fn the_first_sync_says_how_to_teach_an_agent() {
    let aws = aws();
    let home = TempDir::new();
    let config = format!("[default]\n{KEYS}");
    let mut sync = command(home.path(), &config, &[("AWS_ENDPOINT_URL", &aws.url)]);
    let teach = "~/.claude/skills> --from out\n";
    let output = sync.output().unwrap();
    assert!(contains(&output.stdout, teach), "{output:?}");
    let output = sync.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!contains(&output.stdout, teach), "{output:?}");
}
