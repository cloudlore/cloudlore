//! What the error says when a login or a setting does not work.

use std::net::TcpListener;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::{fs, thread};

use serde_json::json;

use super::renewal::{login_session, time_in};
use super::{KEYS, ROLE, command, refused, refused_with, stranger, synced};
use crate::common::{FakeAws, TempDir};

#[test]
fn a_wrong_profile_in_the_environment_is_named() {
    let error = refused(ROLE, &[("AWS_PROFILE", "nope")]);
    assert!(error.contains("no AWS profile called \"nope\""), "{error}");
}

/// The kind of problem is enough to know what to do. The text of AWS can have anything in it.
#[test]
fn a_login_that_fails_says_what_kind_of_problem_it_is() {
    let role = ("AWS_PROFILE", "role");
    let config = ROLE.replace("= TEST\n", "= TEST\naws_session_token = TESTSESSION\n");
    for (code, expected) in [
        ("AccessDenied", "does not trust this login"),
        ("ExpiredToken", "The login has expired"),
        ("InvalidClientTokenId", "does not know these keys"),
    ] {
        let aws = FakeAws::start(move |_, _| {
            let error = format!("<Code>{code}</Code><Message>canary-text</Message>");
            let answer = format!("<ErrorResponse><Error>{error}</Error></ErrorResponse>");
            (403, answer)
        });
        let error = refused(&config, &[role, ("AWS_ENDPOINT_URL", &aws.url)]);
        assert_eq!(aws.calls()[0], "AssumeRole");
        assert!(error.contains(expected), "{error}");
        assert!(
            error.contains(code) && error.contains("\"role\""),
            "{error}"
        );
        assert!(!error.contains("canary-text"), "{error}");
    }

    // Nothing listens there.
    let dead = "http://127.0.0.1:1";
    let error = refused(&config, &[role, ("HTTPS_PROXY", dead)]);
    assert!(
        error.contains("could not reach AWS to log in with the profile \"role\""),
        "{error}"
    );
    assert!(
        error.contains("the proxy in HTTPS_PROXY, and whether the region \"us-east-1\" exists"),
        "{error}"
    );
    let error = refused(&config, &[role, ("AWS_ENDPOINT_URL", dead)]);
    assert!(error.contains("could not reach"), "{error}");

    let lost = config.replace("source_profile = base", "source_profile = gone");
    let error = refused(&lost, &[role]);
    assert!(
        error.contains("from the profile \"gone\", which does not exist"),
        "{error}"
    );
    let program =
        "[default]\nregion = us-east-1\ncredential_process = /usr/bin/false canary-text\n";
    let error = refused(program, &[]);
    assert!(
        error.contains("the program in credential_process"),
        "{error}"
    );
    assert!(!error.contains("canary-text"), "{error}");
    let half = "[default]\nregion = us-east-1\naws_access_key_id = canary-text\n";
    let error = refused(half, &[]);
    assert!(error.contains("settings for the login"), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
}

/// Keys need no login of their own, so the first call is where a problem shows.
#[test]
fn a_first_call_that_fails_says_where_to_look() {
    let config = format!("[default]\n{KEYS}");
    let error = refused(&config, &[("AWS_ENDPOINT_URL", "http://127.0.0.1:1")]);
    let expected = "the proxy if you use one, and whether the region \"us-east-1\" exists";
    assert!(error.contains(expected), "{error}");
    let aws = FakeAws::start_in_regions(|_, _, _| {
        let error = "<Code>SignatureDoesNotMatch</Code><Message>canary-text</Message>";
        let error = format!("<ErrorResponse><Error>{error}</Error></ErrorResponse>");
        Some((403, error))
    });
    let error = refused(&config, &[("AWS_ENDPOINT_URL", &aws.url)]);
    assert!(error.contains("The secret key is wrong"), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
}

/// Logging in again would not help.
#[test]
fn a_missing_file_with_a_token_is_named() {
    let role = "arn:aws:iam::111122223333:role/x";
    let file = "web_identity_token_file = /nowhere/canary-text";
    let config = format!("[default]\nregion = us-east-1\nrole_arn = {role}\n{file}\n");
    let error = refused(&config, &[]);
    assert!(
        error.contains("the file with the login token cannot be read. It is named in web_identity"),
        "{error}"
    );
    assert!(!error.contains("canary-text"), "{error}");
    let variables = [
        ("AWS_ROLE_ARN", role),
        ("AWS_WEB_IDENTITY_TOKEN_FILE", "/nowhere/canary-text"),
    ];
    let error = refused("[default]\nregion = us-east-1\n", &variables);
    assert!(
        error.contains("named in AWS_WEB_IDENTITY_TOKEN_FILE"),
        "{error}"
    );
    assert!(!error.contains("canary-text"), "{error}");
}

#[test]
fn a_wrong_region_is_named_before_anything_is_sent() {
    let (proxy, seen) = stranger();
    let role = [("AWS_PROFILE", "role"), ("HTTPS_PROXY", &*proxy)];
    for region in ["nowhere", "us-east-1a", "eu_west_1", "eu-west-1/x"] {
        let error = refused_with(ROLE, &role, &["--region", region]);
        assert!(error.contains(&format!("{region:?}")), "{error}");
        let config = ROLE.replace("region = us-east-1", &format!("region = {region}"));
        let error = refused(&config, &role);
        assert!(error.contains(&format!("{region:?}")), "{error}");
    }
    // Any of them, also if another one is right.
    let error = refused_with(ROLE, &role, &["--region", "us-east-1,nowhere"]);
    assert!(error.contains("\"nowhere\""), "{error}");
    let error = refused_with(ROLE, &role, &["--region", "cn-north-1"]);
    assert!(error.contains("\"cn-north-1\""), "{error}");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn a_proxy_or_bundle_that_does_not_work_is_named() {
    let role = ("AWS_PROFILE", "role");
    for name in ["HTTPS_PROXY", "ALL_PROXY"] {
        for address in ["socks5://user:canary@127.0.0.1:1", "SOCKS5H://127.0.0.1:1"] {
            let error = refused(ROLE, &[role, (name, address)]);
            assert!(
                error.contains(&format!("{name} is a SOCKS proxy")),
                "{error}"
            );
            assert!(!error.contains("canary"), "{error}");
        }
    }
    let (proxy, seen) = stranger();
    let home = TempDir::new();
    let bundle = home.path().join("bundle.pem");
    fs::write(&bundle, "not a certificate").unwrap();
    for path in [bundle.to_str().unwrap(), "/nowhere/bundle.pem"] {
        let error = refused(
            ROLE,
            &[role, ("HTTPS_PROXY", &proxy), ("AWS_CA_BUNDLE", path)],
        );
        assert!(error.contains("AWS_CA_BUNDLE"), "{error}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[test]
fn an_expired_login_is_called_that() {
    let aws = FakeAws::start_in_regions(|_, _, _| {
        let error = "<Code>ExpiredToken</Code><Message>canary-text</Message>";
        let error = format!("<ErrorResponse><Error>{error}</Error></ErrorResponse>");
        Some((403, error))
    });
    let error = refused(
        &format!("[default]\n{KEYS}"),
        &[("AWS_ENDPOINT_URL", &aws.url)],
    );
    assert!(error.contains("The login has expired"), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
}

/// The program after it was never asked, so it is not to blame.
#[test]
fn only_the_first_login_of_a_profile_is_blamed() {
    let program = "credential_process = /usr/bin/false\n";
    let session = "login_session = arn:aws:iam::111122223333:user/x\n";
    let both = format!("[default]\nregion = us-east-1\n{session}{program}");
    let error = refused(&both, &[]);
    assert!(error.contains("not logged in to AWS"), "{error}");
    // Also behind a role.
    let role = "[profile role]\nregion = us-east-1\nrole_arn = arn:aws:iam::111122223333:role/x\n\
        source_profile = base\n[profile base]\n";
    for (base, expected) in [
        (format!("{session}{program}"), "not logged in to AWS"),
        (program.to_owned(), "the program in credential_process"),
    ] {
        let error = refused(&format!("{role}{base}"), &[("AWS_PROFILE", "role")]);
        assert!(error.contains(expected), "{error}");
    }
}

/// AWS says no if a role needs a code. Any other problem has nothing to do with it.
#[test]
fn a_code_is_only_blamed_if_aws_refuses_the_role() {
    let role = ("AWS_PROFILE", "role");
    let answer = |status: u16, code: &'static str| {
        FakeAws::start(move |_, _| {
            let error = format!("<Error><Code>{code}</Code><Message>canary-text</Message></Error>");
            (status, format!("<ErrorResponse>{error}</ErrorResponse>"))
        })
    };
    let keys = ROLE.replace("= TEST\n", "= TEST\naws_session_token = TESTSESSION\n");
    let device = "mfa_serial = arn:aws:iam::111122223333:mfa/me\n";
    let config = format!("{keys}{device}");
    let denied = answer(403, "AccessDenied");
    let error = refused(&config, &[role, ("AWS_ENDPOINT_URL", &denied.url)]);
    assert!(error.contains("asks for an MFA code"), "{error}");
    let expired = answer(403, "ExpiredToken");
    let error = refused(&config, &[role, ("AWS_ENDPOINT_URL", &expired.url)]);
    assert!(error.contains("The login has expired"), "{error}");
    let error = refused(&config, &[role, ("AWS_ENDPOINT_URL", "http://127.0.0.1:1")]);
    assert!(error.contains("could not reach AWS"), "{error}");
    // The base takes on no role, so nobody asks it for a code.
    let base = keys.replace("[profile role]", &format!("{device}[profile role]"));
    let error = refused(&base, &[role, ("AWS_ENDPOINT_URL", &denied.url)]);
    assert!(error.contains("does not trust this login"), "{error}");
}

#[test]
fn a_busy_aws_is_not_called_a_refusal() {
    let config = ROLE.replace("= TEST\n", "= TEST\naws_session_token = TESTSESSION\n");
    for (status, code) in [
        (503, "ServiceUnavailable"),
        (500, "InternalFailure"),
        (400, "Throttling"),
        (502, ""),
    ] {
        let aws = FakeAws::start(move |_, _| {
            let error =
                format!("<ErrorResponse><Error><Code>{code}</Code></Error></ErrorResponse>");
            let text = if code.is_empty() {
                "<html>Bad gateway</html>".to_owned()
            } else {
                error
            };
            (status, text)
        });
        let variables = [("AWS_PROFILE", "role"), ("AWS_ENDPOINT_URL", &*aws.url)];
        let error = refused(&config, &variables);
        assert!(
            error.contains("AWS did not answer the login with the profile \"role\"")
                && error.contains("Try again"),
            "{code}: {error}"
        );
    }
}

const NOT_LOGGED_IN: &str = "you are not logged in to AWS";
const PAGE: &str = "<html>canary-text</html>";

/// A login of the AWS CLI gets new keys every few minutes. This must not look like an ended login if
/// only the network is down, and the reverse.
#[test]
fn a_login_of_the_aws_cli_that_cannot_be_renewed_says_why() {
    let refused = |name: &str, value: &str| {
        let home = TempDir::new();
        let config = login_session(home.path(), 60);
        let output = command(home.path(), &config, &[(name, value)])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!error.contains("aws login"), "{error}");
        assert!(!error.contains("canary-text"), "{error}");
        error
    };
    let dead = "http://127.0.0.1:1";
    for name in ["HTTPS_PROXY", "AWS_ENDPOINT_URL"] {
        let error = refused(name, dead);
        assert!(error.contains("could not reach AWS to log in"), "{error}");
    }
    let denied =
        |why| json!({"__type": "AccessDeniedException", "error": why, "message": "canary-text"});
    for (status, body, expected) in [
        (400, denied("TOKEN_EXPIRED").to_string(), NOT_LOGGED_IN),
        (
            400,
            denied("USER_CREDENTIALS_CHANGED").to_string(),
            NOT_LOGGED_IN,
        ),
        (
            400,
            denied("INSUFFICIENT_PERMISSIONS").to_string(),
            "may not get new keys",
        ),
        (503, "{}".to_owned(), "AWS did not answer the login"),
        (200, PAGE.to_owned(), "does not look like one of AWS"),
        (403, PAGE.to_owned(), "does not look like one of AWS"),
    ] {
        let aws = FakeAws::start_with_one_answer(status, body.leak());
        let error = refused("AWS_ENDPOINT_URL", &aws.url);
        assert!(error.contains(expected), "{expected}: {error}");
        assert_eq!(aws.calls()[0], "/v1/token");
    }
}

/// The AWS library does not say why it got no new token.
#[test]
fn an_sso_session_that_cannot_be_renewed_may_lack_a_network() {
    let config = "[default]\nregion = us-east-1\nsso_session = s\nsso_account_id = 111122223333\n\
        sso_role_name = reader\n[sso-session s]\nsso_region = us-east-1\n\
        sso_start_url = https://x.example/start\n";
    let token = json!({
        "accessToken": "canary-text", "expiresAt": "2020-01-01T00:00:00Z", "region": "us-east-1",
        "startUrl": "https://x.example/start", "clientId": "c", "clientSecret": "canary-text",
        "registrationExpiresAt": time_in(9999), "refreshToken": "canary-text",
    });
    let home = TempDir::new();
    let mut command = command(
        home.path(),
        config,
        &[("HTTPS_PROXY", "http://127.0.0.1:1")],
    );
    let cache = home.path().join(".aws/sso/cache");
    fs::create_dir_all(&cache).unwrap();
    let file = cache.join("a0f1490a20d0211c997b44bc357e1972deab8ae3.json");
    fs::write(file, token.to_string()).unwrap();
    let output = command.output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains(NOT_LOGGED_IN), "{error}");
    let hint = "check the network and the proxy in HTTPS_PROXY";
    assert!(error.contains(hint), "{error}");
    assert!(!error.contains("sso login"), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
}

/// Such as the page on which a hotel or a proxy wants a password.
#[test]
fn an_answer_that_is_not_from_aws_is_no_ended_login() {
    let role = ("AWS_PROFILE", "role");
    for status in [200, 302, 403, 407] {
        let aws = FakeAws::start_with_one_answer(status, PAGE);
        let error = refused(ROLE, &[role, ("AWS_ENDPOINT_URL", &aws.url)]);
        assert!(
            error.contains("does not look like one of AWS"),
            "{status}: {error}"
        );
        assert!(!error.contains("canary-text"), "{error}");
    }
}

#[test]
fn a_wrong_clock_or_region_is_named() {
    let answer = |code: &str| {
        let error = format!("<Error><Code>{code}</Code><Message>canary-text</Message></Error>");
        let text = format!("<ErrorResponse>{error}</ErrorResponse>");
        FakeAws::start_with_one_answer(403, text.leak())
    };
    let keys = format!("[default]\n{KEYS}");
    let role = ("AWS_PROFILE", "role");
    let clock = "the clock of this computer";
    let region = "region \"ap-east-1\"";
    for (code, expected) in [
        ("RequestExpired", clock),
        ("RequestTimeTooSkewed", clock),
        ("InvalidClientTokenId", region),
        ("RegionDisabledException", region),
    ] {
        let aws = answer(code);
        let url = ("AWS_ENDPOINT_URL", &*aws.url);
        let there = ["--region", "ap-east-1"];
        for error in [
            refused_with(ROLE, &[role, url], &there),
            refused_with(&keys, &[url], &there),
        ] {
            assert!(error.contains(expected), "{code}: {error}");
            assert!(!error.contains("canary-text"), "{error}");
        }
    }
}

#[test]
fn settings_that_are_missing_are_not_an_ended_login() {
    let config = "[default]\nregion = us-east-1\nsso_start_url = https://x.example/start\n\
        sso_account_id = 111122223333\nsso_role_name = reader\n";
    // A session is no login by itself, and the AWS CLI would take the keys.
    let session = "[default]\nregion = us-east-1\nsso_session = x\naws_access_key_id = A\n\
        aws_secret_access_key = B\n[sso-session x]\nsso_region = us-east-1\n\
        sso_start_url = https://x.example/start\n";
    for config in [config, session] {
        let error = refused(config, &[]);
        assert!(error.contains("settings for the login"), "{error}");
    }
}

/// `sso_region` says where AWS's portal is.
#[test]
fn a_wrong_region_of_sso_is_named_before_anything_is_sent() {
    let (proxy, seen) = stranger();
    let account = "sso_account_id = 111122223333\nsso_role_name = reader\n";
    let portal = "sso_start_url = https://x.example/start\n";
    for region in ["us_east_1", "eu-west-1x", "cn-north-1"] {
        let portal = format!("sso_region = {region}\n{portal}");
        for config in [
            format!("[default]\nregion = us-east-1\n{portal}{account}"),
            format!(
                "[default]\nregion = us-east-1\nsso_session = s\n{account}[sso-session s]\n{portal}"
            ),
        ] {
            let error = refused(&config, &[("HTTPS_PROXY", &proxy)]);
            let expected = format!("sso_region of the profile \"default\" is wrong: {region:?}");
            assert!(error.contains(&expected), "{error}");
        }
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

/// The AWS CLI stops here too. Another login could be of another account.
#[test]
fn half_a_login_in_variables_is_refused() {
    let aws = super::aws();
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let config = format!("[default]\n{KEYS}");
    let half = ("AWS_ACCESS_KEY_ID", "canary-text");
    for secret in [&[][..], &[("AWS_SECRET_ACCESS_KEY", "")]] {
        let error = refused(&config, &[&[url, half][..], secret].concat());
        let expected = "AWS_ACCESS_KEY_ID is set, but AWS_SECRET_ACCESS_KEY is not";
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("canary-text"), "{error}");
    }
    assert!(aws.calls().is_empty(), "{:?}", aws.calls());
    // The user picked this one, so the variables do not count.
    synced(&config, &[url, half], &["--profile", "default"]);
    synced(&config, &[url, ("AWS_ACCESS_KEY_ID", "")], &[]);
}

#[test]
fn a_config_file_that_cannot_be_read_is_named_with_its_line() {
    let broken = "[default]\nregion = us-east-1\ncanary-text\n";
    let error = refused(broken, &[]);
    assert!(error.contains("a mistake in line 3 of /"), "{error}");
    assert!(error.contains("/.aws/config."), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
    let home = TempDir::new();
    let file = home.path().join("credentials");
    fs::write(&file, broken).unwrap();
    let file = file.to_str().unwrap();
    let error = refused(
        &format!("[default]\n{KEYS}"),
        &[("AWS_SHARED_CREDENTIALS_FILE", file)],
    );
    assert!(error.contains(&format!("line 3 of {file}")), "{error}");
    assert!(!error.contains("canary-text"), "{error}");
    // Here the line is not known.
    let half = "[default]\nregion = us-east-1\naws_access_key_id = canary-text\n";
    let error = refused(half, &[("AWS_SHARED_CREDENTIALS_FILE", "/nowhere/file")]);
    let expected = "Check ~/.aws/config and the file in AWS_SHARED_CREDENTIALS_FILE.";
    assert!(error.contains(expected), "{error}");
}

/// The AWS library leaves these out without a word.
#[test]
fn a_profile_with_an_unusual_name_says_why_it_does_not_work() {
    let config = format!("[profile \"my team\"]\n{KEYS}");
    let error = refused_with(&config, &[], &["--profile", "my team"]);
    assert!(
        error
            .contains("cannot use a profile with a space or another unusual character in its name"),
        "{error}"
    );
    let error = refused_with(&config, &[], &["--profile", "team"]);
    assert!(!error.contains("unusual"), "{error}");
}

/// The AWS library knows fewer values than the AWS CLI, and panics if it finds another one.
#[test]
fn settings_for_retries_never_stop_a_sync() {
    let aws = FakeAws::start(|_, _| (200, super::NO_QUEUES.to_owned()));
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    for (name, value) in [
        ("retry_mode", "legacy"),
        ("retry_mode", "nonsense"),
        ("max_attempts", "0"),
        ("max_attempts", "-1"),
        ("max_attempts", "x"),
        ("max_attempts", " 3"),
    ] {
        let config = format!("[default]\n{KEYS}{name} = {value}\n");
        synced(&config, &[url], &[]);
        let variable = format!("AWS_{}", name.to_uppercase());
        synced(
            &format!("[default]\n{KEYS}"),
            &[url, (&variable, value)],
            &[],
        );
    }
}

/// A connection can stay open although nothing comes back, such as after a change of the network.
#[test]
fn a_login_that_gets_no_answer_says_so_and_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    // Takes every connection and never says a word.
    thread::spawn(move || listener.incoming().collect::<Vec<_>>());
    let url = ("AWS_ENDPOINT_URL", &*url);
    let named = [("AWS_PROFILE", "role"), url];
    let start = Instant::now();
    // Both at once, because it takes a minute.
    let children = [(&named[..], &[][..]), (&[url], &["--profile", "role"])];
    let children = children.map(|(variables, arguments)| {
        let home = TempDir::new();
        let mut command = command(home.path(), ROLE, variables);
        let command = command.args(arguments).stderr(Stdio::piped());
        (command.spawn().unwrap(), home)
    });
    for (mut child, _home) in children {
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(100) {
                child.kill().unwrap();
                panic!("still waiting after 100 seconds");
            }
            thread::sleep(Duration::from_millis(200));
        }
        let output = child.wait_with_output().unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.starts_with("Still waiting for the AWS login"),
            "{error}"
        );
        assert!(error.contains("could not reach AWS to log in"), "{error}");
    }
}
