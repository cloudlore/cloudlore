//! Where the login and the calls go: other addresses, proxies and this machine.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::{fs, thread};

use super::{KEYS, ROLE, aws, command, refused, refused_with, stranger, synced};
use crate::common::{TempDir, cloudlore, contains};

/// Writes down what a proxy is asked for, and never answers.
fn recorder() -> (String, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(String::new()));
    let log = Arc::clone(&asked);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut bytes = [0; 1024];
            let size = stream.unwrap().read(&mut bytes).unwrap_or(0);
            let text = String::from_utf8_lossy(&bytes[..size]).into_owned();
            log.lock().unwrap().push_str(&text);
        }
    });
    (url, asked)
}

#[test]
fn the_login_never_goes_to_another_address() {
    let (url, seen) = stranger();
    let url = url.as_str();
    let ignore = ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true");
    let role = ("AWS_PROFILE", "role");
    for (variables, name) in [
        (
            vec![role, ("AWS_ENDPOINT_URL_STS", url)],
            "AWS_ENDPOINT_URL_STS",
        ),
        (
            vec![role, ("AWS_ENDPOINT_URL_SSO", url), ignore],
            "AWS_ENDPOINT_URL_SSO",
        ),
        (
            vec![role, ("AWS_ENDPOINT_URL_STS", url), ignore],
            "AWS_ENDPOINT_URL_STS",
        ),
        (
            vec![role, ("AWS_ENDPOINT_URL", url), ignore],
            "AWS_ENDPOINT_URL",
        ),
        (
            vec![
                role,
                ("AWS_ENDPOINT_URL", "http://127.0.0.1:1"),
                ("AWS_ENDPOINT_URL_STS", url),
            ],
            "AWS_ENDPOINT_URL_STS",
        ),
    ] {
        let error = refused(ROLE, &variables);
        assert!(
            error.contains(&format!("({name})")),
            "{variables:?}: {error}"
        );
    }
    for (config, name) in [
        (
            format!("{ROLE}services = mine\n[services mine]\nsts =\n  endpoint_url = {url}\n"),
            "services",
        ),
        (format!("{ROLE}endpoint_url = {url}\n"), "endpoint_url"),
        (
            ROLE.replace(
                "[profile role]",
                &format!("endpoint_url = {url}\n[profile role]"),
            ),
            "endpoint_url",
        ),
    ] {
        let error = refused(&config, &[role, ignore]);
        assert!(error.contains(name), "{error}");
    }
    // The profile can ignore it too. That hides the address from our check, but not from the login.
    let ignores = format!("{ROLE}ignore_configured_endpoint_urls = true\n");
    let error = refused(&format!("{ignores}endpoint_url = {url}\n"), &[role]);
    assert!(
        error.contains("\"endpoint_url\" in profile role"),
        "{error}"
    );
    let error = refused(&ignores, &[role, ("AWS_ENDPOINT_URL", url)]);
    assert!(error.contains("(AWS_ENDPOINT_URL)"), "{error}");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

/// These two hand out the login. The AWS library would believe any address.
#[test]
fn the_login_only_comes_from_this_machine_or_aws() {
    let (url, seen) = stranger();
    let keyless = "[default]\nregion = us-east-1\n";
    let metadata = "AWS_EC2_METADATA_SERVICE_ENDPOINT";
    let container = "AWS_CONTAINER_CREDENTIALS_FULL_URI";
    let on = ("AWS_EC2_METADATA_DISABLED", "false");
    let other = "http://metadata.example.com";
    let error = refused(keyless, &[(metadata, other), on]);
    assert!(error.contains(&format!("({metadata})")), "{error}");
    let config = format!("{keyless}ec2_metadata_service_endpoint = {other}\n");
    let error = refused(&config, &[on]);
    assert!(error.contains("ec2_metadata_service_endpoint"), "{error}");
    for address in [
        "https://creds.example.com/x",
        "http://127.0.0.1.example.com/x",
        "http://169.254.170.2@example.com/x",
        "http://169.254.169.254/x",
        "not an address",
    ] {
        let error = refused(keyless, &[(container, address)]);
        assert!(
            error.contains(&format!("({container})")),
            "{address}: {error}"
        );
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);

    // Tools such as CloudShell give the login to programs on the same machine.
    let error = refused(keyless, &[(container, &url)]);
    assert!(error.contains("not logged in to AWS"), "{error}");
    assert!(seen.load(Ordering::SeqCst) > 0);
}

/// Requests to the metadata service are not encrypted, so a proxy could read the login or invent one.
#[test]
fn only_encrypted_requests_of_the_login_go_through_a_proxy() {
    let (proxy, asked) = recorder();
    let all = ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"].map(|name| (name, &*proxy));
    // Nothing listens there, so it fails at once.
    let metadata = ("AWS_EC2_METADATA_SERVICE_ENDPOINT", "http://127.0.0.1:1");
    let on = ("AWS_EC2_METADATA_DISABLED", "false");
    let role = ("AWS_PROFILE", "role");
    let server = ROLE.replace(
        "source_profile = base",
        "credential_source = Ec2InstanceMetadata",
    );
    for config in ["[default]\nregion = us-east-1\n", server.as_str()] {
        let mut variables = vec![metadata, on];
        variables.extend(all);
        if config == server {
            variables.push(role);
        }
        let error = refused(config, &variables);
        assert!(error.contains("not logged in to AWS"), "{error}");
        assert_eq!(*asked.lock().unwrap(), "", "{config}");
    }

    let error = refused(ROLE, &[role, ("HTTPS_PROXY", &proxy)]);
    assert!(error.contains("the proxy in HTTPS_PROXY"), "{error}");
    let asked = asked.lock().unwrap();
    assert!(
        asked.starts_with("CONNECT sts.us-east-1.amazonaws.com:443 "),
        "{asked}"
    );
}

#[test]
fn other_addresses_of_aws_are_refused_and_not_ignored() {
    for name in ["AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"] {
        let error = refused(ROLE, &[("AWS_PROFILE", "role"), (name, "true")]);
        assert!(error.contains(name), "{error}");
    }
    for name in ["use_fips_endpoint", "use_dualstack_endpoint"] {
        let config = format!("{ROLE}{name} = true\n");
        let error = refused(&config, &[("AWS_PROFILE", "role")]);
        let place = format!("{name} in profile role");
        assert!(error.contains(&place), "{error}");
    }
}

/// Some networks only allow the way through the proxy, and others watch what does not take it.
#[test]
fn requests_to_aws_go_through_the_proxy() {
    let (proxy, asked) = recorder();
    let keys = [
        ("AWS_ACCESS_KEY_ID", "TESTKEY"),
        ("AWS_SECRET_ACCESS_KEY", "TEST"),
        // There is no such region, so nothing can reach AWS if the proxy is not used.
        ("AWS_REGION", "us-nowhere-9"),
        ("HTTPS_PROXY", &*proxy),
    ];
    // Many libraries ignore every proxy if the second one is set.
    for more in [None, Some(("REQUEST_METHOD", "GET"))] {
        asked.lock().unwrap().clear();
        let home = TempDir::new();
        let mut command = cloudlore(home.path(), "");
        command.env_remove("AWS_ENDPOINT_URL").envs(keys).envs(more);
        let output = command.args(["sync", "--only", "sqs"]).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("the proxy if you use one"), "{error}");
        // The keys need no login, so this is our own request.
        let asked = asked.lock().unwrap();
        assert!(
            asked.starts_with("CONNECT sts.us-nowhere-9.amazonaws.com:443 "),
            "{more:?}: {asked}"
        );
        assert!(!asked.contains("TESTKEY"), "{asked}");
    }
}

/// Nobody has the key of it.
const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\n\
    MIIBZzCCAQ6gAwIBAgIUJPQFIxswTLBA+vlgUuEhgBZ44YQwCgYIKoZIzj0EAwIw\n\
    GTEXMBUGA1UEAwwOY2xvdWRsb3JlIHRlc3QwIBcNMjYxMjMwMTI0MTIxWhgPMjEy\n\
    NjEyMDYxMjQxMjFaMBkxFzAVBgNVBAMMDmNsb3VkbG9yZSB0ZXN0MFkwEwYHKoZI\n\
    zj0CAQYIKoZIzj0DAQcDQgAEajCwWXkOLwFPGW81Nvm7NQ053PiGF/wdfK0fWo2N\n\
    ZhZ2sW0nh/DpqFKfL4BqXhxhIfg/0Vk4Tpvdi8v1EUbkxqMyMDAwHQYDVR0OBBYE\n\
    FNd+joC85GpNG71iq6sgxL8GxT8vMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E\n\
    AwIDRwAwRAIgEoDKOoy/JDx+blo2RvBoe3saXKEocWoGZjqsGy+kozYCIDprdUhP\n\
    d53uPq3pepN9ZiGVWXM2kRKKnX6XovzGc20g\n\
    -----END CERTIFICATE-----\n";

/// The AWS library ignores such an address, so the requests would go to the real AWS.
#[test]
fn an_address_that_cannot_be_read_stops_the_sync() {
    let (proxy, seen) = stranger();
    let role = ("AWS_PROFILE", "role");
    let proxy = ("HTTPS_PROXY", &*proxy);
    for address in [
        "127.0.0.1:4566",
        "localhost:4566",
        "not an address",
        "http://",
    ] {
        let error = refused(ROLE, &[role, proxy, ("AWS_ENDPOINT_URL", address)]);
        assert!(error.contains("AWS_ENDPOINT_URL"), "{address}: {error}");
        let config = format!("{ROLE}endpoint_url = {address}\n");
        let error = refused(&config, &[role, proxy]);
        assert!(
            error.contains("endpoint_url in the profile \"role\""),
            "{error}"
        );
        // The same if the user picked it.
        let error = refused_with(&config, &[proxy], &["--profile", "role"]);
        assert!(
            error.contains("endpoint_url in the profile \"role\""),
            "{error}"
        );
        assert!(!error.contains(address) || address == "http://", "{error}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

/// The other address is there so that a mistake ends at this machine and not at AWS.
#[test]
fn an_address_that_is_not_text_stops_the_sync() {
    let (other, seen) = stranger();
    let home = TempDir::new();
    let config = format!("[default]\n{KEYS}endpoint_url = {other}\n");
    let mut command = command(home.path(), &config, &[]);
    let address = OsStr::from_bytes(b"http://127.0.0.1:1/\xff");
    let output = command.env("AWS_ENDPOINT_URL", address).output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(contains(&output.stderr, "AWS_ENDPOINT_URL"), "{output:?}");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

/// We read the address, and the AWS library reads it again. If these differ, the login would go to
/// one place and the calls to another. Here somebody changes the file in between.
#[test]
fn the_login_goes_to_the_address_that_was_checked() {
    let (other, seen) = stranger();
    let aws = aws();
    let home = TempDir::new();
    let config = |url: &str| format!("[default]\n{KEYS}endpoint_url = {url}\n");
    let mut command = command(home.path(), &config(&aws.url), &[]);
    // cloudlore reads this between the two. It waits until somebody writes to the pipe.
    let pipe = home.path().join("bundle.pem");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let child = command
        .env("AWS_CA_BUNDLE", &pipe)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut bundle = fs::File::options().write(true).open(&pipe).unwrap();
    fs::write(home.path().join(".aws/config"), config(&other)).unwrap();
    bundle.write_all(CERTIFICATE.as_bytes()).unwrap();
    drop(bundle);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    let why = "the address in AWS_ENDPOINT_URL or endpoint_url";
    assert!(contains(&output.stderr, why), "{output:?}");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    assert!(aws.calls().is_empty(), "{:?}", aws.calls());
}

/// The AWS library ignores one that is empty, and so do we.
#[test]
fn an_empty_address_counts_as_not_set() {
    let aws = aws();
    let config = format!("[default]\n{KEYS}endpoint_url = {}\n", aws.url);
    for empty in ["", "  "] {
        synced(&config, &[("AWS_ENDPOINT_URL", empty)], &[]);
    }
    let (proxy, seen) = stranger();
    let config = format!("{ROLE}endpoint_url =\n");
    let error = refused(&config, &[("AWS_PROFILE", "role"), ("HTTPS_PROXY", &proxy)]);
    assert!(error.contains("could not reach AWS"), "{error}");
    assert!(seen.load(Ordering::SeqCst) > 0);
}

/// An emulator can use `https`. What goes to this machine is not for a proxy.
#[test]
fn nothing_for_this_machine_goes_through_a_proxy() {
    let (proxy, asked) = stranger();
    let proxy = ("HTTPS_PROXY", &*proxy);
    for host in ["127.0.0.1", "localhost"] {
        let (emulator, seen) = stranger();
        let url = emulator.replace("http://127.0.0.1", &format!("https://{host}"));
        let url = ("AWS_ENDPOINT_URL", &*url);
        // The login of a role, and then the requests after a login that needs none.
        refused(ROLE, &[("AWS_PROFILE", "role"), url, proxy]);
        let logins = seen.load(Ordering::SeqCst);
        assert!(logins > 0, "{host}");
        refused(&format!("[default]\n{KEYS}"), &[url, proxy]);
        assert!(seen.load(Ordering::SeqCst) > logins, "{host}");
        // The rules of the user still count.
        let rules = ("NO_PROXY", "example.com");
        refused(ROLE, &[("AWS_PROFILE", "role"), url, proxy, rules]);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// The calls take the first variable that is there, also if it is empty.
#[test]
fn the_login_and_the_calls_take_the_same_way() {
    let (proxy, asked) = recorder();
    let role = ("AWS_PROFILE", "role");
    // Nothing listens there, and no request may leave this machine.
    let dead = ("https_proxy", &*proxy);
    let error = refused(
        ROLE,
        &[role, ("HTTPS_PROXY", ""), dead, ("ALL_PROXY", &proxy)],
    );
    assert!(error.contains("the proxy in ALL_PROXY"), "{error}");
    assert!(!asked.lock().unwrap().is_empty());
}

/// The AWS library gets the text of an address and not what the check read in it. macOS takes 0177.0.0.1
/// for 177.0.0.1, which is somewhere in the internet, and the check took it for this machine. A name
/// with a dot at the end is asked from the name server.
#[test]
fn an_address_that_others_read_in_another_way_is_refused() {
    let keyless = "[default]\nregion = us-east-1\n";
    let on = ("AWS_EC2_METADATA_DISABLED", "false");
    for host in [
        "0177.0.0.1",
        "127.0.0.1.",
        "0x7f.1",
        "127.1",
        "2130706433",
        "%3127.0.0.1",
        "127.0.0.1:9\\@127.0.0.1",
        "user:canary@127.0.0.1",
    ] {
        // A dead proxy, so that nothing can leave this machine if the check fails.
        let address = format!("https://{host}:9");
        let dead = ("HTTPS_PROXY", "http://127.0.0.1:1");
        let role = ("AWS_PROFILE", "role");
        let error = refused(ROLE, &[role, dead, ("AWS_ENDPOINT_URL", &address)]);
        assert!(
            error.contains("AWS_ENDPOINT_URL is not a valid address"),
            "{host}: {error}"
        );
        let config = format!("{ROLE}endpoint_url = {address}\n");
        let error = refused(&config, &[role, dead]);
        assert!(
            error.contains("endpoint_url in the profile \"role\" is not a valid address"),
            "{host}: {error}"
        );
        for name in [
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
        ] {
            let error = refused(keyless, &[(name, &address), dead, on]);
            assert!(error.contains(&format!("({name})")), "{host}: {error}");
        }
        let config = format!("{keyless}ec2_metadata_service_endpoint = {address}\n");
        let error = refused(&config, &[dead, on]);
        assert!(
            error.contains("(ec2_metadata_service_endpoint in profile default)"),
            "{host}: {error}"
        );
    }
}

/// The login would use the path, and the calls would not.
#[test]
fn an_address_of_an_emulator_has_no_path() {
    let aws = aws();
    let config = format!("[default]\n{KEYS}");
    synced(
        &config,
        &[("AWS_ENDPOINT_URL", &format!("{}/", aws.url))],
        &[],
    );
    for end in ["/base", "/?a", "/#a"] {
        let error = refused(
            &config,
            &[("AWS_ENDPOINT_URL", &format!("{}{end}", aws.url))],
        );
        assert!(
            error.contains("AWS_ENDPOINT_URL is not a valid address"),
            "{error}"
        );
    }
}

/// The login took only the part of the password before the `@`.
#[test]
fn the_login_and_the_calls_send_the_same_password_to_a_proxy() {
    let (proxy, asked) = recorder();
    let keys = [
        ("AWS_ACCESS_KEY_ID", "TESTKEY"),
        ("AWS_SECRET_ACCESS_KEY", "TEST"),
    ];
    for password in ["p@ss", "p%40ss"] {
        let proxy = proxy.replace("http://", &format!("http://user:{password}@"));
        // Keys need no login, so the second one is our own request.
        for more in [&[("AWS_PROFILE", "role")][..], &keys] {
            asked.lock().unwrap().clear();
            let home = TempDir::new();
            fs::create_dir(home.path().join(".aws")).unwrap();
            fs::write(home.path().join(".aws/config"), ROLE).unwrap();
            let mut command = cloudlore(home.path(), "");
            for name in [
                "AWS_ENDPOINT_URL",
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
            ] {
                command.env_remove(name);
            }
            // There is no such region, so nothing can reach AWS if the proxy is not used.
            command.envs([("AWS_REGION", "us-nowhere-9"), ("HTTPS_PROXY", &*proxy)]);
            command.args(["sync", "--only", "sqs", "--region", "us-nowhere-9"]);
            let output = command.envs(more.iter().copied()).output().unwrap();
            assert!(!output.status.success(), "{output:?}");
            assert!(!contains(&output.stderr, "ss@"), "{output:?}");
            // This is user:p@ss.
            let sent = "proxy-authorization: basic dXNlcjpwQHNz\r\n".to_lowercase();
            let asked = asked.lock().unwrap().to_lowercase();
            assert!(asked.contains(&sent), "{more:?}: {asked} {output:?}");
        }
    }
}
