//! Where the keys of a login come from, and what must not get in between.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::thread;

use super::{ROLE, aws, refused, stranger, synced};

const KEYLESS: &str = "[default]\nregion = us-east-1\n";
const CONTAINER: &str = "AWS_CONTAINER_CREDENTIALS_FULL_URI";

/// Hands out the keys that `FakeAws` takes, as a container does.
fn container() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/keys", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 1024]);
            let keys = r#"{"AccessKeyId":"TESTKEY","SecretAccessKey":"TEST","Token":"TESTSESSION","Expiration":"2099-01-01T00:00:00Z"}"#;
            let length = keys.len();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{keys}"
            );
        }
    });
    url
}

/// The answer has the keys, and it is not encrypted. So a proxy could read them, or hand out others.
#[test]
fn keys_from_a_container_never_go_through_a_proxy() {
    let (aws, container) = (aws(), container());
    let (proxy, asked) = stranger();
    let mut variables = vec![(CONTAINER, &*container), ("AWS_ENDPOINT_URL", &*aws.url)];
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        variables.push((name, &*proxy));
        synced(KEYLESS, &variables, &[]);
        assert_eq!(asked.load(Ordering::SeqCst), 0, "{name}");
        variables.pop();
    }
}

/// Only the whole name `localhost` is this machine.
#[test]
fn a_name_that_ends_like_this_machine_is_another_one() {
    for host in ["evillocalhost", "evil.localhost", "localhost.example.com"] {
        let address = format!("http://{host}/keys");
        let error = refused(KEYLESS, &[(CONTAINER, &address)]);
        assert!(error.contains(&format!("({CONTAINER})")), "{host}: {error}");
        let config = format!("{KEYLESS}ec2_metadata_service_endpoint = http://{host}\n");
        let error = refused(&config, &[("AWS_EC2_METADATA_DISABLED", "false")]);
        assert!(error.contains("ec2_metadata_service_endpoint"), "{error}");
    }
}

/// The AWS library would send the login of the base profile there.
#[test]
fn an_address_in_the_profile_that_lends_its_login_is_refused() {
    let (url, seen) = stranger();
    let address = format!("endpoint_url = {url}\n[profile role]");
    let config = ROLE.replace("[profile role]", &address);
    let error = refused(&config, &[("AWS_PROFILE", "role")]);
    assert!(
        error.contains("\"endpoint_url\" in profile base"),
        "{error}"
    );
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}
