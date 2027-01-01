//! What is refused before a request leaves, and what the errors of AWS mean.

use super::*;

/// The region of a bucket comes from an answer.
#[test]
fn only_the_region_that_was_chosen_is_shown() {
    let own = "eu-west-1";
    assert_eq!(shown_region(false, own, own), own);
    assert_eq!(shown_region(true, own, own), "global");
    assert_eq!(shown_region(false, "canary", own), "another region");
}

#[test]
fn only_this_machine_can_replace_aws() {
    for address in [
        "http://127.0.0.1:9297",
        "https://localhost:1",
        "HTTP://LocalHost/",
    ] {
        assert!(local(address).is_ok(), "{address}");
    }
    for address in [
        "https://example.com",
        "https://127.0.0.1.example.com",
        "https://localhost.example.com",
        "https://127.0.0.1@example.com",
        "http://0.0.0.0:1",
        // The system can read these as another machine, or ask a name server.
        "http://0177.0.0.1:1",
        "http://127.0.0.1.:1",
        "http://127.1:1",
        // As long as the plain one
        "http://0177.0.01:1",
        "http://127.0x0.1",
        "http://2130706433",
        "http://%6cocalhost",
        "http://localhost\\@example.com",
        "http://localhost:80\\@example.com",
        "http://local\thost",
        "http:localhost",
        "http://user@localhost",
        " http://localhost",
        "http://localhost:1 ",
        "ftp://localhost",
        "localhost:9297",
        "",
    ] {
        assert!(local(address).is_err(), "{address}");
    }
}

fn local(address: &str) -> Result<Endpoint, EndpointError> {
    Endpoint::local(address, "AWS_ENDPOINT_URL", Certificates::default())
}

/// The AWS library would panic with the second one.
#[test]
fn only_certificates_that_work_are_taken() {
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for pem in ["", broken, "-----BEGIN CERTIFICATE-----\n?"] {
        assert!(Certificates::read(pem.as_bytes()).is_err(), "{pem}");
    }
}

#[test]
fn a_wrong_region_is_named_and_escaped() {
    for name in ["eu-west-1", "ap-southeast-14", "il-central-1"] {
        assert_eq!(check_region_name(name), Ok(()));
    }
    for name in [
        "",
        "eu-west1",
        "eu-west",
        "west-1",
        "EU-WEST-1",
        "a.b-c-1",
        "eu--1",
        "1-2-3",
    ] {
        let error = check_region_name(name).unwrap_err().to_string();
        assert!(error.starts_with(&format!("\"{name}\" is not")), "{error}");
    }
    let error = check_region_name("eu\u{1b}[2J\u{202e}-west-1").unwrap_err();
    assert!(
        !error.to_string().contains(['\u{1b}', '\u{202e}']),
        "{error}"
    );
    let error = check_region_name("cn-north-1").unwrap_err().to_string();
    assert!(
        error.contains("\"cn-north-1\" belongs to AWS China"),
        "{error}"
    );
}

fn aws() -> Endpoint {
    Endpoint::Aws {
        certificates: Certificates::default(),
    }
}

#[expect(
    clippy::unwrap_in_result,
    reason = "only the error of the client is tested"
)]
fn client(endpoint: Endpoint, region: &str) -> Result<Client, CallError> {
    let list = include_str!("../../../../testdata/allowlist.toml");
    let credentials = Credentials::new("test", "test", None, None, "test");
    Client::new(
        Allowlist::for_tests(list).unwrap(),
        endpoint,
        credentials,
        region,
    )
}

/// macOS lets a program open 256 files and connections, and regions are read at the same time.
#[test]
fn all_regions_share_one_limit_for_requests() {
    let first = client(local("http://127.0.0.1:1").unwrap(), "us-east-1").unwrap();
    let second = first.in_region("eu-west-1").unwrap();
    assert!(Arc::ptr_eq(&first.in_flight, &second.in_flight));
    assert_eq!(first.in_flight.available_permits(), 60);
}

/// Missing one means that every later call fails too, and that each counts as a gap.
#[test]
fn every_way_to_refuse_a_login_counts() {
    let is_ended = |code: &str| {
        let error = CallError::Aws {
            code: code.to_owned(),
            status: 400,
        };
        error.is_login_problem()
    };
    for code in [
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "InvalidAccessKeyId",
        // What EC2 says.
        "AuthFailure",
    ] {
        assert!(is_ended(code), "{code}");
    }
    for code in [
        "AccessDenied",
        "UnauthorizedOperation",
        "Throttling",
        "RequestLimitExceeded",
    ] {
        assert!(!is_ended(code), "{code}");
    }
}

#[test]
fn a_missing_permission_is_told_apart_from_other_errors() {
    let aws = |code: &str| CallError::Aws {
        code: code.to_owned(),
        status: 400,
    };
    for denied in [
        aws("AccessDenied"),
        aws("AccessDeniedException"),
        aws("UnauthorizedOperation"),
        aws("AuthorizationError"),
        CallError::Status(403),
    ] {
        assert!(denied.is_denied(), "{denied}");
    }
    for other in [
        aws("ValidationError"),
        CallError::Status(404),
        CallError::Status(500),
        CallError::Unreadable,
    ] {
        assert!(!other.is_denied(), "{other}");
    }
}

#[test]
fn all_forms_of_throttling_are_recognized() {
    let aws = |code: &str, status| CallError::Aws {
        code: code.to_owned(),
        status,
    };
    for throttled in [
        aws("Anything", 429),
        aws("ThrottlingException", 400),
        aws("Throttling", 400),
        aws("RequestLimitExceeded", 503),
        aws("TooManyRequestsException", 400),
        aws("SlowDown", 503),
        // What Kinesis and Firehose say.
        aws("LimitExceededException", 400),
        // The rest of the list that AWS has for its own SDKs.
        aws("ThrottledException", 400),
        aws("RequestThrottledException", 400),
        aws("RequestThrottled", 400),
        aws("EC2ThrottledException", 400),
        aws("ProvisionedThroughputExceededException", 400),
        aws("TransactionInProgressException", 400),
        aws("PriorRequestNotComplete", 400),
        aws("BandwidthLimitExceeded", 400),
        CallError::Status(429),
    ] {
        assert!(throttled.is_throttling(), "{throttled}");
    }
    for other in [
        aws("ValidationError", 400),
        CallError::Status(400),
        CallError::Status(500),
        CallError::Unreadable,
    ] {
        assert!(!other.is_throttling(), "{other}");
    }
}

#[test]
fn errors_are_sorted_by_what_to_do_next() {
    let aws = |code: &str, status| CallError::Aws {
        code: code.to_owned(),
        status,
    };
    // The error, then: is the resource gone, is the input wrong, is it worth another try.
    for (error, expected) in [
        (aws("NoSuchBucket", 404), (true, true, false)),
        (aws("ResourceNotFoundException", 400), (true, true, false)),
        (aws("WAFNonexistentItemException", 400), (true, true, false)),
        (aws("RequestTimeout", 400), (false, false, true)),
        (aws("NotFound", 500), (false, false, true)),
        (aws("ValidationError", 400), (false, true, false)),
        (aws("InternalError", 500), (false, false, true)),
        (aws("AccessDenied", 403), (false, false, false)),
        (aws("Throttling", 400), (false, false, true)),
        (aws("ExpiredToken", 400), (false, false, false)),
        (CallError::Status(499), (false, false, false)),
        (CallError::Status(500), (false, false, true)),
        (CallError::Network("timeout"), (false, false, true)),
        (CallError::Unreadable, (false, false, false)),
    ] {
        let found = (
            error.is_gone(),
            error.is_about_the_input(),
            error.is_temporary(),
        );
        assert_eq!(found, expected, "{error}");
    }
}

/// S3 refuses requests without the hash of the body.
#[test]
fn only_s3_gets_the_hash_of_the_body() {
    let place = Place {
        account: "",
        region: "us-east-1",
    };
    let url = Url::parse("https://x.amazonaws.com/").unwrap();
    let keys = Credentials::new("test", "test", None, None, "test");
    for (name, wanted) in [("s3", true), ("route53", false), ("sqs", false)] {
        let service = &crate::Plan::load(name).unwrap()[0].service;
        let route = (name != "sqs").then_some("GET /");
        let request = format::request(&service.protocol, "List", route, &Map::new()).unwrap();
        let headers = Client::sign(&keys, service, place, &url, &request).unwrap();
        let hashed = headers
            .iter()
            .any(|(name, _)| name == "x-amz-content-sha256");
        assert_eq!(hashed, wanted, "{name}");
    }
}

#[test]
fn the_test_allowlist_never_works_with_aws() {
    assert_eq!(
        client(aws(), "us-east-1").err(),
        Some(CallError::TestAllowlist)
    );
}

/// Outside of tests, nothing is ever sent without encryption, even to this machine.
#[tokio::test]
async fn aws_is_only_asked_over_https() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    let credentials = Credentials::new("test", "test", None, None, "test");
    let list = Allowlist::built_in().unwrap();
    let client = Client::new(list, aws(), credentials, "us-east-1").unwrap();
    let request = client.http.get(address).timeout(Duration::from_secs(1));
    assert!(request.send().await.unwrap_err().is_builder());
    assert!(server.accept().is_err());
}

/// Otherwise the sync would wait for it forever.
#[tokio::test]
async fn a_server_that_never_answers_does_not_stop_the_sync() {
    use std::io::Read;
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", silent.local_addr().unwrap());
    let (asked, was_asked) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = silent.accept().unwrap();
        let _ = stream.read(&mut [0; 1024]);
        asked.send(()).unwrap();
        // Until the client hangs up.
        while stream.read(&mut [0; 1024]).is_ok_and(|size| size > 0) {}
    });
    let client = client(local(&url).unwrap(), "us-east-1").unwrap();
    let request = tokio::spawn(client.http.get(&url).send());
    was_asked.await.unwrap();
    // From here on the clock jumps to the next time limit instead of waiting for it.
    tokio::time::pause();
    let result = tokio::time::timeout(LIMITS.total * 10, request).await;
    let result = result.expect("no time limit for a request").unwrap();
    assert!(result.unwrap_err().is_timeout());
}

#[tokio::test]
async fn a_region_from_an_answer_cannot_change_the_host() {
    let local = local("http://127.0.0.1:1").unwrap();
    let client = client(local, "us-east-1").unwrap();
    let plan = &crate::Plan::load("sqs").unwrap()[0];
    for region in ["", "evil.com/", "us-east-1.evil.com", "US", "a@b"] {
        let place = Place {
            account: "111122223333",
            region,
        };
        let call = &plan.list[0].call;
        let answer = client.call(&plan.service, call, place, &Map::new()).await;
        assert_eq!(answer, Err(CallError::Region), "{region}");
    }
}

#[test]
fn other_partitions_are_refused() {
    let local = local("http://127.0.0.1:1").unwrap();
    for region in [
        "cn-north-1",
        "us-gov-west-1",
        "us-iso-east-1",
        "us-isob-east-1",
        "us-isof-south-1",
        "eu-isoe-west-1",
        "eusc-de-east-1",
    ] {
        let error = client(local.clone(), region).err();
        assert_eq!(error, Some(CallError::Partition), "{region}");
    }
}

#[test]
fn every_plan_only_goes_to_aws() {
    let place = Place {
        account: "111122223333",
        region: "eu-west-1",
    };
    let mut hosts = Vec::new();
    for service in crate::available_services() {
        for plan in crate::Plan::load(service).unwrap() {
            hosts.push(aws_host(&plan.service, place).unwrap());
        }
    }
    hosts.push(aws_host(&Service::tag().unwrap(), place).unwrap());
    assert!(hosts.contains(&"sqs.eu-west-1.amazonaws.com".to_owned()));
    assert!(hosts.contains(&"111122223333.s3-control.us-east-1.amazonaws.com".to_owned()));

    let mut service = Service::sts().unwrap();
    for host in [
        "evil.com",
        "evil.com/.amazonaws.com",
        "a@evil.com?.amazonaws.com",
        "amazonaws.com.evil.com",
        "evilamazonaws.com",
    ] {
        service.host = host.into();
        assert!(aws_host(&service, place).is_err(), "{host}");
    }
}

#[test]
fn the_region_cannot_change_the_host() {
    let local = local("http://127.0.0.1:1").unwrap();
    for region in ["", "evil.com/", "us-east-1.evil.com", "US", "a@b"] {
        assert_eq!(
            client(local.clone(), region).err(),
            Some(CallError::Region),
            "{region}"
        );
    }
}

/// Sends the parts of one answer with a pause before each. Then closes the connection.
fn server(parts: Vec<(u64, Vec<u8>)>) -> Endpoint {
    use std::io::{Read, Write};
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in server.incoming() {
            let (mut stream, parts) = (stream.unwrap(), parts.clone());
            std::thread::spawn(move || {
                let _ = stream.read(&mut [0; 10_000]);
                for (pause, part) in parts {
                    std::thread::sleep(Duration::from_millis(pause));
                    // The client may have hung up.
                    let _ = stream.write_all(&part);
                }
            });
        }
    });
    local(&address).unwrap()
}

/// Sends one request, without another try.
async fn ask(endpoint: Endpoint, limits: Limits) -> Result<Value, CallError> {
    let list = include_str!("../../../../testdata/allowlist.toml");
    let list = Allowlist::for_tests(list).unwrap();
    let credentials = Credentials::new("test", "test", None, None, "test");
    let keys = Keys::from(credentials.clone());
    let client = Client::with_limits(list, endpoint, keys, "us-east-1", limits).unwrap();
    let plan = &crate::Plan::load("sqs").unwrap()[0];
    let call = &plan.list[0].call;
    let approved = client.allowlist.check("sqs", &call.name, None).unwrap();
    let place = Place {
        account: "111122223333",
        region: "us-east-1",
    };
    let sent = client.send(
        &credentials,
        &plan.service,
        approved,
        call,
        place,
        &call.input,
    );
    sent.await
}

const HEAD: &[u8] = b"HTTP/1.1 200 X\r\ncontent-length: 7\r\nconnection: close\r\n\r\n";

/// A large answer on a slow line is fine, but nothing may take for ever.
#[tokio::test]
async fn an_answer_may_be_slow_as_long_as_more_of_it_comes() {
    let limits = |silence, total| Limits {
        silence: Duration::from_millis(silence),
        total: Duration::from_millis(total),
        bytes: 100,
    };
    let part = |text: &str| (400, text.as_bytes().to_vec());
    let parts = vec![
        (0, HEAD.to_vec()),
        part("{"),
        part("  "),
        part("  "),
        part(" }"),
    ];
    let slow = || server(parts.clone());
    assert!(ask(slow(), limits(5_000, 20_000)).await.is_ok());
    let late = Err(CallError::Network("AWS took too long to answer"));
    assert_eq!(ask(slow(), limits(100, 20_000)).await, late);
    assert_eq!(ask(slow(), limits(5_000, 600)).await, late);
    let never = server(vec![(60_000, Vec::new())]);
    assert_eq!(ask(never, limits(100, 20_000)).await, late);
}

#[tokio::test]
async fn an_answer_that_is_too_large_is_not_read_to_its_end() {
    let megabyte = vec![b' '; 1024 * 1024];
    for status in ["200", "500"] {
        // Without a length, so that nobody can know it before.
        let head = format!("HTTP/1.1 {status} X\r\nconnection: close\r\n\r\n");
        let mut parts = vec![(0, head.into_bytes())];
        parts.extend((0..50).map(|_| (0, megabyte.clone())));
        let limits = Limits {
            bytes: 2 * 1024 * 1024,
            ..LIMITS
        };
        let error = ask(server(parts), limits).await.unwrap_err();
        assert_eq!(error, CallError::TooLarge(2));
        assert!(!error.is_temporary() && !error.is_no_answer());
    }
}
