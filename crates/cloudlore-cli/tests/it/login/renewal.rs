//! New keys when the old ones end during a sync.

use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::command;
use crate::common::{FakeAws, TempDir, contains, everything};

const ARN: &str = "arn:aws:sts::111122223333:assumed-role/reader/first";
const ID: &str = "AROAREADER:first";

/// A status and a body.
type Answer = (u16, String);

fn caller(arn: &str, id: &str) -> Answer {
    let account = arn.split(':').nth(4).unwrap();
    let who = format!("<Account>{account}</Account><Arn>{arn}</Arn><UserId>{id}</UserId>");
    let result = format!("<GetCallerIdentityResult>{who}</GetCallerIdentityResult>");
    let answer = format!("<GetCallerIdentityResponse>{result}</GetCallerIdentityResponse>");
    (200, answer)
}

/// What AWS says about keys that ended.
fn ended(call: &str) -> Answer {
    if call == "GetCallerIdentity" {
        let code = "<Error><Code>ExpiredToken</Code></Error>";
        (403, format!("<ErrorResponse>{code}</ErrorResponse>"))
    } else {
        (400, json!({"__type": "ExpiredTokenException"}).to_string())
    }
}

/// 30 queues, so that many requests are on their way at the same time.
#[expect(
    clippy::unwrap_in_result,
    reason = "a broken request must fail the test"
)]
fn queues(call: &str, input: &Value) -> Option<Answer> {
    let answer = match call {
        "ListQueues" => {
            let url = |n| format!("https://sqs.us-east-1.amazonaws.com/111122223333/q{n}");
            json!({"QueueUrls": (0..30).map(url).collect::<Vec<_>>()})
        }
        "GetQueueAttributes" => {
            let name = input["QueueUrl"].as_str().unwrap().rsplit('/').next();
            let arn = format!("arn:aws:sqs:us-east-1:111122223333:{}", name.unwrap());
            json!({"Attributes": {"QueueArn": arn}})
        }
        "GetResources" => return None,
        _ => json!({}),
    };
    Some((200, answer.to_string()))
}

/// The time in so many seconds, such as `2027-01-01T00:00:00Z`.
pub(super) fn time_in(seconds: u64) -> String {
    let now = SystemTime::now() + Duration::from_secs(seconds);
    let mut left = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let is_leap =
        |year: u64| year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400);
    let in_year = |year| (365 + u64::from(is_leap(year))) * 86400;
    let mut year = 1970;
    while left >= in_year(year) {
        left -= in_year(year);
        year += 1;
    }
    let days = [
        31,
        28 + u64::from(is_leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
    ];
    let mut month = 1;
    for days in days {
        if left < days * 86400 {
            break;
        }
        left -= days * 86400;
        month += 1;
    }
    let (day, hour) = (left / 86400 + 1, left / 3600 % 24);
    let (minute, second) = (left / 60 % 60, left % 60);
    format!("{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// A profile with a program that gives other keys each time. The `n`th ones have the session token
/// `TESTSESSION-n`, and the first ones end at `end`. `more` comes before the others.
fn program(home: &Path, end: &str, more: &str) -> String {
    let script = format!(
        "echo run >> {home}/runs\n\
         n=$(grep -c run {home}/runs)\n\
         end={end}\n\
         if [ $n -gt 1 ]; then end=2099-01-01T00:00:00Z; {more}\nfi\n\
         echo '{{\"Version\": 1, \"AccessKeyId\": \"TESTKEY\", \"SecretAccessKey\": \"TESTSECRETKEY\",\
         \"SessionToken\": \"TESTSESSION-'$n'\", \"Expiration\": \"'$end'\"}}'\n",
        home = home.display(),
    );
    fs::write(home.join("keys.sh"), script).unwrap();
    let home = home.display();
    format!("[default]\nregion = us-east-1\ncredential_process = sh {home}/keys.sh\n")
}

/// How often the program was asked.
fn runs(home: &Path) -> usize {
    fs::read_to_string(home.join("runs"))
        .unwrap()
        .lines()
        .count()
}

struct Synced {
    is_good: bool,
    says: String,
    home: TempDir,
}

/// Runs a sync, and checks that no key is anywhere.
fn sync(aws: &FakeAws, home: TempDir, config: &str) -> Synced {
    let url = ("AWS_ENDPOINT_URL", &*aws.url);
    let mut command = command(home.path(), config, &[url]);
    let output = command
        .args(["--region", "us-east-1", "--verbose"])
        .output()
        .unwrap();
    let all = [output.stdout, output.stderr].concat();
    let mut seen = all.clone();
    if home.path().join("out").exists() {
        seen.extend(everything(&home.path().join("out")));
    }
    assert!(!contains(&seen, "TESTSESSION") && !contains(&seen, "TESTSECRET"));
    Synced {
        is_good: output.status.success(),
        says: String::from_utf8(all).unwrap(),
        home,
    }
}

/// Answers `caller` for the second keys. The first ones end after the first ten questions about a queue.
fn ends_halfway(second: fn() -> Answer) -> FakeAws {
    let asked = Mutex::new(0);
    FakeAws::start_with_keys(move |token, call, input| {
        let mut asked = asked.lock().unwrap();
        *asked += usize::from(call == "GetQueueAttributes");
        match (token, call) {
            ("testsession-1", call) if *asked > 10 => Some(ended(call)),
            ("testsession-1", "GetCallerIdentity") => Some(caller(ARN, ID)),
            (_, "GetCallerIdentity") => Some(second()),
            _ => queues(call, input),
        }
    })
}

const NEVER: &str = "2099-01-01T00:00:00Z";

#[test]
fn a_login_that_ends_is_renewed_once_and_the_sync_goes_on() {
    // Most tools give each session another name.
    let aws = ends_halfway(|| {
        let arn = "arn:aws:sts::111122223333:assumed-role/reader/second";
        caller(arn, "AROAREADER:second")
    });
    let home = TempDir::new();
    let config = program(home.path(), NEVER, "");
    let synced = sync(&aws, home, &config);
    assert!(synced.is_good, "{}", synced.says);
    assert!(
        synced.says.contains("Done: 30 resources, 0 gaps"),
        "{}",
        synced.says
    );
    assert_eq!(runs(synced.home.path()), 2);
    let calls = aws.calls();
    let asked = calls.iter().filter(|call| *call == "GetCallerIdentity");
    assert_eq!(asked.count(), 2, "{calls:?}");
}

#[test]
fn keys_that_end_soon_are_renewed_before_aws_refuses_them() {
    let aws = FakeAws::start_with_keys(|token, call, input| match (token, call) {
        (_, "GetCallerIdentity") => Some(caller(ARN, ID)),
        ("testsession-1", _) => panic!("{call} with old keys"),
        _ => queues(call, input),
    });
    let home = TempDir::new();
    let config = program(home.path(), &time_in(90), "");
    let synced = sync(&aws, home, &config);
    assert!(
        synced.says.contains("Done: 30 resources"),
        "{}",
        synced.says
    );
    assert_eq!(runs(synced.home.path()), 2);
}

/// Otherwise one copy would have parts of two accounts.
#[test]
fn new_keys_of_another_account_or_role_stop_the_sync() {
    let others: [fn() -> Answer; 4] = [
        || caller("arn:aws:sts::999999999999:assumed-role/reader/first", ID),
        || caller("arn:aws:sts::111122223333:assumed-role/admin/first", ID),
        // Somebody deleted the role and made it again.
        || caller(ARN, "AROAANOTHER:first"),
        || caller("arn:aws:iam::111122223333:user/reader", ID),
    ];
    for other in others {
        let aws = ends_halfway(other);
        let home = TempDir::new();
        let config = program(home.path(), NEVER, "");
        let synced = sync(&aws, home, &config);
        assert!(!synced.is_good);
        let why = "the AWS login is now of another account, role or user";
        assert!(synced.says.contains(why), "{}", synced.says);
        assert!(!synced.home.path().join("out").exists());
        assert_eq!(runs(synced.home.path()), 2);
    }
}

/// Without that, each request would ask again until it gives up, and the copy would be full of gaps.
#[test]
fn a_sync_stops_if_aws_does_not_say_whose_the_new_keys_are() {
    let broken = || {
        let code = "<Error><Code>InternalFailure</Code></Error>";
        (500, format!("<ErrorResponse>{code}</ErrorResponse>"))
    };
    let aws = ends_halfway(broken);
    let home = TempDir::new();
    let config = program(home.path(), NEVER, "");
    let synced = sync(&aws, home, &config);
    assert!(!synced.is_good, "{}", synced.says);
    let why = "could not find out whether the login still works (sts:GetCallerIdentity): AWS said \
               InternalFailure";
    assert!(synced.says.contains(why), "{}", synced.says);
    assert!(!synced.home.path().join("out").exists());
    assert_eq!(runs(synced.home.path()), 2);
    // The one at the start, and all tries of a single question.
    let calls = aws.calls();
    let asked = calls.iter().filter(|call| *call == "GetCallerIdentity");
    assert_eq!(asked.count(), 1 + 5, "{calls:?}");
}

/// Old keys that still work are good enough, if nobody gives new ones.
#[test]
fn a_login_that_cannot_be_renewed_is_used_until_it_ends() {
    let home = TempDir::new();
    let aws = FakeAws::start_with_keys(|_, call, input| match call {
        "GetCallerIdentity" => Some(caller(ARN, ID)),
        _ => queues(call, input),
    });
    let config = program(home.path(), &time_in(90), "echo canary-text >&2; exit 1");
    let synced = sync(&aws, home, &config);
    assert!(
        synced.says.contains("Done: 30 resources"),
        "{}",
        synced.says
    );
    assert_eq!(runs(synced.home.path()), 2);

    for end in [time_in(90), NEVER.to_owned()] {
        let aws = ends_halfway(|| panic!("there are no second keys"));
        let home = TempDir::new();
        let config = program(home.path(), &end, "echo canary-text >&2; exit 1");
        let synced = sync(&aws, home, &config);
        let why = "the AWS login stopped working during the sync";
        assert!(synced.says.contains(why), "{}", synced.says);
        assert!(!synced.says.contains("canary-text"), "{}", synced.says);
        // A person may have said no there, so nobody asks again.
        assert_eq!(runs(synced.home.path()), 2);
    }
}

/// The file in which the AWS CLI keeps the login for [`USER`].
const CACHE: &str =
    ".aws/login/cache/c7665233d48affa0e6924307175f373dfabadcee4092cb01569b3f5f93d5260a.json";
const USER: &str = "arn:aws:iam::111122223333:user/x";
/// Made for this test.
const DPOP_KEY: [&str; 3] = [
    "MHcCAQEEIMbRRmTOi7fhDIq3YUTmjZEJvcfjxwAfgeMSgUxJfHqzoAoGCCqGSM49",
    "AwEHoUQDQgAElofqyHkQ4xNEXe1kFy2UKjAu+I1Ul5pXODAACIYZ0KzcGALGbp9u",
    "Pq+ofoeX3KdT5SCfK4J2vSbvuwMbvZ0ILg==",
];

/// A profile of `aws login` whose keys end in so many seconds.
pub(super) fn login_session(home: &Path, seconds: u64) -> String {
    // In parts, so that no tool takes this file for one with a real key.
    let line = |word: &str| format!("-----{word} EC {} KEY-----", "PRIVATE");
    let key = [&*line("BEGIN"), &DPOP_KEY.join("\n"), &line("END")].join("\n");
    let token = json!({
        "accessToken": {
            "accessKeyId": "TESTKEY", "secretAccessKey": "TESTSECRETKEY",
            "sessionToken": "TESTSESSION-1", "accountId": "111122223333",
            "expiresAt": time_in(seconds),
        },
        "tokenType": "aws_sigv4", "refreshToken": "TESTREFRESH", "clientId": "x",
        "dpopKey": key,
    });
    let file = home.join(CACHE);
    // `command` makes the folder `.aws` for the config.
    let _ = fs::create_dir_all(file.parent().unwrap());
    fs::write(file, token.to_string()).unwrap();
    format!("[default]\nregion = us-east-1\nlogin_session = {USER}\n")
}

/// AWS can end such a login before its time. The AWS library would give the same keys again, unless it
/// knows that.
#[test]
fn a_login_of_the_aws_cli_is_renewed() {
    for seconds in [90, 800] {
        let asked = Mutex::new(0);
        let aws = FakeAws::start_with_keys(move |token, call, input: &Value| {
            let mut asked = asked.lock().unwrap();
            *asked += usize::from(call == "GetQueueAttributes");
            match (token, call) {
                (_, "/v1/token") => {
                    let keys = json!({"accessKeyId": "TESTKEY", "secretAccessKey": "TESTSECRETKEY",
                        "sessionToken": "TESTSESSION-2"});
                    let answer = json!({"accessToken": keys, "tokenType": "aws_sigv4",
                        "expiresIn": 900, "refreshToken": "TESTREFRESH"});
                    Some((200, answer.to_string()))
                }
                ("testsession-1", call) if *asked > 10 => Some(ended(call)),
                (_, "GetCallerIdentity") => Some(caller(USER, "AIDAUSER")),
                _ => queues(call, input),
            }
        });
        let home = TempDir::new();
        let config = login_session(home.path(), seconds);
        let synced = sync(&aws, home, &config);
        assert!(
            synced.says.contains("Done: 30 resources, 0 gaps"),
            "{}",
            synced.says
        );
        let calls = aws.calls();
        let renewed = calls.iter().filter(|call| *call == "/v1/token").count();
        assert_eq!(renewed, 1, "{calls:?}");
    }
}
