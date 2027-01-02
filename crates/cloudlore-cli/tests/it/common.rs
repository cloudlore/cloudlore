//! A tiny stand-in for AWS, and helpers to run the real `cloudlore` binary against it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{env, fs, thread};

use serde_json::Value;

/// Instead of a status: closes the connection without an answer.
pub const HANGS_UP: u16 = 0;
/// The same, and for every later request too, as if the network was gone.
pub const OFFLINE: u16 = 1;

type AnswerTags = Box<dyn Fn(&Value) -> (u16, String) + Send>;

pub struct FakeAws {
    pub url: String,
    calls: Arc<Mutex<Vec<String>>>,
    scopes: Arc<Mutex<Vec<String>>>,
    tags: Arc<Mutex<AnswerTags>>,
}

impl FakeAws {
    /// `answer` gets the call's name and its input, and returns a status and a body. For REST
    /// services, the name is the path.
    ///
    /// Status 307 redirects to the address in the body. Unsigned requests are refused.
    pub fn start(answer: impl Fn(&str, &Value) -> (u16, String) + Send + Sync + 'static) -> Self {
        Self::start_as("111122223333", answer)
    }

    pub fn start_as(
        account: &'static str,
        answer: impl Fn(&str, &Value) -> (u16, String) + Send + Sync + 'static,
    ) -> Self {
        Self::serve(account, move |_, call, input| {
            let is_ours = ["GetCallerIdentity", "GetResources"].contains(&call);
            (!is_ours).then(|| answer(call, input))
        })
    }

    /// `answer` also gets the region that the request was signed for. Without an answer, there is
    /// one login, nothing has tags, and every other call is refused.
    pub fn start_in_regions(
        answer: impl Fn(&str, &str, &Value) -> Option<(u16, String)> + Send + Sync + 'static,
    ) -> Self {
        Self::serve("111122223333", answer)
    }

    /// Also knows keys with another session token, as long as it starts with `TESTSESSION`. `answer`
    /// gets that token in small letters, the call and its input.
    pub fn start_with_keys(
        answer: impl Fn(&str, &str, &Value) -> Option<(u16, String)> + Send + Sync + 'static,
    ) -> Self {
        Self::serve_requests("111122223333", move |request| {
            let is_known = request.token.starts_with("testsession") && !request.is_refused;
            // The request for new keys of `aws login` is signed in another way.
            if is_known || request.target == "/v1/token" {
                answer(&request.token, &request.target, &request.input)
            } else {
                Some((403, String::new()))
            }
        })
    }

    /// Gives this answer to every request, also to those that nobody signed.
    pub fn start_with_one_answer(status: u16, body: &'static str) -> Self {
        Self::serve_requests("111122223333", move |_| Some((status, body.to_owned())))
    }

    fn serve(
        account: &'static str,
        answer: impl Fn(&str, &str, &Value) -> Option<(u16, String)> + Send + Sync + 'static,
    ) -> Self {
        Self::serve_requests(account, move |request| {
            if request.is_refused || request.token != "testsession" {
                return Some((403, String::new()));
            }
            let region = request.scope.split('/').next().unwrap();
            answer(region, &request.target, &request.input)
        })
    }

    fn serve_requests(
        account: &'static str,
        answer: impl Fn(&Request) -> Option<(u16, String)> + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&calls);
        let all_scopes = Arc::new(Mutex::new(Vec::new()));
        let scopes = Arc::clone(&all_scopes);
        // By default, no resource has tags that can be read in bulk.
        let none = r#"{"ResourceTagMappingList": []}"#;
        let tags: AnswerTags = Box::new(|_| (200, none.to_owned()));
        let tags = Arc::new(Mutex::new(tags));
        let bulk_tags = Arc::clone(&tags);
        let offline = AtomicBool::new(false);
        let serve = Arc::new(move |stream: TcpStream| {
            let mut stream = stream;
            let request = Request::read(&stream, account);
            let (status, reply) = if offline.load(Ordering::Relaxed) {
                (OFFLINE, String::new())
            } else {
                answer(&request).unwrap_or_else(|| match request.target.as_str() {
                    "GetCallerIdentity" => (200, identity(account)),
                    "GetResources" => bulk_tags.lock().unwrap()(&request.input),
                    _ => (400, String::new()),
                })
            };
            let Request { target, scope, .. } = request;
            {
                // Together, so that both logs have the same order.
                let mut scopes = scopes.lock().unwrap();
                scopes.push(scope);
                log.lock().unwrap().push(target);
            }
            if status == OFFLINE {
                offline.store(true, Ordering::Relaxed);
            }
            if [HANGS_UP, OFFLINE].contains(&status) {
                return;
            }
            respond(&mut stream, status, &reply);
        });
        // One thread for each request, because cloudlore sends several at once.
        thread::spawn(move || {
            for stream in listener.incoming() {
                let serve = Arc::clone(&serve);
                thread::spawn(move || serve(stream.unwrap()));
            }
        });
        Self {
            url,
            calls,
            scopes: all_scopes,
            tags,
        }
    }

    /// What `tag:GetResources` answers.
    pub fn answer_tags(&self, status: u16, body: &Value) {
        let body = body.to_string();
        self.answer_tags_with(move |_| (status, body.clone()));
    }

    /// The same, if it depends on the input.
    pub fn answer_tags_with(&self, answer: impl Fn(&Value) -> (u16, String) + Send + 'static) {
        *self.tags.lock().unwrap() = Box::new(answer);
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// The calls without their order, because the tags are read next to the rest.
    pub fn sorted_calls(&self) -> Vec<String> {
        let mut calls = self.calls();
        calls.sort();
        calls
    }

    /// The region and service that each request was signed for.
    pub fn scopes(&self) -> Vec<String> {
        self.scopes.lock().unwrap().clone()
    }
}

/// One request, as the stand-in got it.
struct Request {
    /// The name of the call. For REST services, the path.
    target: String,
    input: Value,
    /// The region and service that it was signed for.
    scope: String,
    /// The session token, in small letters.
    token: String,
    /// It is not signed, or a header is missing that AWS wants.
    is_refused: bool,
}

impl Request {
    fn read(stream: &TcpStream, account: &str) -> Self {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let (mut length, mut target, mut line) = (0, String::new(), String::new());
        reader.read_line(&mut line).unwrap();
        if let Some(path) = line.strip_prefix("GET ") {
            target = path.split(' ').next().unwrap().to_owned();
        } else if line.starts_with("POST /v1/token ") {
            target = "/v1/token".to_owned();
        }
        line.clear();
        let mut scope = String::new();
        let (mut is_signed, mut token) = (false, String::new());
        let (mut has_account, mut has_hash) = (false, false);
        while reader.read_line(&mut line).unwrap() > 2 {
            let header = line.trim().to_owned();
            let lower = header.to_lowercase();
            if let Some(value) = lower.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            has_hash |= lower.starts_with("x-amz-content-sha256: ");
            has_account |= lower == format!("x-amz-account-id: {account}");
            if lower.starts_with("x-amz-target:") {
                target = header.rsplit('.').next().unwrap().to_owned();
            }
            if let Some(rest) = lower.strip_prefix("authorization: ") {
                // Credential=<key>/<date>/<region>/<service>/aws4_request
                scope = rest
                    .split('/')
                    .skip(2)
                    .take(2)
                    .collect::<Vec<_>>()
                    .join("/");
            }
            is_signed |= lower.starts_with("authorization: aws4-hmac-sha256 credential=testkey/");
            if let Some(value) = lower.strip_prefix("x-amz-security-token: ") {
                token = value.to_owned();
            }
            line.clear();
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let body = String::from_utf8(body).unwrap();
        let mut input = Value::Null;
        if target.is_empty() {
            let form = url::form_urlencoded::parse(body.as_bytes());
            input = form
                .map(|(name, value)| (name.into_owned(), Value::from(value)))
                .collect();
            target = input["Action"].as_str().unwrap().to_owned();
        } else if !body.is_empty() {
            input = serde_json::from_str(&body).unwrap();
        }
        // S3 Control wants the account in a header.
        let forgotten = target.starts_with("/v20180820/") && !has_account
            // S3 refuses requests without the hash of their body.
            || scope.ends_with("/s3") && !has_hash;
        Self {
            target,
            input,
            scope,
            token,
            is_refused: !is_signed || forgotten,
        }
    }
}

fn respond(stream: &mut TcpStream, status: u16, reply: &str) {
    write!(
        stream,
        "HTTP/1.1 {status} X\r\nlocation: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
        if status == 307 { reply } else { "" },
        reply.len()
    )
    .unwrap();
}

fn identity(account: &str) -> String {
    format!(
        "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>{account}</Account>\
         <Arn>arn:aws:sts::{account}:assumed-role/reader/someone</Arn>\
         </GetCallerIdentityResult></GetCallerIdentityResponse>"
    )
}

/// A new empty folder that is deleted afterwards.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "cloudlore-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn workspace(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

/// `cloudlore` with no access to the real AWS setup of whoever runs the tests.
pub fn cloudlore(home: &Path, url: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cloudlore"));
    command
        .env_clear()
        .env("HOME", home)
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_ACCESS_KEY_ID", "TESTKEY")
        .env("AWS_SECRET_ACCESS_KEY", "TESTSECRETKEY")
        .env("AWS_SESSION_TOKEN", "TESTSESSION")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_ENDPOINT_URL", url)
        .current_dir(home)
        .stdin(Stdio::null());
    command
}

pub fn sync(home: &Path, url: &str) -> Output {
    sync_only("sqs", home, url)
}

pub fn sync_only(services: &str, home: &Path, url: &str) -> Output {
    sync_command(services, home, url).output().unwrap()
}

/// Like `sync_only`, and says each request that cloudlore sent, or tried to send.
pub fn sync_verbose(services: &str, home: &Path, url: &str) -> (Output, Vec<String>) {
    let mut command = sync_command(services, home, url);
    let output = command.arg("--verbose").output().unwrap();
    let text = String::from_utf8(output.stderr.clone()).unwrap();
    let lines = text.lines().map(str::to_owned).collect();
    (output, lines)
}

/// A machine that is too busy, or has no free port left, loses connections to itself. Tests that
/// count requests cannot tell that from a bug. So this runs again while `is_disturbed` says that a
/// connection was lost, and then returns the last result, whatever it is.
pub fn undisturbed<T>(run: impl Fn() -> T, is_disturbed: impl Fn(&T) -> bool) -> T {
    for _ in 0..9 {
        let result = run();
        if !is_disturbed(&result) {
            return result;
        }
        thread::sleep(Duration::from_secs(4));
    }
    run()
}

fn sync_command(services: &str, home: &Path, url: &str) -> Command {
    let mut command = cloudlore(home, url);
    command
        .args([
            "sync",
            "--only",
            services,
            "--region",
            "us-east-1",
            "--out",
            "out",
            "--test-allowlist",
        ])
        .arg(workspace("testdata/allowlist.toml"));
    command
}

/// Everything under `folder`: paths, link targets and file contents, as raw bytes.
pub fn everything(folder: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        all.extend(path.as_os_str().as_encoded_bytes());
        let info = fs::symlink_metadata(&path).unwrap();
        if info.is_symlink() {
            all.extend(fs::read_link(&path).unwrap().as_os_str().as_encoded_bytes());
        } else if info.is_dir() {
            all.extend(everything(&path));
        } else {
            all.extend(fs::read(&path).unwrap());
        }
    }
    all
}

pub fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}
