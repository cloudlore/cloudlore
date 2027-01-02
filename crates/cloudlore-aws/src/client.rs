//! The only place that sends requests to AWS services.
//!
//! Logging in is separate: `aws-config` may contact AWS's login services on its own.

#![expect(
    clippy::disallowed_types,
    reason = "the one file that may hold a network client"
)]

mod pace;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use reqwest::{Certificate, ClientBuilder, Method, NoProxy, Proxy, StatusCode, redirect, retry};
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::sync::Semaphore;
use url::{Host, Url};

use self::pace::Paces;

use crate::allowlist::{Allowlist, ApprovedCall, Refused};
use crate::format;
use crate::login::{Caller, Keys, Need, end_soon, have_ended, proxy_in_variables};
use crate::rules::{Call, Protocol, Service};

const ATTEMPTS: u32 = 5;
/// More, because this says that the account is busy and not that something is broken. All requests to
/// the service wait together, so this does not add to the load.
const THROTTLED_ATTEMPTS: u32 = 8;
const LONGEST_WAIT: Duration = Duration::from_secs(10);
const LIMITS: Limits = Limits {
    silence: Duration::from_secs(30),
    total: Duration::from_secs(120),
    bytes: 64 * 1024 * 1024,
};
/// How many requests are on their way at the same time, in all regions together. macOS lets a
/// program open 256 files and connections.
const IN_FLIGHT: usize = 60;
/// How many unused connections stay open for the next request, and how long. Each service of each
/// region has its own address, so these add up too.
const IDLE_PER_HOST: usize = 2;
const IDLE_TIME: Duration = Duration::from_secs(2);
/// Shorter, so that a lost network is noticed sooner.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// What an answer may cost. A long one on a slow line is fine, as long as more of it comes.
#[derive(Clone, Copy)]
struct Limits {
    /// How long nothing may come.
    silence: Duration,
    /// Until the whole answer is there.
    total: Duration,
    bytes: usize,
}

/// Where requests go. Anything but AWS itself must be on this machine.
#[derive(Clone, Debug)]
pub enum Endpoint {
    /// The real AWS, only over HTTPS.
    Aws {
        /// Without any, those of the system are trusted.
        certificates: Certificates,
    },
    /// An emulator, also over plain HTTP.
    Local {
        /// Checked by [`Endpoint::local`]. Only its host, port and scheme are used.
        url: Url,
        /// Without any, those of the system are trusted.
        certificates: Certificates,
    },
}

/// The certificates in `AWS_CA_BUNDLE`. If there are any, no others are trusted.
#[derive(Clone, Debug, Default)]
pub struct Certificates(Vec<Certificate>);

/// What is wrong with an address or with the certificates.
#[derive(Debug, Error)]
pub enum EndpointError {
    /// The setting with the address. The address itself could have a password in it.
    #[error("{0} is not a valid address. It has to look like http://127.0.0.1:9297")]
    Invalid(String),
    /// The host that was refused.
    #[error(
        "cloudlore only talks to AWS, or to this machine as 127.0.0.1 or localhost, not to {0}"
    )]
    NotLocal(String),
    /// The file is missing, has none, or has one that does not work.
    #[error("the certificates in AWS_CA_BUNDLE cannot be read")]
    Certificate,
}

impl Certificates {
    /// Fails if `pem` has no certificate, or one that does not work.
    pub fn read(pem: &[u8]) -> Result<Self, EndpointError> {
        let all = Certificate::from_pem_bundle(pem).map_err(|_| EndpointError::Certificate)?;
        let all = Self(all);
        // The AWS library panics if it cannot use one, so try it here first.
        if all.0.is_empty() || all.trusted_by(client_builder()).build().is_err() {
            return Err(EndpointError::Certificate);
        }
        Ok(all)
    }

    fn trusted_by(&self, http: ClientBuilder) -> ClientBuilder {
        if self.0.is_empty() {
            http
        } else {
            http.tls_certs_only(self.0.clone())
        }
    }
}

/// The only place where a network client is made. See clippy.toml.
#[expect(clippy::disallowed_methods, reason = "the one place that may")]
fn client_builder() -> ClientBuilder {
    reqwest::Client::builder()
}

impl Endpoint {
    /// `setting` is where the address comes from.
    pub fn local(
        address: &str,
        setting: &str,
        certificates: Certificates,
    ) -> Result<Self, EndpointError> {
        let invalid = || EndpointError::Invalid(setting.to_owned());
        let url = plain_url(address).ok_or_else(invalid)?;
        // The login would use a path, and the calls would not.
        let is_bare = url.path() == "/" && url.query().is_none() && url.fragment().is_none();
        if !matches!(url.scheme(), "http" | "https") || !is_bare {
            return Err(invalid());
        }
        let local = match url.host() {
            Some(Host::Domain(host)) => host == "localhost",
            Some(Host::Ipv4(ip)) => ip.octets() == [127, 0, 0, 1],
            _ => false,
        };
        if !local {
            let host = url.host_str().unwrap_or("an unknown address");
            return Err(EndpointError::NotLocal(host.to_owned()));
        }
        Ok(Self::Local { url, certificates })
    }
}

/// Reads an address, but only if nobody can read its host in another way. The AWS library gets the text
/// and not what was read here, and for macOS 0177.0.0.1 is 177.0.0.1, somewhere in the internet. So
/// the scheme and the host must be written as they were read, without a user or a password, and only
/// a port may come behind them.
pub(crate) fn plain_url(address: &str) -> Option<Url> {
    let url = Url::parse(address).ok()?;
    let start = format!("{}://{}", url.scheme(), url.host_str()?);
    let (found, rest) = address.split_at_checked(start.len())?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let port = rest.get(..end)?;
    let is_port = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let is_plain = port.is_empty() || port.strip_prefix(':').is_some_and(is_port);
    (is_plain && found.eq_ignore_ascii_case(&start)).then_some(url)
}

/// Why a call did not give an answer. Never holds response data.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CallError {
    /// The allowlist does not let the call through. Nothing was sent.
    #[error("{0}")]
    Refused(#[from] Refused),
    /// Such a list approves calls that nobody reviewed.
    #[error("the test allowlist only works with an endpoint on this machine")]
    TestAllowlist,
    /// AWS answered with an error.
    #[error("AWS said {code}{hint}", hint = hint(code))]
    Aws {
        /// Such as `AccessDenied`.
        code: String,
        /// The status of HTTP.
        status: u16,
    },
    /// The answer had no error code, as with one from a proxy.
    #[error("AWS answered with status {0}")]
    Status(u16),
    /// No answer came. Says what went wrong, without the address.
    #[error("{0}")]
    Network(&'static str),
    /// AWS said yes, but the answer is not in the form that the plan expects.
    #[error("the answer could not be read")]
    Unreadable,
    /// The rest of the answer was not read. Holds the limit in megabytes.
    #[error("the answer has more than {0} MB, which is more than cloudlore reads")]
    TooLarge(usize),
    /// Nothing was sent.
    #[error("the request could not be signed")]
    Signing,
    /// An input does not fit the call, or the host is not one of AWS. Nothing was sent.
    #[error("the call plan is wrong for this call")]
    BadInput,
    /// The name could change the host of the request. Nothing was sent.
    #[error("the region is not valid")]
    Region,
    /// Those regions have other addresses and other ARNs. Nothing was sent.
    #[error("AWS China and GovCloud are not supported yet")]
    Partition,
    /// The keys ended, and the new ones are of another account, role or user.
    #[error("the new keys of the login are not of the same account and role as the old ones")]
    OtherLogin,
    /// The keys ended, and AWS answered with this when asked whose the new ones are. So nobody knows
    /// whether the sync can go on.
    #[error("{0}")]
    UnknownLogin(Box<Self>),
}

/// What some of AWS's error codes mean. It refuses requests that are more than a few minutes old, and
/// does not always say so.
fn hint(code: &str) -> &'static str {
    match code {
        "SignatureDoesNotMatch" | "InvalidSignatureException" => {
            ". The secret key is wrong, or the clock of this computer is"
        }
        "SignatureExpired" | "RequestTimeTooSkewed" | "RequestExpired" => {
            ". Check that the clock of this computer is right"
        }
        "ExpiredToken" | "ExpiredTokenException" => ". The login has expired",
        "InvalidClientTokenId" | "UnrecognizedClientException" | "InvalidAccessKeyId" => {
            ". AWS does not accept this login here"
        }
        _ => "",
    }
}

impl CallError {
    /// The login lacks a permission. Other calls can still work.
    pub fn is_denied(&self) -> bool {
        match self {
            Self::Aws { code, .. } => {
                code.starts_with("AccessDenied")
                    || code == "UnauthorizedOperation"
                    || code == "AuthorizationError"
            }
            Self::Status(status) => *status == 403,
            _ => false,
        }
    }

    /// The login stopped working, so every later call would fail too.
    pub fn is_login_problem(&self) -> bool {
        self.says_ended()
            || matches!(self, Self::OtherLogin | Self::UnknownLogin(_))
            || matches!(self, Self::Aws { code, .. } if matches!(
                code.as_str(),
                "InvalidClientTokenId"
                    | "UnrecognizedClientException"
                    | "InvalidAccessKeyId"
                    | "AuthFailure"
            ))
    }

    /// The time of the keys is over. EC2 says `RequestExpired`, which can also mean a wrong clock.
    fn says_ended(&self) -> bool {
        matches!(self, Self::Aws { code, .. } if matches!(
            code.as_str(),
            "ExpiredToken" | "ExpiredTokenException" | "RequestExpired"
        ))
    }

    fn is_throttling(&self) -> bool {
        match self {
            // Some services report throttling with status 400, and S3 with 503.
            Self::Aws { code, status } => {
                *status == 429
                    || code.contains("Throttl")
                    || matches!(
                        code.as_str(),
                        "RequestLimitExceeded"
                            | "TooManyRequestsException"
                            | "SlowDown"
                            | "BandwidthLimitExceeded"
                            | "PriorRequestNotComplete"
                            | "TransactionInProgressException"
                            | "ProvisionedThroughputExceededException"
                            // What Kinesis and Firehose say. It can also be about how many of
                            // something an account may have, but no call that only reads runs into that.
                            | "LimitExceededException"
                    )
            }
            Self::Status(status) => *status == 429,
            _ => false,
        }
    }

    /// The resource that was asked about does not exist. Between two calls, someone can delete it.
    pub fn is_gone(&self) -> bool {
        // The last one is how WAF writes it.
        const GONE: [&str; 5] = [
            "NotFound",
            "NoSuch",
            "DoesNotExist",
            "NonExistent",
            "Nonexistent",
        ];
        matches!(self, Self::Aws { code, status } if *status < 500
            && GONE
                .iter()
                .any(|part| code.contains(part)))
    }

    /// AWS did not like what we asked. Asking for something else can work.
    pub fn is_about_the_input(&self) -> bool {
        matches!(self, Self::Aws { status, .. } if *status < 500)
            && !self.is_denied()
            && !self.is_temporary()
            && !self.is_login_problem()
    }

    /// Nothing that looks like AWS answered. A proxy answers with a bare status if it cannot get
    /// through.
    pub fn is_no_answer(&self) -> bool {
        match self {
            Self::Network(_) => true,
            Self::Status(status) => *status >= 500,
            _ => false,
        }
    }

    /// AWS answered, and it was a clear no.
    pub(crate) fn is_refusal(&self) -> bool {
        matches!(self, Self::Aws { .. } | Self::Status(_)) && !self.is_temporary()
    }

    /// Another try can work.
    pub(crate) fn is_temporary(&self) -> bool {
        self.is_throttling()
            || match self {
                // Some services say with status 400 that they were too slow.
                Self::Aws { code, status } => {
                    *status >= 500
                        || matches!(code.as_str(), "RequestTimeout" | "RequestTimeoutException")
                }
                Self::Status(status) => *status >= 500,
                Self::Network(_) => true,
                _ => false,
            }
    }
}

/// One request that was sent, or that failed on the way. Has nothing from the answer but AWS's
/// error code, and does not say which resource the call was about.
pub struct Sent<'a> {
    /// The name in the plan, such as `sqs`.
    pub service: &'a str,
    /// The name without the service, such as `ListQueues`.
    pub call: &'a str,
    /// The region that was asked for, `global`, or `another region`.
    pub region: &'a str,
    /// 1 for the first one.
    pub attempt: u32,
    /// How long cloudlore held it back, to stay below AWS's limits.
    pub held: Duration,
    /// Until the whole answer was read, or the request failed.
    pub took: Duration,
    /// Nothing if the request worked.
    pub error: Option<&'a CallError>,
    /// Whether the same request is sent once more after this.
    pub is_tried_again: bool,
}

type Watch = Arc<dyn Fn(&Sent<'_>) + Send + Sync>;

/// Sends the calls that the allowlist approves, with one login and for one region.
pub struct Client {
    watch: Option<Watch>,
    http: reqwest::Client,
    allowlist: Arc<Allowlist>,
    endpoint: Endpoint,
    /// Shared by all regions.
    keys: Arc<Keys>,
    region: String,
    /// Where the login is known to work.
    start_region: String,
    paces: Paces,
    limits: Limits,
    /// Shared by all regions.
    in_flight: Arc<Semaphore>,
}

/// The account that is read, and the region to ask.
#[derive(Clone, Copy)]
pub(crate) struct Place<'a> {
    pub(crate) account: &'a str,
    pub(crate) region: &'a str,
}

impl Client {
    /// Fails if `allowlist` is one for tests and `endpoint` is AWS.
    pub fn new(
        allowlist: Allowlist,
        endpoint: Endpoint,
        keys: impl Into<Keys>,
        region: &str,
    ) -> Result<Self, CallError> {
        Self::with_limits(allowlist, endpoint, keys.into(), region, LIMITS)
    }

    fn with_limits(
        allowlist: Allowlist,
        endpoint: Endpoint,
        keys: Keys,
        region: &str,
        limits: Limits,
    ) -> Result<Self, CallError> {
        if allowlist.is_local_only() && !matches!(endpoint, Endpoint::Local { .. }) {
            return Err(CallError::TestAllowlist);
        }
        check_region(region)?;
        let mut http = client_builder()
            .read_timeout(limits.silence)
            .timeout(limits.total)
            .connect_timeout(CONNECT_TIMEOUT)
            .pool_max_idle_per_host(IDLE_PER_HOST)
            .pool_idle_timeout(IDLE_TIME)
            // A redirect could lead anywhere, and retries are our own job.
            .redirect(redirect::Policy::none())
            .retry(retry::never());
        if let Some((address, without)) = proxy_in_variables() {
            let proxy = Proxy::https(address)
                .map_err(|_| CallError::Network("the network client could not use the proxy"))?;
            http = http.proxy(proxy.no_proxy(NoProxy::from_string(&without)));
        }
        http = match &endpoint {
            Endpoint::Aws { certificates } => certificates.trusted_by(http.https_only(true)),
            Endpoint::Local { certificates, .. } => certificates.trusted_by(http.no_proxy()),
        };
        Ok(Self {
            watch: None,
            http: http
                .build()
                .map_err(|_| CallError::Network("the network client could not start"))?,
            allowlist: Arc::new(allowlist),
            in_flight: Arc::new(Semaphore::new(IN_FLIGHT)),
            endpoint,
            keys: Arc::new(keys),
            region: region.to_owned(),
            start_region: region.to_owned(),
            paces: Paces::default(),
            limits,
        })
    }

    /// The same login for another region. AWS's limits are per region, so this one has its own.
    pub(crate) fn in_region(&self, region: &str) -> Result<Self, CallError> {
        check_region(region)?;
        Ok(Self {
            watch: self.watch.clone(),
            http: self.http.clone(),
            allowlist: Arc::clone(&self.allowlist),
            in_flight: Arc::clone(&self.in_flight),
            endpoint: self.endpoint.clone(),
            keys: Arc::clone(&self.keys),
            region: region.to_owned(),
            start_region: self.start_region.clone(),
            paces: Paces::default(),
            limits: self.limits,
        })
    }

    /// Calls `watch` after every request.
    #[must_use]
    pub fn watched(mut self, watch: impl Fn(&Sent<'_>) + Send + Sync + 'static) -> Self {
        self.watch = Some(Arc::new(watch));
        self
    }

    /// Whether the source of the login is asked for new keys right now. It can ask a person, and all
    /// requests wait for it.
    pub fn is_waiting_for_keys(&self) -> bool {
        self.keys.is_waiting()
    }

    /// New keys must be of this caller.
    pub(crate) fn belongs_to(&self, caller: &Caller) {
        self.keys.belong_to(caller);
    }

    /// The region that the user chose, or the one given to `in_region`.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Whether the allowlist lets this call through. `call` checks again before sending.
    pub fn may_call(&self, service: &str, call: &str, http: Option<&str>) -> Result<(), Refused> {
        self.allowlist.check(service, call, http).map(|_| ())
    }

    /// Makes one read call, and tries again if AWS is busy.
    pub(crate) async fn call(
        &self,
        service: &Service,
        call: &Call,
        place: Place<'_>,
        input: &Map<String, Value>,
    ) -> Result<Value, CallError> {
        self.call_from(1, service, call, place, input).await
    }

    /// For a request that got no answer in all its tries, or if another one to the same region did not.
    /// If it gets none now, that is final.
    pub(crate) async fn call_once_more(
        &self,
        service: &Service,
        call: &Call,
        place: Place<'_>,
        input: &Map<String, Value>,
    ) -> Result<Value, CallError> {
        self.call_from(ATTEMPTS + 1, service, call, place, input)
            .await
    }

    /// With new keys if the old ones end. Then it starts again.
    async fn call_from(
        &self,
        first: u32,
        service: &Service,
        call: &Call,
        place: Place<'_>,
        input: &Map<String, Value>,
    ) -> Result<Value, CallError> {
        let mut keys = self.keys.current().await;
        if end_soon(&keys)
            && let Some(new) = self.new_keys(&keys, Need::Soon).await?
        {
            keys = new;
        }
        let answer = self.call_with(&keys, first, service, call, place, input);
        let answer = answer.await;
        let is_end =
            |error: &CallError| error.says_ended() || error.is_login_problem() && have_ended(&keys);
        if answer.as_ref().is_err_and(is_end)
            && let Some(new) = self.new_keys(&keys, Need::Now).await?
        {
            let again = self.call_with(&new, first, service, call, place, input);
            return again.await;
        }
        answer
    }

    /// Nothing if there are none, and then the answer to the old ones counts.
    async fn new_keys(
        &self,
        old: &Arc<Credentials>,
        need: Need,
    ) -> Result<Option<Arc<Credentials>>, CallError> {
        let caller_of = async |new: &Credentials| {
            let sts = Service::sts().map_err(|_| CallError::BadInput)?;
            let place = Place {
                account: "",
                region: &self.start_region,
            };
            let (call, input) = (caller_call(), Map::new());
            let answer = self.call_with(new, 1, &sts, &call, place, &input);
            Caller::of(&answer.await?).ok_or(CallError::Unreadable)
        };
        self.keys.instead_of(old, need, caller_of).await
    }

    async fn call_with(
        &self,
        keys: &Credentials,
        first: u32,
        service: &Service,
        call: &Call,
        place: Place<'_>,
        input: &Map<String, Value>,
    ) -> Result<Value, CallError> {
        if !is_region(place.region) {
            return Err(CallError::Region);
        }
        let mut attempt = first;
        loop {
            let ready = Instant::now();
            let start = self.paces.start(service, call, &self.in_flight).await;
            let http = call.http.as_deref();
            let approved = self.allowlist.check(&service.name, &call.name, http)?;
            let result = self.send(keys, service, approved, call, place, input).await;
            let took = start.at.elapsed();
            let error = result.as_ref().err();
            let wait = Duration::from_millis(200 * 2_u64.pow(attempt)).min(LONGEST_WAIT);
            let is_too_fast = error.is_some_and(CallError::is_throttling);
            let can_work = if is_too_fast {
                start.was_too_fast(wait)
            } else {
                start.was_slow_enough();
                error.is_some_and(CallError::is_temporary)
            };
            let is_tried_again = can_work && error.is_some_and(|error| attempt < attempts(error));
            if let Some(watch) = &self.watch {
                watch(&Sent {
                    service: &service.name,
                    call: &call.name,
                    region: shown_region(service.global, place.region, &self.region),
                    attempt,
                    held: start.at - ready,
                    took,
                    error,
                    is_tried_again,
                });
            }
            // Others can go while this one waits.
            drop(start);
            if !is_tried_again {
                return result;
            }
            if !is_too_fast {
                tokio::time::sleep(wait).await;
            }
            attempt += 1;
        }
    }

    async fn send(
        &self,
        keys: &Credentials,
        service: &Service,
        approved: ApprovedCall<'_>,
        call: &Call,
        place: Place<'_>,
        input: &Map<String, Value>,
    ) -> Result<Value, CallError> {
        let mut request =
            format::request(&service.protocol, approved.name(), approved.http(), input)
                .map_err(|_| CallError::BadInput)?;
        if let Some(header) = &service.account_header {
            request
                .headers
                .push((header.as_str(), place.account.to_owned()));
        }
        let origin = match &self.endpoint {
            Endpoint::Aws { .. } => format!("https://{}", aws_host(service, place)?),
            Endpoint::Local { url, .. } => url.origin().ascii_serialization(),
        };
        let url =
            Url::parse(&format!("{origin}{}", request.path)).map_err(|_| CallError::BadInput)?;
        let signature = Self::sign(keys, service, place, &url, &request)?;

        let method = if request.method == "GET" {
            Method::GET
        } else {
            Method::POST
        };
        let mut http = self.http.request(method, url);
        for (name, value) in &request.headers {
            http = http.header(*name, value);
        }
        for (name, value) in signature {
            http = http.header(name, value);
        }
        let response = http
            .body(request.body)
            .send()
            .await
            .map_err(|error| CallError::Network(describe(&error)))?;
        let status = response.status();
        let error_type = response
            .headers()
            .get("x-amzn-errortype")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = self.body(response).await?;
        if status == StatusCode::OK {
            return format::response(&service.protocol, call, &body)
                .map_err(|_| CallError::Unreadable);
        }
        Err(
            match format::error_code(&service.protocol, error_type.as_deref(), &body) {
                Some(code) => CallError::Aws {
                    code,
                    status: status.as_u16(),
                },
                None => CallError::Status(status.as_u16()),
            },
        )
    }

    /// Reads no more than the limit, so that no answer can fill the memory.
    async fn body(&self, mut response: reqwest::Response) -> Result<Vec<u8>, CallError> {
        let mut body = Vec::new();
        while let Some(part) = response
            .chunk()
            .await
            .map_err(|error| CallError::Network(describe(&error)))?
        {
            if body.len() + part.len() > self.limits.bytes {
                return Err(CallError::TooLarge(self.limits.bytes / (1024 * 1024)));
            }
            body.extend_from_slice(&part);
        }
        Ok(body)
    }

    fn sign(
        keys: &Credentials,
        service: &Service,
        place: Place<'_>,
        url: &Url,
        request: &format::Request<'_>,
    ) -> Result<Vec<(String, String)>, CallError> {
        let mut settings = SigningSettings::default();
        // S3 and its relatives sign the path as it is, and want the hash of the body.
        if matches!(service.protocol, Protocol::RestXml { .. }) && service.signing_name == "s3" {
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
            settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        }
        let region = if service.global {
            "us-east-1"
        } else {
            place.region
        };
        let identity = keys.clone().into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(region)
            .name(&service.signing_name)
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|_| CallError::Signing)?
            .into();
        let headers = request
            .headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()));
        let signable = SignableRequest::new(
            request.method,
            url.as_str(),
            headers,
            SignableBody::Bytes(request.body.as_bytes()),
        )
        .map_err(|_| CallError::Signing)?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|_| CallError::Signing)?
            .into_parts();
        Ok(instructions
            .headers()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect())
    }
}

/// Says whose login it is. Every login may ask this.
pub(crate) fn caller_call() -> Call {
    Call {
        name: "GetCallerIdentity".to_owned(),
        ..Call::default()
    }
}

/// The region of a bucket comes from an answer of AWS, so only the user's own choice is shown.
fn shown_region<'a>(is_global: bool, region: &str, own: &'a str) -> &'a str {
    match (is_global, region == own) {
        (true, _) => "global",
        (false, true) => own,
        (false, false) => "another region",
    }
}

fn attempts(error: &CallError) -> u32 {
    if error.is_throttling() {
        THROTTLED_ATTEMPTS
    } else {
        ATTEMPTS
    }
}

/// The region becomes part of the host name, so it must not be able to change the host.
/// Fails if a plan file names a server that is not AWS's.
fn aws_host(service: &Service, place: Place<'_>) -> Result<String, CallError> {
    let host = service
        .host
        .replace("{region}", place.region)
        .replace("{account}", place.account);
    let plain = host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
    if plain && host.ends_with(".amazonaws.com") {
        Ok(host)
    } else {
        Err(CallError::BadInput)
    }
}

/// Whether AWS could have a region with this name. AWS's names end in a number, such as `eu-west-1`.
pub fn check_region_name(name: &str) -> Result<(), RegionError> {
    let error = |make: fn(String) -> RegionError| Err(make(name.to_owned()));
    let parts: Vec<&str> = name.split('-').collect();
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let is_word = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase());
    match (check_region(name), &parts[..]) {
        (Err(CallError::Partition), _) => error(RegionError::Partition),
        (Ok(()), [words @ .., number])
            if words.len() > 1 && words.iter().all(|word| is_word(word)) && is_number(number) =>
        {
            Ok(())
        }
        _ => error(RegionError::Invalid),
    }
}

/// Says the name, because the user typed it or it is in their setup.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegionError {
    /// The name as the user wrote it.
    #[error("{0:?} is not the name of an AWS region. They look like eu-west-1")]
    Invalid(String),
    /// The name as the user wrote it.
    #[error(
        "{0:?} belongs to AWS China, GovCloud or another separate part of AWS. cloudlore does \
             not support those yet"
    )]
    Partition(String),
}

fn check_region(region: &str) -> Result<(), CallError> {
    if !is_region(region) {
        return Err(CallError::Region);
    }
    // They use other addresses and other ARNs.
    if ["cn-", "us-gov-", "us-iso", "eu-isoe-", "eusc-"]
        .iter()
        .any(|prefix| region.starts_with(prefix))
    {
        return Err(CallError::Partition);
    }
    Ok(())
}

pub(crate) fn is_region(region: &str) -> bool {
    !region.is_empty()
        && region
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn describe(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "AWS took too long to answer"
    } else if error.is_connect() {
        "could not connect"
    } else {
        "the connection failed"
    }
}

#[cfg(test)]
mod tests;
