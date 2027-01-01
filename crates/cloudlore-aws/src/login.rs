//! Finds AWS profiles and logs in with one, using the user's own AWS setup.

mod error;
mod keys;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::net::IpAddr;
use std::time::Duration;

use aws_config::profile::{self, ProfileFileCredentialsProvider};
use aws_config::provider_config::ProviderConfig;
use aws_config::retry::RetryConfig;
use aws_config::timeout::TimeoutConfig;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_credential_types::Credentials;
use aws_credential_types::credential_feature::AwsCredentialFeature;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_runtime::env_config::file::EnvConfigFiles;
use aws_smithy_http_client::Connector;
use aws_smithy_http_client::proxy::ProxyConfig;
use aws_smithy_http_client::tls::{Provider, TlsContext, TrustStore, rustls_provider::CryptoMode};
use aws_smithy_runtime_api::client::http::{SharedHttpClient, SharedHttpConnector, http_client_fn};
use aws_types::os_shim_internal::{Env, Fs};
use hyper_util::client::proxy::matcher::Matcher;
use url::{Host, Url};

use crate::client::{Certificates, Endpoint, EndpointError, check_region_name, plain_url};

use error::{Mistake, is_usual, unusual, why};

pub use error::LoginError;
pub use keys::Keys;
pub(crate) use keys::{Caller, Need, end_soon, have_ended};

/// The variables that name the files with profiles, and where these files usually are.
const CONFIG_FILES: [(&str, &str); 2] = [
    ("AWS_CONFIG_FILE", "~/.aws/config"),
    ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"),
];
const METADATA_ENDPOINT: &str = "ec2_metadata_service_endpoint";
/// Other addresses are refused, so a login that needs a proxy only works with one of these.
const PROXY_VARIABLES: [[&str; 2]; 2] =
    [["HTTPS_PROXY", "https_proxy"], ["ALL_PROXY", "all_proxy"]];
/// In the form of `NO_PROXY`.
const THIS_MACHINE: &str = "localhost,127.0.0.0/8,::1";
const KEYS: &str = "aws_access_key_id";
const CREDENTIAL_SOURCE: &str = "credential_source";
const METADATA_ADDRESSES: [&str; 2] = ["169.254.169.254", "fd00:ec2::254"];

/// Where the first calls go if nothing says a region. Every account has this one.
pub const START_REGION: &str = "us-east-1";

/// Which profiles the AWS library leaves out because of their name, and why. Nothing if there are
/// none, or if a file cannot be read, which [`profiles`] reports.
pub fn left_out_profiles() -> Option<String> {
    let prefixes = [Some("profile"), None];
    let mut names: Vec<String> = Vec::new();
    for ((setting, usual), prefix) in CONFIG_FILES.into_iter().zip(prefixes) {
        let path = variable(setting).unwrap_or_else(|| usual.to_owned());
        let path = match (path.strip_prefix("~/"), env::home_dir()) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => path.into(),
        };
        let text = fs::read_to_string(path).unwrap_or_default();
        for line in text.lines() {
            let title = line.trim().strip_prefix('[');
            let Some((title, _)) = title.and_then(|rest| rest.split_once(']')) else {
                continue;
            };
            let title = title.trim();
            let name = match prefix {
                None => Some(title),
                Some(prefix) => title
                    .strip_prefix(prefix)
                    .filter(|rest| rest.starts_with(char::is_whitespace))
                    .map(str::trim),
            };
            let name = name.filter(|name| !is_usual(name));
            if let Some(name) = name.map(|name| format!("{name:?}"))
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
    }
    (!names.is_empty()).then(|| format!("Left out: {}. {}", names.join(", "), unusual()))
}

/// A profile as written in the user's config files. Reading it does not contact AWS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The one called `default` counts if the user names none.
    pub name: String,
    /// From its role or its SSO settings. Nothing if neither says it.
    pub account: Option<String>,
    /// Nothing if the setting is missing or empty.
    pub region: Option<String>,
    /// Where AWS's portal for the login is. The profile has it, or its `sso-session`.
    sso_region: Option<String>,
    /// The profile whose login this one builds on.
    source: Option<String>,
    /// Whether it takes on a role with that login.
    has_role: bool,
    /// The file that holds the token for a role.
    token_file: Option<String>,
    /// Settings that each are a login of their own, in the order in which the AWS CLI looks.
    logins: Vec<&'static str>,
    has_service_endpoints: bool,
    endpoint: Option<String>,
    /// Our check of the address would not see it, but the login still uses it.
    ignores_endpoint: bool,
    needs_mfa: bool,
    /// A setting that asks for other addresses of AWS.
    other_addresses: Option<&'static str>,
    /// Where a server in EC2 gets its login.
    metadata_endpoint: Option<String>,
}

impl Profile {
    /// A profile that says no more than this, so it has no login.
    pub fn new(name: &str, account: Option<&str>, region: Option<&str>) -> Self {
        Self {
            name: name.to_owned(),
            account: account.map(str::to_owned),
            region: region.map(str::to_owned),
            sso_region: None,
            source: None,
            has_role: false,
            token_file: None,
            logins: Vec::new(),
            has_service_endpoints: false,
            endpoint: None,
            ignores_endpoint: false,
            needs_mfa: false,
            other_addresses: None,
            metadata_endpoint: None,
        }
    }

    /// Whether it says how to log in. Many only name a region, for the role of a server.
    pub fn has_login(&self) -> bool {
        self.has_role || !self.logins.is_empty()
    }
}

/// All profiles in the user's config files, by name. Does not contact AWS.
pub async fn profiles() -> Result<Vec<Profile>, LoginError> {
    let load = async |files: EnvConfigFiles| {
        let set = profile::load(&Fs::real(), &Env::real(), &files, None).await;
        set.map_err(|error| LoginError::Files(Mistake::of(&error)))
    };
    let set = load(EnvConfigFiles::default()).await?;
    let credentials = EnvConfigFiles::builder().include_default_credentials_file(true);
    let credentials = load(credentials.build()).await?;
    let mut profiles: Vec<Profile> = set
        .profiles()
        .filter_map(|name| {
            let profile = set.get_profile(name)?;
            let get = |key| profile.get(key).map(str::to_owned);
            // arn:aws:iam::<account>:role/<name>
            let role_account =
                get("role_arn").and_then(|arn| arn.split(':').nth(4).map(str::to_owned));
            // Keys count more for the CLI if they are in the file for credentials.
            let keys = |profile: &profile::Profile| profile.get(KEYS).is_some();
            let has_early_keys = credentials.get_profile(name).is_some_and(keys);
            let has = |key: &str| profile.get(key).is_some();
            let has_token = has("web_identity_token_file");
            let logins = [
                (has_token, "web_identity_token_file"),
                (has("sso_session"), "sso_session"),
                (has("sso_start_url"), "sso_start_url"),
                (has_early_keys, KEYS),
                (has("login_session"), "login_session"),
                (has("credential_process"), "credential_process"),
                (keys(profile) && !has_early_keys, KEYS),
                // Without a role, the CLI does not look at this.
                (has(CREDENTIAL_SOURCE), CREDENTIAL_SOURCE),
            ];
            let session = get("sso_session");
            let session = session.and_then(|session| set.sso_session(&session));
            let of_session = session.and_then(|session| session.get("sso_region"));
            Some(Profile {
                name: name.to_owned(),
                sso_region: of_session.map(str::to_owned).or_else(|| get("sso_region")),
                has_role: has("role_arn") && !has_token,
                token_file: get("web_identity_token_file"),
                logins: logins
                    .into_iter()
                    .filter_map(|(is_set, key)| is_set.then_some(key))
                    .collect(),
                account: role_account.or_else(|| get("sso_account_id")),
                // An empty one is like none.
                region: get("region").filter(|region| !region.trim().is_empty()),
                source: get("source_profile"),
                has_service_endpoints: get("services").is_some(),
                // The AWS library ignores an empty one.
                endpoint: get("endpoint_url").filter(|value| !value.trim().is_empty()),
                ignores_endpoint: get("ignore_configured_endpoint_urls")
                    .is_some_and(|value| is_true(&value)),
                needs_mfa: get("mfa_serial").is_some(),
                other_addresses: ["use_fips_endpoint", "use_dualstack_endpoint"]
                    .into_iter()
                    .find(|key| get(key).is_some_and(|value| is_true(&value))),
                metadata_endpoint: get(METADATA_ENDPOINT),
            })
        })
        .collect();
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(profiles)
}

/// A login, and where to send requests with it.
pub struct Login {
    /// No call was made with them yet, so AWS may still refuse them.
    pub keys: Keys,
    /// [`START_REGION`] if nothing says a region.
    pub region: String,
    /// Whether the user or their setup named it.
    pub has_region: bool,
    /// AWS, unless the user's setup names an address on this machine.
    pub endpoint: Endpoint,
    /// Where it comes from, for the user. Has no part of a key.
    pub source: String,
}

impl Login {
    /// Without a profile, this uses whatever the AWS CLI would use.
    pub async fn start(profile: Option<&str>, region: Option<&str>) -> Result<Self, LoginError> {
        let known = profiles().await?;
        let wanted = profile.map(str::to_owned).or_else(profile_variable);
        if let Some(name) = wanted
            .clone()
            .filter(|name| known.iter().all(|known| known.name != *name))
        {
            return Err(LoginError::NoProfile(name));
        }
        let current = wanted.clone().unwrap_or_else(|| DEFAULT.to_owned());
        let chain = chain(&known, &current);
        // Before anything is sent. The login itself also talks to AWS, and would go to a bad
        // address too.
        refuse_other_addresses(&chain)?;
        if profile.is_none() && has_half_keys() {
            return Err(LoginError::HalfKeys);
        }
        // Keys in environment variables normally win over the profile.
        let uses_profile = profile.is_some() || !has_keys_in_variables();
        if uses_profile {
            refuse_two_logins(&chain)?;
            check_sso_region(&chain)?;
        }
        refuse_role_and_profile(profile, &chain)?;

        let region = chosen_region(profile, region, &chain);
        if let Some(name) = &region {
            check_region_name(name)?;
        }

        let bundle = set("AWS_CA_BUNDLE")
            .map(fs::read)
            .transpose()
            .map_err(|_| EndpointError::Certificate)?;
        let certificates = match &bundle {
            Some(pem) => Certificates::read(pem)?,
            None => Certificates::default(),
        };
        let (address, endpoint) = match address(chain.first().copied())? {
            Some((address, setting)) => {
                let endpoint = Endpoint::local(&address, &setting, certificates)?;
                (Some(address), endpoint)
            }
            None => (None, Endpoint::Aws { certificates }),
        };

        let proxy = proxy(variable, Matcher::from_system);
        let proxy_place = proxy.as_ref().map(|(place, _)| *place);
        let http = http_client(bundle, proxy)?;
        let load = |region: Option<String>| {
            let mut loader = aws_config::defaults(BehaviorVersion::latest())
                .http_client(http.clone())
                .timeout_config(time_limits())
                // Otherwise the library reads the settings for it, and panics if it does not know a
                // value, such as `legacy`.
                .retry_config(RetryConfig::standard())
                .profile_name(&current);
            if let Some(region) = region {
                loader = loader.region(Region::new(region));
            }
            loader.load()
        };
        let mut config = load(region).await;
        let is_empty = |region: &Region| region.as_ref().is_empty();
        let has_region = config.region().is_some_and(|region| !is_empty(region));
        if !has_region {
            // Logging in with a role needs one too.
            config = load(Some(START_REGION.to_owned())).await;
        }
        same_address(address.as_deref(), config.endpoint_url())?;
        let region = config.region().cloned();
        let region = region.unwrap_or_else(|| Region::from_static(START_REGION));

        let start = match source_of_keys(profile, &region, http, &config) {
            Some(source) => source
                .provide_credentials()
                .await
                .map(|keys| (keys, source)),
            None => Err(CredentialsError::not_loaded_no_source()),
        };
        let (keys, source) = start
            .map_err(|error| why(&error, &chain, &known, wanted, region.as_ref(), proxy_place))?;

        Ok(Self {
            source: source_name(&keys, &current),
            keys: Keys::new(keys, source),
            region: region.as_ref().to_owned(),
            has_region,
            endpoint,
        })
    }
}

/// For each try of a request to AWS that the login makes. There are three. The AWS library sets no limit
/// for an answer. None of this is about the program in `credential_process`, which can wait for a
/// person.
fn time_limits() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(Duration::from_secs(10))
        .operation_attempt_timeout(Duration::from_secs(20))
        .build()
}

/// The region that the user or their setup names.
fn chosen_region(
    profile: Option<&str>,
    region: Option<&str>,
    chain: &[&Profile],
) -> Option<String> {
    // The user picked this profile, so its region wins over AWS_REGION.
    let picked = chain.first().filter(|_| profile.is_some());
    region
        .map(str::to_owned)
        .or_else(|| picked.and_then(|picked| picked.region.clone()))
        // The AWS library would take an empty one.
        .or_else(|| {
            ["AWS_REGION", "AWS_DEFAULT_REGION"]
                .into_iter()
                .find_map(set)
        })
        .or_else(|| chain.iter().find_map(|profile| profile.region.clone()))
}

/// Gives the keys of the profile that the user picked, or else those that the AWS library finds.
fn source_of_keys(
    profile: Option<&str>,
    region: &Region,
    http: SharedHttpClient,
    config: &SdkConfig,
) -> Option<SharedCredentialsProvider> {
    let Some(name) = profile else {
        return config.credentials_provider();
    };
    // The user picked this profile, so using another account would be a nasty surprise.
    let settings = ProviderConfig::without_region()
        .with_region(Some(region.clone()))
        .with_http_client(http)
        .with_timeout_config(time_limits())
        .with_retry_config(RetryConfig::standard());
    let source = ProfileFileCredentialsProvider::builder()
        .configure(&settings)
        .profile_name(name);
    Some(SharedCredentialsProvider::new(source.build()))
}

/// Where a login comes from, as the user knows it.
fn source_name(keys: &Credentials, profile: &str) -> String {
    use AwsCredentialFeature::{
        CredentialsEnvVars, CredentialsHttp, CredentialsImds, CredentialsProfile,
    };
    let from = keys.get_property::<Vec<AwsCredentialFeature>>();
    let is = |one: &AwsCredentialFeature| from.is_some_and(|all| all.contains(one));
    // A profile can also use one of the others.
    if is(&CredentialsProfile) {
        format!("the profile {profile:?}")
    } else if is(&CredentialsEnvVars) {
        KEYS_IN_VARIABLES.to_owned()
    } else if is(&CredentialsHttp) {
        CONTAINER.to_owned()
    } else if is(&CredentialsImds) {
        "the role of this server".to_owned()
    } else {
        ROLE_IN_VARIABLES.to_owned()
    }
}

const KEYS_IN_VARIABLES: &str = "the keys in AWS_ACCESS_KEY_ID";
const ROLE_IN_VARIABLES: &str = "the role in AWS_ROLE_ARN";
const CONTAINER: &str = "this container";

/// Where a login comes from that no profile names, if there is one that the AWS CLI would use.
pub fn login_without_profile(profiles: &[Profile]) -> Option<&'static str> {
    if has_keys_in_variables() {
        return Some(KEYS_IN_VARIABLES);
    }
    // The others come after the current profile.
    let current = profile_variable().unwrap_or_else(|| DEFAULT.to_owned());
    let mut current = profiles.iter().filter(|profile| profile.name == current);
    if current.any(Profile::has_login) {
        return None;
    }
    let is_set = |name: &str| set(name).is_some();
    if has_role_in_variables() {
        return Some(ROLE_IN_VARIABLES);
    }
    [
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    ]
    .into_iter()
    .any(is_set)
    .then_some(CONTAINER)
}

/// Whether a variable says which login to use. If not, the AWS CLI takes the profile `default`.
pub fn is_login_named(profiles: &[Profile]) -> bool {
    profile_variable().is_some()
        || has_role_in_variables()
        || login_without_profile(profiles).is_some()
}

fn has_role_in_variables() -> bool {
    set("AWS_WEB_IDENTITY_TOKEN_FILE").is_some() && set("AWS_ROLE_ARN").is_some()
}

/// The same variables that the AWS library looks at.
fn has_keys_in_variables() -> bool {
    has_text("AWS_ACCESS_KEY_ID") && has_secret_key()
}

/// The AWS library would pass over them without a word and take another login.
fn has_half_keys() -> bool {
    has_text("AWS_ACCESS_KEY_ID") && !has_secret_key()
}

fn has_secret_key() -> bool {
    has_text("AWS_SECRET_ACCESS_KEY") || has_text("SECRET_ACCESS_KEY")
}

fn has_text(name: &str) -> bool {
    set(name).is_some_and(|value| !value.trim().is_empty())
}

/// The address that the user wants instead of AWS, and the name of the setting. One that cannot be
/// read is an error, because the requests would go to the real AWS.
fn address(profile: Option<&Profile>) -> Result<Option<(String, String)>, EndpointError> {
    const VARIABLE: &str = "AWS_ENDPOINT_URL";
    let is_empty = |value: &OsString| value.to_string_lossy().trim().is_empty();
    if let Some(value) = env::var_os(VARIABLE).filter(|value| !is_empty(value)) {
        let invalid = |_| EndpointError::Invalid(VARIABLE.to_owned());
        let value = value.into_string().map_err(invalid)?;
        return Ok(Some((value, VARIABLE.to_owned())));
    }
    Ok(profile.and_then(|profile| {
        let setting = format!("endpoint_url in the profile {:?}", profile.name);
        Some((profile.endpoint.clone()?, setting))
    }))
}

/// The AWS library ignores an address that it cannot read, and would log in at the real AWS. Today it
/// reads the same ones as we do, but a later version may not.
fn same_address(ours: Option<&str>, library: Option<&str>) -> Result<(), EndpointError> {
    if ours == library {
        return Ok(());
    }
    let settings = "the address in AWS_ENDPOINT_URL or endpoint_url";
    Err(EndpointError::Invalid(settings.to_owned()))
}

/// If a profile has several logins, the AWS library does not always take the same one as the CLI.
/// That can be another account.
fn refuse_two_logins(chain: &[&Profile]) -> Result<(), LoginError> {
    for (position, profile) in chain.iter().enumerate() {
        let has = |key| profile.logins.contains(&key);
        let has_keys_first = position > 0 && has(KEYS);
        if profile.has_role && !has_keys_first {
            if has(CREDENTIAL_SOURCE) {
                return Ok(());
            }
            // Otherwise it uses its own login, or that of the next one.
            if profile.source.as_ref() != Some(&profile.name) {
                continue;
            }
        }
        let cli = profile.logins.iter().find(|key| **key != CREDENTIAL_SOURCE);
        let ours = if has_keys_first {
            Some(KEYS)
        } else if has(CREDENTIAL_SOURCE) {
            Some(CREDENTIAL_SOURCE)
        } else {
            // It takes keys last, in whichever file they are.
            let mut others = profile.logins.iter().filter(|key| **key != KEYS);
            others.next().or(profile.logins.first()).copied()
        };
        return match (cli, ours) {
            (Some(cli), Some(ours)) if *cli != ours => Err(LoginError::TwoLogins {
                name: profile.name.clone(),
                cli,
                ours,
            }),
            _ => Ok(()),
        };
    }
    Ok(())
}

/// The AWS library says that the login has ended if it cannot use the name.
fn check_sso_region(chain: &[&Profile]) -> Result<(), LoginError> {
    let Some(last) = chain.last() else {
        return Ok(());
    };
    let is_portal = |login: &&str| login.starts_with("sso_");
    let region = last.sso_region.as_deref();
    let region = region.filter(|_| last.logins.first().is_some_and(is_portal));
    region.map_or(Ok(()), |region| {
        check_region_name(region).map_err(|error| LoginError::SsoRegion {
            name: last.name.clone(),
            error,
        })
    })
}

/// The role in the variables and the login of the profile can be of two accounts.
fn refuse_role_and_profile(profile: Option<&str>, chain: &[&Profile]) -> Result<(), LoginError> {
    // Here the AWS CLI takes the role, except if the profile takes on one itself.
    let has_role_in_variables = has_role_in_variables() && !has_keys_in_variables();
    if let Some(first) = chain
        .first()
        .filter(|_| profile.is_none() && has_role_in_variables)
        && first.has_login()
        && !first.has_role
    {
        return Err(LoginError::RoleAndProfile(first.name.clone()));
    }
    Ok(())
}

/// Allows no setting for addresses other than `AWS_ENDPOINT_URL` and `endpoint_url` of the
/// profile, which must be on this machine. We would send requests to real AWS when the user expects
/// something else, and the AWS library would send the login to those addresses, even if
/// `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS` or the same setting of a profile is on.
fn refuse_other_addresses(chain: &[&Profile]) -> Result<(), LoginError> {
    let ignored = set("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS").is_some_and(|value| is_true(&value))
        || chain.iter().any(|profile| profile.ignores_endpoint);
    let variable = env::vars_os()
        .filter(|(_, value)| !value.is_empty())
        .filter_map(|(name, _)| name.into_string().ok())
        .find(|name| {
            name.starts_with("AWS_ENDPOINT_URL_") || ignored && name == "AWS_ENDPOINT_URL"
        });
    if let Some(name) = variable {
        return Err(LoginError::ServiceEndpoint(name));
    }
    let variable = ["AWS_USE_FIPS_ENDPOINT", "AWS_USE_DUALSTACK_ENDPOINT"]
        .into_iter()
        .find(|name| set(name).is_some_and(|value| is_true(&value)));
    if let Some(name) = variable {
        return Err(LoginError::OtherAddresses(name.to_owned()));
    }
    // The AWS library asks these for a login, and believes whatever answers.
    for (name, own) in [
        ("AWS_EC2_METADATA_SERVICE_ENDPOINT", &METADATA_ADDRESSES[..]),
        (
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            &["169.254.170.2", "169.254.170.23", "fd00:ec2::23"],
        ),
    ] {
        if set(name).is_some_and(|address| !is_here_or(&address, own)) {
            return Err(LoginError::LoginSource(name.to_owned()));
        }
    }
    for (position, profile) in chain.iter().enumerate() {
        let name = &profile.name;
        let metadata = profile.metadata_endpoint.as_deref();
        if metadata.is_some_and(|address| !is_here_or(address, &METADATA_ADDRESSES)) {
            let place = format!("{METADATA_ENDPOINT} in profile {name}");
            return Err(LoginError::LoginSource(place));
        }
        if let Some(key) = profile.other_addresses {
            let place = format!("{key} in profile {name}");
            return Err(LoginError::OtherAddresses(place));
        }
        let key = if profile.has_service_endpoints {
            "services"
        } else if profile.endpoint.is_some() && (ignored || position > 0) {
            "endpoint_url"
        } else {
            continue;
        };
        let place = format!("\"{key}\" in profile {name}");
        return Err(LoginError::ServiceEndpoint(place));
    }
    Ok(())
}

/// The first of these variables that is there. If it is empty, nothing is set. The requests to AWS do
/// the same, and both have to take the same way.
fn first_there(
    names: [&'static str; 2],
    get: impl Fn(&str) -> Option<String>,
) -> Option<(&'static str, String)> {
    let found = names.into_iter().find_map(|name| Some((name, get(name)?)));
    found.filter(|(_, value)| !value.is_empty())
}

/// The proxy that a variable names for the requests to AWS, and the addresses that need none. The
/// network library would find the same one, but it ignores them all if `REQUEST_METHOD` is set.
pub(crate) fn proxy_in_variables() -> Option<(String, String)> {
    let mut variables = PROXY_VARIABLES.into_iter();
    let (_, address) = variables.find_map(|names| first_there(names, variable))?;
    Some((with_scheme(address), no_proxy(variable)))
}

fn with_scheme(address: String) -> String {
    if address.contains("://") {
        address
    } else {
        format!("http://{address}")
    }
}

/// The proxy for the login, and where it is set. `system` has what the requests to AWS use, which is
/// the proxy in the settings of macOS if no variable names one.
fn proxy(
    get: impl Fn(&str) -> Option<String>,
    system: impl FnOnce() -> Matcher,
) -> Option<(&'static str, String)> {
    let mut variables = PROXY_VARIABLES.into_iter();
    if let Some(found) = variables.find_map(|names| first_there(names, &get)) {
        return Some(found);
    }
    // No rule in NO_PROXY names this address, except for `*`. The others are checked later.
    let any = "https://any.invalid".parse().ok()?;
    let found = system().intercept(&any)?;
    Some(("the system settings", found.uri().to_string()))
}

/// The addresses that need no proxy. The requests to an emulator on this machine do not use one
/// either.
fn no_proxy(get: impl Fn(&str) -> Option<String>) -> String {
    match first_there(["NO_PROXY", "no_proxy"], get) {
        Some((_, rules)) => format!("{THIS_MACHINE},{rules}"),
        None => THIS_MACHINE.to_owned(),
    }
}

/// What the login uses to send requests. By default, `aws-config` also sends those without encryption
/// through a proxy. These go to the metadata service of a server or a container and return keys, so
/// the proxy could read them or invent some.
///
/// `bundle` replaces the certificates of the system, and was checked before.
fn http_client(
    bundle: Option<Vec<u8>>,
    proxy: Option<(&'static str, String)>,
) -> Result<SharedHttpClient, LoginError> {
    let proxy = match proxy {
        None => ProxyConfig::disabled(),
        Some((place, address)) => {
            if address.to_ascii_lowercase().starts_with("socks") {
                return Err(LoginError::Socks(place));
            }
            // As the requests to AWS read it. The library behind `ProxyConfig` ends a password at
            // the first `@`.
            let address = Url::parse(&with_scheme(address));
            let address = address.map_err(|_| LoginError::Proxy(place))?;
            let proxy =
                ProxyConfig::https(address.as_str()).map_err(|_| LoginError::Proxy(place))?;
            proxy.no_proxy(no_proxy(variable))
        }
    };
    let trusted = match bundle {
        Some(pem) => TrustStore::empty().with_pem_certificate(pem),
        None => TrustStore::default(),
    };
    let tls = TlsContext::builder().with_trust_store(trusted).build();
    let tls = tls.map_err(|_| EndpointError::Certificate)?;
    Ok(http_client_fn(move |settings, components| {
        let mut connector = Connector::builder()
            .tls_provider(Provider::Rustls(CryptoMode::AwsLc))
            .tls_context(tls.clone())
            .proxy_config(proxy.clone())
            .connector_settings(settings.clone());
        connector.set_sleep_impl(components.sleep_impl());
        SharedHttpConnector::new(connector.build())
    }))
}

/// Whether an address is on this machine, or one of `own`.
fn is_here_or(address: &str, own: &[&str]) -> bool {
    let Some(url) = plain_url(address) else {
        return false;
    };
    let ip = match url.host() {
        Some(Host::Domain(name)) => return name == "localhost",
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        None => return false,
    };
    ip.is_loopback() || own.iter().any(|own| own.parse() == Ok(ip))
}

/// Also if it is empty.
fn variable(name: &str) -> Option<String> {
    env::var(name).ok()
}

fn set(name: &str) -> Option<String> {
    variable(name).filter(|value| !value.is_empty())
}

fn is_true(value: &str) -> bool {
    value.eq_ignore_ascii_case("true")
}

/// The selected profile, then the one whose login it borrows, and so on.
fn chain<'a>(known: &'a [Profile], selected: &str) -> Vec<&'a Profile> {
    let mut chain: Vec<&Profile> = Vec::new();
    let mut next = Some(selected.to_owned());
    while let Some(name) = next {
        let profile = known.iter().find(|profile| profile.name == name);
        // The config can have a loop.
        let Some(profile) = profile.filter(|new| chain.iter().all(|old| old.name != new.name))
        else {
            break;
        };
        chain.push(profile);
        next = profile.source.clone();
    }
    chain
}

/// The profile that counts if nothing names one.
pub const DEFAULT: &str = "default";

/// The profile that the user's variables name. Like the AWS CLI, this takes the first variable that
/// is there, and an empty one means the profile `default`.
fn profile_variable() -> Option<String> {
    ["AWS_PROFILE", "AWS_DEFAULT_PROFILE"]
        .into_iter()
        .find_map(env::var_os)
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
}

/// Makes text safe to paste into a shell.
pub fn quote(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./@".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests;
