//! Why a login failed, in words that help the user.

use std::error::Error;
use std::fs;

use aws_credential_types::provider::error::CredentialsError;
use thiserror::Error;

use super::{CONFIG_FILES, CREDENTIAL_SOURCE, DEFAULT, Profile, START_REGION, set};
use crate::client::{EndpointError, RegionError};

/// Why a login did not work. Never holds a part of a key or the text of an answer.
#[derive(Debug, Error)]
pub enum LoginError {
    /// One of them can be there and still have a mistake in it.
    #[error("your AWS config files cannot be read. {}", where_to_look(.0.as_ref()))]
    Files(Option<Mistake>),
    /// The name that the user gave, or that a variable has.
    #[error("there is no AWS profile called {0:?}{why}", why = why_unknown(.0))]
    NoProfile(String),
    /// Nothing gave a login. Holds the profile, if one was named.
    #[error(
        "you are not logged in to AWS{}, or the login has expired",
        with(.0.as_deref())
    )]
    Credentials(Option<String>),
    /// The AWS library does not say why it could not renew this kind of login.
    #[error(
        "you are not logged in to AWS{}, or the login has expired. If it should still work, AWS may \
         not have been reached to renew it, so check the network{}.",
        with(.name.as_deref()),
        and_proxy(*.proxy)
    )]
    NotRenewed {
        /// The profile, if one was named.
        name: Option<String>,
        /// Where the proxy is set, such as the name of a variable.
        proxy: Option<&'static str>,
    },
    /// Nothing gave a login, but these profiles could have. Holds their names.
    #[error(
        "nothing says which AWS login to use, and the profile \"default\" has none. Name one of these \
         with --profile or AWS_PROFILE: {0}"
    )]
    NotNamed(String),
    /// AWS answered with a clear no.
    #[error("AWS refused the login{}: {code}. {}", with(.name.as_deref()), what_it_means(code, region))]
    Refused {
        /// The profile, if one was named.
        name: Option<String>,
        /// AWS's error code, and nothing else from the answer.
        code: String,
        /// Where the login was sent.
        region: String,
    },
    /// AWS never sends such an answer, so something in between did.
    #[error(
        "the answer to the login{} does not look like one of AWS. The network may want you to \
         sign in on a page of its own, or a proxy may have refused the request. Check the network{}.",
        with(.name.as_deref()),
        and_proxy(*.proxy)
    )]
    NotAws {
        /// The profile, if one was named.
        name: Option<String>,
        /// Where the proxy is set, such as the name of a variable.
        proxy: Option<&'static str>,
    },
    /// The same login can work later.
    #[error(
        "AWS did not answer the login{}{}. It may be busy or have a problem. Try again in a few \
         minutes.",
        with(.name.as_deref()),
        .code.as_ref().map(|code| format!(": {code}")).unwrap_or_default()
    )]
    Busy {
        /// The profile, if one was named.
        name: Option<String>,
        /// AWS's error code. Nothing if the answer had only a status.
        code: Option<String>,
    },
    /// No answer came, so the login itself may be good.
    #[error(
        "could not reach AWS to log in{}. Check the network{}.{}",
        with(.name.as_deref()),
        match (.proxy, .region) {
            (Some(place), Some(region)) => {
                format!(", the proxy in {place}, and whether the region {region:?} exists")
            }
            (None, Some(region)) => format!(", and whether the region {region:?} exists"),
            (proxy, None) => and_proxy(*proxy),
        },
        match .proxy {
            Some(_) => "",
            None => " If it needs a proxy, set HTTPS_PROXY.",
        }
    )]
    Network {
        /// The profile, if one was named.
        name: Option<String>,
        /// Nothing if the login has a region of its own.
        region: Option<String>,
        /// Where the proxy is set, such as the name of a variable.
        proxy: Option<&'static str>,
    },
    /// Nothing was sent, because the connection was never made.
    #[error(
        "the certificate of the address that logs in is not trusted. If your network has a proxy \
         with its own certificate, name the file with it in AWS_CA_BUNDLE."
    )]
    Untrusted,
    /// `source_profile` names a profile that no config file has.
    #[error(
        "the profile {name:?} takes its login from the profile {source_name:?}, which does not exist"
    )]
    NoSource {
        /// The profile with the setting.
        name: String,
        /// The profile that is not there.
        source_name: String,
    },
    /// Holds the profile, if one was named.
    #[error("the program in credential_process did not return a login{}", with(.0.as_deref()))]
    Program(Option<String>),
    /// The setting that names the file.
    #[error(
        "the file with the login token cannot be read. It is named in {0}. Something else, such as \
         the pod or the build that this runs in, has to put it there."
    )]
    TokenFile(&'static str),
    /// Holds the profile, if one was named.
    #[error(
        "the settings for the login{} do not work. Something is missing, or two of them contradict \
         each other. Check {}.",
        with(.0.as_deref()),
        config_files()
    )]
    Settings(Option<String>),
    /// The two can be of different accounts, so cloudlore does not guess.
    #[error(
        "the profile {name:?} has two logins, {cli} and {ours}. The AWS CLI takes the first one, \
         and cloudlore would take the other. Remove one of them."
    )]
    TwoLogins {
        /// The profile that has both.
        name: String,
        /// The setting that the AWS CLI goes by.
        cli: &'static str,
        /// The setting that the AWS library goes by.
        ours: &'static str,
    },
    /// Other tools stop here too. Another login could be of another account.
    #[error(
        "AWS_ACCESS_KEY_ID is set, but AWS_SECRET_ACCESS_KEY is not. Set both or none of them, or \
         choose a profile with --profile."
    )]
    HalfKeys,
    /// Holds the name of the profile.
    #[error(
        "there are two logins, the role in AWS_ROLE_ARN and the profile {0:?}. The AWS CLI takes the \
         first one, and cloudlore would take the other. Remove one of them, or choose the profile \
         with --profile."
    )]
    RoleAndProfile(String),
    /// The setting, with the profile that has it if it is not a variable.
    #[error(
        "your AWS setup sends some services to another address ({0}). cloudlore does not \
         support that. Set AWS_ENDPOINT_URL instead, or remove the setting."
    )]
    ServiceEndpoint(String),
    /// The setting, with the profile that has it if it is not a variable.
    #[error(
        "your AWS setup takes the login from another address ({0}). cloudlore only accepts one \
         on this machine or one of AWS. Remove the setting."
    )]
    LoginSource(String),
    /// Where the proxy is set, such as the name of a variable.
    #[error("the proxy in {0} is not a valid address")]
    Proxy(&'static str),
    /// Where the proxy is set, such as the name of a variable.
    #[error("the proxy in {0} is a SOCKS proxy. cloudlore only supports HTTP proxies.")]
    Socks(&'static str),
    /// The profile that asks for the code, which the chosen one may only build on.
    #[error(
        "the profile {0:?} asks for an MFA code, which cloudlore cannot do. Use a profile that is \
         already logged in."
    )]
    Mfa(String),
    /// The setting, with the profile that has it if it is not a variable.
    #[error(
        "your AWS setup asks for FIPS or dual-stack addresses ({0}), which cloudlore does not \
         support. Remove the setting to use the normal ones."
    )]
    OtherAddresses(String),
    /// The address of an emulator or the file with certificates is wrong.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// The name of the region is checked before anything is sent.
    #[error(transparent)]
    Region(#[from] RegionError),
    /// The same for the region of the portal that gives the login.
    #[error("sso_region of the profile {name:?} is wrong: {error}")]
    SsoRegion {
        /// The profile, which can have it from its `sso-session`.
        name: String,
        /// What is wrong with the name.
        error: RegionError,
    },
}

/// A line that the AWS library cannot read.
#[derive(Debug, PartialEq, Eq)]
pub struct Mistake {
    file: String,
    line: u32,
}

impl Mistake {
    /// Nothing if the library does not say where it is. Its text also says what is wrong, and this
    /// leaves that out.
    pub(super) fn of(error: &dyn Error) -> Option<Self> {
        let text = error.source()?.to_string();
        let place = text.lines().next()?.strip_prefix("error parsing ")?;
        let (file, line) = place.strip_suffix(':')?.rsplit_once(" on line ")?;
        Some(Self {
            file: file.to_owned(),
            line: line.parse().ok()?,
        })
    }
}

fn where_to_look(mistake: Option<&Mistake>) -> String {
    match mistake {
        Some(Mistake { file, line }) => format!("There is a mistake in line {line} of {file}."),
        None => format!("Check {}.", config_files()),
    }
}

/// The files that the AWS library reads, as the user knows them.
fn config_files() -> String {
    let [config, credentials] = CONFIG_FILES.map(|(variable, usual)| match set(variable) {
        Some(_) => format!("the file in {variable}"),
        None => usual.to_owned(),
    });
    format!("{config} and {credentials}")
}

fn with(name: Option<&str>) -> String {
    name.map(|name| format!(" with the profile {name:?}"))
        .unwrap_or_default()
}

fn and_proxy(place: Option<&str>) -> String {
    place
        .map(|place| format!(" and the proxy in {place}"))
        .unwrap_or_default()
}

/// The AWS library leaves out profiles with other names without a word.
fn why_unknown(name: &str) -> String {
    if is_usual(name) {
        String::new()
    } else {
        format!(". {}", unusual())
    }
}

pub(super) fn unusual() -> String {
    format!(
        "cloudlore cannot use a profile with a space or another unusual character in its name. \
         Give it another name in {}.",
        config_files()
    )
}

pub(super) fn is_usual(name: &str) -> bool {
    let is_usual = |c: char| c.is_ascii_alphanumeric() || "_-/.%@:+".contains(c);
    name.chars().all(is_usual)
}

/// AWS uses these if it has too much to do, or a problem of its own.
fn is_busy(code: &str) -> bool {
    code.contains("Throttl")
        || [
            "ServiceUnavailable",
            "InternalFailure",
            "InternalError",
            "InternalServerError",
            "InternalServerException",
            "RequestLimitExceeded",
            "TooManyRequestsException",
        ]
        .contains(&code)
}

/// Nothing says that the login itself is bad. It did not reach AWS, or AWS has a problem.
pub(super) fn may_work_later(error: &CredentialsError) -> bool {
    let text = format!("{error:?}");
    let text = text.as_str();
    is_unreachable(text)
        || is_broken(text)
        || is_not_aws(text)
        || code_in(text).is_some_and(is_busy)
}

/// A login of `aws login` was there, and AWS gave no new keys for it.
fn is_renewal(text: &str) -> bool {
    text.contains("RefreshFailed {")
}

fn is_unreachable(text: &str) -> bool {
    text.contains("DispatchFailure") || text.contains("TimeoutError")
}

fn is_broken(text: &str) -> bool {
    // The AWS library drops the status of a renewal.
    let has_problem = text.contains("StatusCode(5")
        || is_renewal(text) && text.contains("non_recoverable: false") && !is_not_aws(text);
    code_in(text).is_none() && has_problem
}

/// An answer came, but no error of AWS and nothing that the AWS library can read.
fn is_not_aws(text: &str) -> bool {
    let is_strange = text.contains("raw: Response {") || text.contains("malformed JSON");
    // This one is from the server that cloudlore runs on, and not about the network.
    let is_from_here = text.contains("FailedToLoadToken");
    is_strange && !is_from_here && code_in(text).is_none() && !text.contains("StatusCode(5")
}

/// The error code of AWS in the text of an error.
fn code_in(text: &str) -> Option<&str> {
    let code = text.split("code: Some(\"").nth(1)?.split('"').next()?;
    let is_plain = code.bytes().all(|b| b.is_ascii_alphanumeric());
    (is_plain && (1..=60).contains(&code.len())).then_some(code)
}

fn what_it_means(code: &str, region: &str) -> String {
    let meaning = match code {
        "AccessDenied" | "ForbiddenException" => {
            "The role may not exist, or it does not trust this login."
        }
        "ExpiredToken" | "ExpiredTokenException" => "The login has expired.",
        // Only the renewal of `aws login` has this code.
        "AccessDeniedException" => {
            "The login may not get new keys. It lacks the permission signin:CreateOAuth2Token."
        }
        // Every account has the first region.
        "InvalidClientTokenId" if region == START_REGION => {
            "AWS does not know these keys. They may be deleted."
        }
        "InvalidClientTokenId" => {
            return format!(
                "AWS does not know these keys here. They may be deleted, or the region {region:?} is \
                 switched off for the account."
            );
        }
        "RegionDisabledException" => {
            return format!("The region {region:?} is switched off for the account.");
        }
        "SignatureDoesNotMatch" => "The secret key is wrong, or the clock of this computer is.",
        "InvalidSignatureException"
        | "RequestExpired"
        | "RequestTimeTooSkewed"
        | "SignatureExpired" => "Check that the clock of this computer is right.",
        _ => "Check the settings of the login.",
    };
    meaning.to_owned()
}

/// Only the kind of error is kept. Its text can have parts of answers, addresses and commands.
pub(super) fn why(
    error: &CredentialsError,
    chain: &[&Profile],
    known: &[Profile],
    wanted: Option<String>,
    region: &str,
    proxy: Option<&'static str>,
) -> LoginError {
    if let Some(place) = missing_token(chain) {
        return LoginError::TokenFile(place);
    }
    let last = chain.last().filter(|last| last.has_role);
    if let Some((last, source)) = last.and_then(|last| Some((last, last.source.as_ref()?)))
        && known.iter().all(|known| known.name != *source)
    {
        return LoginError::NoSource {
            name: last.name.clone(),
            source_name: source.clone(),
        };
    }
    // The library found a login in the profile, but could not even start with it.
    let mut logins = chain.last().into_iter().flat_map(|last| &last.logins);
    let has_login = logins.any(|login| *login != CREDENTIAL_SOURCE);
    match error {
        CredentialsError::CredentialsNotLoaded(_) if has_login => {
            return LoginError::Settings(wanted);
        }
        CredentialsError::CredentialsNotLoaded(_) => return no_login(wanted, known),
        CredentialsError::InvalidConfiguration(_) => return LoginError::Settings(wanted),
        _ => {}
    }
    // The others in this profile were never asked.
    let first = chain.last().and_then(|last| last.logins.first()).copied();
    // The types inside belong to libraries that cloudlore does not use itself. This text is never
    // shown.
    let text = format!("{error:?}");
    let is_renewal = is_renewal(&text);
    if is_renewal
        && text.contains("non_recoverable: true")
        && !text.contains("error: InsufficientPermissions")
    {
        return LoginError::Credentials(wanted);
    }
    // The first is a server or container that has no login to give. Nobody asked AWS yet.
    let has_nothing = text.contains("CredentialsNotLoaded")
        || text.contains("Unhandled(Unhandled { source: DispatchFailure");
    if has_nothing && !is_renewal {
        return no_login(wanted, known);
    }
    if text.contains("InvalidCertificate(") {
        return LoginError::Untrusted;
    }
    if is_unreachable(&text) {
        let is_portal = first.is_some_and(|login| login.starts_with("sso_"));
        return LoginError::Network {
            name: wanted,
            region: (!is_portal).then(|| region.to_owned()),
            proxy,
        };
    }
    let code = code_in(&text);
    // Only a role asks for a code, and then AWS says no without one.
    let asks = |profile: &&&Profile| profile.has_role && profile.needs_mfa;
    if code == Some("AccessDenied")
        && let Some(profile) = chain.iter().find(asks)
    {
        return LoginError::Mfa(profile.name.clone());
    }
    if is_broken(&text) || code.is_some_and(is_busy) {
        return LoginError::Busy {
            name: wanted,
            code: code.map(str::to_owned),
        };
    }
    if is_not_aws(&text) {
        return LoginError::NotAws {
            name: wanted,
            proxy,
        };
    }
    if first == Some("sso_session") && text.contains("SourceExpired(") {
        return LoginError::NotRenewed {
            name: wanted,
            proxy,
        };
    }
    match code {
        // This is how AWS's portal says that the login there has ended.
        Some("UnauthorizedException") | None => {
            if first == Some("credential_process") {
                LoginError::Program(wanted)
            } else {
                LoginError::Credentials(wanted)
            }
        }
        Some(code) => LoginError::Refused {
            name: wanted,
            code: code.to_owned(),
            region: region.to_owned(),
        },
    }
}

fn no_login(wanted: Option<String>, known: &[Profile]) -> LoginError {
    let usable = known.iter().filter(|known| known.has_login());
    let names: Vec<&str> = usable.map(|known| known.name.as_str()).collect();
    if wanted.is_some() || names.is_empty() || names.contains(&DEFAULT) {
        return LoginError::Credentials(wanted);
    }
    LoginError::NotNamed(names.join(", "))
}

/// Where the setting is that names a file with a token, if that file cannot be read.
fn missing_token(chain: &[&Profile]) -> Option<&'static str> {
    const VARIABLE: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";
    let is_missing = |path: &str| fs::File::open(path).is_err();
    let last = chain.last();
    // Only if this is the login that was tried.
    if let Some(path) = last.and_then(|last| last.token_file.as_deref()) {
        return is_missing(path).then_some("web_identity_token_file of the profile");
    }
    let has_none = last.is_none_or(|last| !last.has_role && last.logins.is_empty());
    let path = set(VARIABLE).filter(|_| has_none && set("AWS_ROLE_ARN").is_some())?;
    is_missing(&path).then_some(VARIABLE)
}
