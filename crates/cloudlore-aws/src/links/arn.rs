//! Takes ARNs and addresses apart, without knowing which resources there are.

use cloudlore_core::glob;
use std::borrow::Cow;

/// Services whose ARNs hold only a name. In other ARNs a type comes before the name.
const NO_TYPE_IN_ARN: &[&str] = &["s3", "sns", "sqs"];

/// The last ARN in a text that starts with one.
pub(super) fn innermost(arn: &str) -> &str {
    match arn.rfind("arn:aws") {
        Some(at) if arn.starts_with("arn:") => &arn[at..],
        _ => arn,
    }
}

/// Whether `text` only fits the resource `id` because of a wildcard in the name, as in `jobs-*`. A
/// wildcard elsewhere still names it, as in `bucket/*`, or in place of a region or an account.
pub(super) fn is_wildcard_for(text: &str, id: &str) -> bool {
    let mut rest = innermost(text);
    loop {
        let Some(name) = rest.splitn(6, ':').nth(5) else {
            return false;
        };
        // AWS adds six characters to the name of a secret, and this is how a policy says so.
        let name = name.strip_suffix("-??????").unwrap_or(name);
        if !name.contains(['*', '?']) {
            return false;
        }
        if glob(rest.as_bytes(), id.as_bytes()) {
            return true;
        }
        let Some(end) = rest.rfind([':', '/']) else {
            return false;
        };
        rest = &rest[..end];
    }
}

/// The part of an ARN before the first character that is unusual in a name, and whether
/// anything was cut off.
pub(super) fn plain_start(arn: &str) -> (&str, bool) {
    let start = arn
        .split(['+', '=', '@', '*', '?', '$', '%', '~', '!'])
        .next()
        .unwrap_or_default();
    (start, start.len() < arn.len())
}

/// Keeps what is needed to name a resource. A `*` stands for the rest.
pub(super) fn shorten(arn: &str) -> String {
    let (start, was_cut) = plain_start(arn);
    let service = arn.split(':').nth(2).unwrap_or_default();
    let name_from = start.match_indices(':').nth(4).map_or(0, |(at, _)| at + 1);
    let name = &start[name_from..];
    let end = if NO_TYPE_IN_ARN.contains(&service) {
        name.find([':', '/'])
    } else {
        // `role/x` ends at the next `/` or `:`. In `secret:a/b`, the `/` belongs to the name.
        name.find([':', '/']).and_then(|first| {
            let ends: &[char] = if name[first..].starts_with(':') {
                &[':']
            } else {
                &[':', '/']
            };
            Some(first + 1 + name[first + 1..].find(ends)?)
        })
    };
    match end {
        Some(end) => format!("{}*", &start[..=name_from + end]),
        None if was_cut => format!("{start}*"),
        None => start.to_owned(),
    }
}

/// The part of a resource that a policy names, such as `/public/*` for a folder in a bucket.
/// Nothing if it is all of the resource or everything in it.
pub(super) fn part_of<'a>(pattern: &'a str, id: &str) -> Option<&'a str> {
    if let Some((_, rest)) = named_by_id(pattern) {
        return Some(rest).filter(|rest| !rest.trim_matches(['/', '*']).is_empty());
    }
    if glob(pattern.as_bytes(), id.as_bytes()) {
        return None;
    }
    // Cuts at the same places as `resolve`, and the longest start wins there too.
    let mut start = pattern;
    while let Some(end) = start.rfind([':', '/']) {
        start = &pattern[..end];
        if glob(start.as_bytes(), id.as_bytes()) {
            return Some(&pattern[end..]).filter(|part| !matches!(*part, "/*" | ":*"));
        }
    }
    None
}

/// Policies for calling an API or logging in to a database name it by its ID. Returns that and the
/// part behind it, such as the method or the user.
pub(super) fn named_by_id(arn: &str) -> Option<(&str, &str)> {
    let mut parts = arn.splitn(6, ':').skip(2);
    let (service, name) = (parts.next()?, parts.nth(2)?);
    let name = match service {
        "execute-api" => name,
        "rds-db" => name.split_once(':')?.1,
        _ => return None,
    };
    Some(name.split_at(name.find('/').unwrap_or(name.len())))
}

/// The ARN behind one of API Gateway, which writes `...:sqs:path/<account>/<queue>` for a queue
/// and `...:s3:path/<bucket>/<object>` for a bucket.
pub(super) fn behind_api_gateway(arn: &str) -> Option<String> {
    let mut parts = arn.splitn(6, ':');
    let (start, partition) = (parts.next()?, parts.next()?);
    if (start, parts.next()?) != ("arn", "apigateway") {
        return None;
    }
    let (region, service, path) = (parts.next()?, parts.next()?, parts.next()?);
    let mut path = path
        .strip_prefix("path/")?
        .trim_start_matches('/')
        .split('/');
    let first = path.next().filter(|first| !first.is_empty())?;
    match service {
        "sqs" => Some(format!(
            "arn:{partition}:sqs:{region}:{first}:{}",
            path.next()?
        )),
        "s3" => Some(format!("arn:{partition}:s3:::{first}")),
        _ => None,
    }
}

pub(super) fn aws_host(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    // A user name or password in an address is a secret, not a link.
    let plain = url.username().is_empty() && url.password().is_none();
    let host = url.host_str()?;
    (plain && host.ends_with(".amazonaws.com")).then(|| host.to_owned())
}

/// The host of an address that has nothing else, such as the one of a function. A host with a path can
/// belong to many.
pub(super) fn only_host(text: &str) -> Option<String> {
    let host = text.strip_prefix("https://")?;
    plain_host(host.strip_suffix('/').unwrap_or(host))
}

/// How a DNS record may write the address of something else: in lower case, with a dot at the end
/// or with `dualstack.` in front. Returns nothing for text that is not an address.
pub(super) fn plain_host(text: &str) -> Option<String> {
    let host = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    let valid = host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let host = host.strip_prefix("dualstack.").unwrap_or(&host);
    valid.then(|| host.to_owned())
}

/// An image by the address that ECR gives its repository. ECR has others for the same images, for IPv6
/// and with FIPS, such as `1.dkr-ecr.us-east-1.on.aws/app`.
pub(super) fn plain_registry(image: &str) -> Cow<'_, str> {
    let plain = || {
        let (host, rest) = image.split_once('/')?;
        let (account, host) = host.split_once(".dkr")?;
        let region = match host.strip_suffix(".on.aws") {
            Some(host) => host
                .strip_prefix("-ecr.")
                .or(host.strip_prefix("-ecr-fips.")),
            None => host
                .strip_prefix(".ecr-fips.")?
                .strip_suffix(".amazonaws.com"),
        }?;
        Some(format!("{account}.dkr.ecr.{region}.amazonaws.com/{rest}"))
    };
    plain().map_or(Cow::Borrowed(image), Cow::Owned)
}
