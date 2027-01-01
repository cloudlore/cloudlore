//! Which ARNs a pattern in a policy covers.

use super::Resource;
use crate::glob;

pub(super) fn service_of(arn: &str) -> Option<&str> {
    arn.split(':').nth(2)
}

/// Whether a policy for `pattern` is about `arn` or something in it, such as the objects in a
/// bucket.
pub(super) fn covers(pattern: &str, arn: &str) -> bool {
    let mut forms = forms(pattern).into_iter();
    forms.any(|form| glob(form.as_bytes(), arn.as_bytes()))
}

/// What a variable stands for depends on who asks, so it can be anything.
pub(super) fn without_variables(pattern: &str) -> String {
    let mut whole = pattern.to_owned();
    while let Some(start) = whole.find("${") {
        let end = whole[start..]
            .find('}')
            .map_or(whole.len(), |end| start + end + 1);
        whole.replace_range(start..end, "*");
    }
    whole
}

/// The ARNs of the resources that a policy for `pattern` is about, with wildcards: the pattern
/// itself, and the whole if it names something that is not in a copy, such as an object in a bucket or
/// a run of a state machine. What is in a copy, such as a stage of an API, has an ARN of its own.
pub(super) fn forms(pattern: &str) -> Vec<String> {
    let whole = without_variables(pattern);
    let mut all = vec![whole.clone()];
    let [arn, partition, service, region, account, rest] =
        whole.splitn(6, ':').collect::<Vec<_>>()[..]
    else {
        return all;
    };
    let mut add = |service: &str, region: &str, account: &str, rest: &str| {
        let form = format!("{arn}:{partition}:{service}:{region}:{account}:{rest}");
        if !rest.is_empty() && !all.contains(&form) {
            all.push(form);
        }
    };
    let is = |name: &str| glob(service.as_bytes(), name.as_bytes());
    // With a slash, these name other resources of the same type.
    let with_paths = ["cloudwatch", "iam", "logs", "secretsmanager", "ssm"];
    let has_paths = with_paths.into_iter().any(is);
    let mut inside = rest;
    while let Some(start) = inside
        .strip_suffix(":*")
        .or_else(|| inside.strip_suffix("/*").filter(|_| !has_paths))
    {
        inside = start;
        add(service, region, account, inside);
    }
    if is("s3") {
        // Everything after the first slash is in the bucket.
        add("s3", region, account, &up_to(rest, &['/']));
    }
    // Versions, aliases, streams and subscriptions come after the name.
    for (name, start) in [
        ("lambda", "function:"),
        ("logs", "log-group:"),
        ("states", "stateMachine:"),
        ("sns", ""),
    ] {
        if let Some(rest) = rest.strip_prefix(start).filter(|_| is(name)) {
            add(
                name,
                region,
                account,
                &(start.to_owned() + &up_to(rest, &[':'])),
            );
        }
    }
    if is("logs")
        && let Some((group, _)) = rest.split_once(":log-stream:")
    {
        add("logs", region, account, group);
    }
    if is("dynamodb") {
        for part in ["/index/", "/stream/", "/backup/", "/export/", "/import/"] {
            if let Some((table, _)) = rest.split_once(part) {
                add("dynamodb", region, account, table);
            }
        }
        // The copies of a table in all regions have one more ARN.
        if let Some(name) = rest.strip_prefix("global-table/") {
            add("dynamodb", "*", account, &format!("table/{name}"));
        }
    }
    if is("states") {
        // `execution:<machine>:<run>`, or `execution:<machine>/<map>:<run>`.
        for start in ["execution:", "express:", "mapRun:"] {
            if let Some(rest) = rest.strip_prefix(start) {
                let machine = up_to(rest, &[':', '/']);
                add(
                    "states",
                    region,
                    account,
                    &format!("stateMachine:{machine}"),
                );
            }
        }
    }
    if is("ecs") {
        for whole in ecs_forms(rest) {
            add("ecs", region, account, &whole);
        }
    }
    if is("apigateway") {
        // `/restapis/<id>/resources/<id>`, for example. Only stages are in a copy.
        let names: Vec<&str> = rest.splitn(6, '/').collect();
        match names[..] {
            ["", kind @ ("restapis" | "apis"), id, "stages", stage, _] => {
                add(
                    "apigateway",
                    region,
                    account,
                    &format!("/{kind}/{id}/stages/{stage}"),
                );
            }
            ["", "restapis" | "apis", _, "stages", ..] => {}
            ["", kind @ ("restapis" | "apis"), id, _, ..] => {
                add("apigateway", region, account, &format!("/{kind}/{id}"));
            }
            // The paths of a custom domain lead to APIs.
            ["", "domainnames", name, _, ..] => {
                add(
                    "apigateway",
                    region,
                    account,
                    &format!("/domainnames/{name}"),
                );
            }
            _ => {}
        }
    }
    // Calls to an API and logins to a database have their own ARNs in policies. If the ID in one has a
    // wildcard, it can mean every resource of its region. One without leads to a link.
    if is("execute-api") {
        let id = up_to(rest, &['/']);
        for end in ["", "/stages/*"] {
            all.push(format!("arn:*:apigateway:{region}:*apis/{id}{end}"));
        }
    }
    if is("rds-db") {
        let id = up_to(rest.trim_start_matches("dbuser:"), &['/']);
        for kind in ["db", "cluster"] {
            if id.contains(['*', '?']) {
                all.push(format!("arn:*:rds:{region}:{account}:{kind}:*"));
            }
        }
    }
    all
}

/// The start of `text`, up to the first of `ends`.
fn up_to(text: &str, ends: &[char]) -> String {
    let end = text.find(ends).unwrap_or(text.len());
    text[..end].to_owned()
}

/// The ends of the ARNs of the clusters and services that a policy for something in ECS is about.
fn ecs_forms(rest: &str) -> Vec<String> {
    let mut all = Vec::new();
    let after = |start| rest.strip_prefix(start);
    if let Some(rest) = after("task/").or_else(|| after("container-instance/")) {
        let cluster = up_to(rest, &['/']);
        // Without a cluster, it is an ID. See `is_indirect`.
        if rest.contains(['/', '*']) {
            all.push(format!("cluster/{cluster}"));
            if after("task/").is_some() {
                all.push(format!("service/{cluster}/*"));
            }
        }
    }
    for start in ["task-set/", "service-deployment/", "service-revision/"] {
        if let Some(rest) = after(start) {
            let mut names = rest.splitn(3, '/');
            let cluster = names.next().unwrap_or("*");
            let name = names.next().unwrap_or("*");
            all.push(format!("service/{cluster}/{name}"));
        }
    }
    all
}

/// Whether a policy names something that has a resource behind it, and nothing in a copy says which.
pub(super) fn is_indirect(to_ref: &str) -> bool {
    let [_, _, service, _, _, rest] = to_ref.splitn(6, ':').collect::<Vec<_>>()[..] else {
        return false;
    };
    match service {
        "s3" => rest.starts_with("accesspoint/"),
        "rds-db" => rest.starts_with("dbuser:prx-"),
        // An old form without the name of the cluster.
        "ecs" => {
            let id = rest
                .strip_prefix("task/")
                .or_else(|| rest.strip_prefix("container-instance/"));
            id.is_some_and(|id| !id.contains(['/', '*']))
        }
        _ => false,
    }
}

/// Whether `resource` can be what is behind the thing that a policy names.
pub(super) fn may_lead_to(to_ref: &str, resource: &Resource) -> bool {
    let kinds: &[&str] = match service_of(to_ref) {
        Some("s3") => &["s3/bucket"],
        Some("rds-db") => &["rds/db-instance", "rds/db-cluster"],
        Some("ecs") => &["ecs/cluster", "ecs/service"],
        _ => &[],
    };
    kinds.contains(&resource.full_kind().as_str()) && is_indirect(to_ref)
}

/// Something inside a resource, for the services where policies are often about that.
fn part_of(arn: &str) -> Option<String> {
    let part = match service_of(arn)? {
        "s3" => "/x",
        "dynamodb" => "/index/x",
        "logs" => ":log-stream:x",
        _ => return None,
    };
    Some(format!("{arn}{part}"))
}

/// Whether the exceptions of a statement leave out `arn` as a whole. When in doubt it does not, and
/// the reader sees the exceptions.
pub(super) fn leaves_out(statement: &str, arn: &str) -> bool {
    let Some((_, except)) = statement.rsplit_once("NotResource: ") else {
        return false;
    };
    let fits = |text: &str| {
        except
            .split(", ")
            .any(|pattern| !pattern.contains("${") && glob(pattern.as_bytes(), text.as_bytes()))
    };
    fits(arn) && part_of(arn).is_none_or(|part| fits(&part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_covers_what_is_inside_and_any_variable() {
        let queue = "arn:aws:sqs:us-east-1:1:jobs";
        for (pattern, arn, expected) in [
            ("*", queue, true),
            ("arn:aws:sqs:*:*:jo*", queue, true),
            ("arn:aws:sqs:*:*:job", queue, false),
            ("arn:aws:sqs:*:*:${aws:username}", queue, true),
            ("arn:aws:sns:*:*:${aws:username}", queue, false),
            ("arn:aws:sqs:*:*:${broken", queue, true),
            ("arn:aws:s3:::fi*/*", "arn:aws:s3:::files", true),
            (
                "arn:aws:dynamodb:*:*:table/ord*/stream/*",
                "arn:aws:dynamodb:r:1:table/orders",
                true,
            ),
            (
                "arn:aws:dynamodb:*:*:table/ord*/stream/*",
                "arn:aws:dynamodb:r:1:table/users",
                false,
            ),
            (
                "arn:aws:dynamodb:*:*:table/ord*/index/*",
                "arn:aws:dynamodb:r:1:table/orders",
                true,
            ),
            (
                "arn:aws:dynamodb:*:*:table/ord*/backup/*",
                "arn:aws:dynamodb:r:1:table/orders",
                true,
            ),
            (
                "arn:aws:dynamodb:*:*:table/ord*/export/*",
                "arn:aws:dynamodb:r:1:table/orders",
                true,
            ),
            (
                "arn:aws:dynamodb:*:*:table/ord*/import/*",
                "arn:aws:dynamodb:r:1:table/orders",
                true,
            ),
            ("arn:aws:s3:::log*/2026/*", "arn:aws:s3:::logs", true),
            ("arn:aws:s3:::log*/2026/*", "arn:aws:s3:::files", false),
            (
                "arn:aws:logs:*:*:log-group:app:*",
                "arn:aws:logs:r:1:log-group:app",
                true,
            ),
            (
                "arn:aws:secretsmanager:*:*:secret:*/db",
                "arn:aws:secretsmanager:r:1:secret:mail",
                false,
            ),
            (
                "arn:aws:logs:*:*:log-group:/x/*:*:*",
                "arn:aws:logs:r:1:log-group:/x/app",
                true,
            ),
            (
                "arn:aws:logs:*:*:log-group:/y/*:*:*",
                "arn:aws:logs:r:1:log-group:/x/app",
                false,
            ),
            (
                "arn:aws:execute-api:*:*:*",
                "arn:aws:apigateway:r::/restapis/abc",
                true,
            ),
            (
                "arn:aws:execute-api:r:1:*/prod/GET/*",
                "arn:aws:apigateway:r::/apis/abc",
                true,
            ),
            (
                "arn:aws:execute-api:r:1:abc/prod/GET/*",
                "arn:aws:apigateway:r::/apis/abc",
                true,
            ),
            (
                "arn:aws:execute-api:r:1:*/prod/*",
                "arn:aws:apigateway:r::/apis/abc/stages/prod",
                true,
            ),
            (
                "arn:aws:execute-api:r:1:other/*",
                "arn:aws:apigateway:r::/apis/abc",
                false,
            ),
            (
                "arn:aws:execute-api:elsewhere:1:*",
                "arn:aws:apigateway:r::/apis/abc",
                false,
            ),
            (
                "arn:aws:execute-api:*:*:*",
                "arn:aws:apigateway:r::/vpclinks/abc",
                false,
            ),
            (
                "arn:aws:rds-db:*:*:dbuser:*/admin",
                "arn:aws:rds:r:1:db:orders",
                true,
            ),
            (
                "arn:aws:rds-db:r:1:dbuser:*",
                "arn:aws:rds:r:1:cluster:orders",
                true,
            ),
            (
                "arn:aws:rds-db:r:1:dbuser:db-ABC/admin",
                "arn:aws:rds:r:1:db:orders",
                false,
            ),
            (
                "arn:aws:rds-db:r:2:dbuser:*",
                "arn:aws:rds:r:1:db:orders",
                false,
            ),
            (
                "arn:aws:rds-db:*:*:dbuser:*",
                "arn:aws:rds:r:1:subgrp:main",
                false,
            ),
        ] {
            assert_eq!(covers(pattern, arn), expected, "{pattern} {arn}");
        }
    }

    /// The ARN of a subscription is the one of its topic and an ID.
    #[test]
    fn a_policy_about_a_subscription_is_about_its_topic() {
        let topic = "arn:aws:sns:r:1:orders";
        for (pattern, expected) in [
            ("arn:aws:sns:r:1:orders:0a1b2c3d-*", true),
            ("arn:aws:sns:*:*:ord*:0a1b2c3d-1111", true),
            ("arn:aws:sns:r:1:orders-old:0a1b2c3d-*", false),
            ("arn:aws:sqs:r:1:orders:0a1b2c3d-*", false),
        ] {
            assert_eq!(covers(pattern, topic), expected, "{pattern}");
        }
    }

    #[test]
    fn an_exception_only_counts_if_it_covers_everything() {
        let bucket = "arn:aws:s3:::files";
        for (statement, arn, expected) in [
            (
                "sqs:* NotResource: arn:aws:sqs:::a, arn:aws:sqs:::b*",
                "arn:aws:sqs:::bc",
                true,
            ),
            (
                "sqs:* NotResource: arn:aws:sqs:::a",
                "arn:aws:sqs:::b",
                false,
            ),
            (
                "sqs:* NotResource: arn:aws:sqs:::${x}",
                "arn:aws:sqs:::${x}",
                false,
            ),
            ("no exceptions here", "arn:aws:sqs:::b", false),
            // The objects are not left out, or the bucket is not.
            ("s3:* NotResource: arn:aws:s3:::files", bucket, false),
            ("s3:* NotResource: arn:aws:s3:::files/*", bucket, false),
            ("s3:* NotResource: arn:aws:s3:::files*", bucket, true),
            (
                "logs:* NotResource: arn:aws:logs:::log-group:a",
                "arn:aws:logs:::log-group:a",
                false,
            ),
            (
                "logs:* NotResource: arn:aws:logs:::log-group:a*",
                "arn:aws:logs:::log-group:a",
                true,
            ),
            (
                "d:* NotResource: arn:aws:dynamodb:::table/a",
                "arn:aws:dynamodb:::table/a",
                false,
            ),
            (
                "s3:* NotResource: arn:aws:s3:::files, arn:aws:s3:::files/*",
                bucket,
                true,
            ),
        ] {
            assert_eq!(leaves_out(statement, arn), expected, "{statement} {arn}");
        }
    }
}
