//! Decides which calls may be sent. Anything it does not know is refused.

use std::collections::BTreeMap;

use serde::Deserialize;
use thiserror::Error;

use crate::rules::{ALLOWLISTS, DENY};

/// Calls must start with one of these, even when someone approved them.
const READ_PREFIXES: &[&str] = &["Describe", "Get", "List"];

/// Calls that return secrets or stored data and are not on the policy's deny list, mostly because
/// their permission has another name.
const ALSO_BLOCKED: &[&str] = &[
    // In IAM, every read of API Gateway is the same action.
    "apigateway:GetApiKey",
    "apigateway:GetApiKeys",
    "apigateway:GetExport",
    "apigateway:GetSdk",
    "apigateway:GetUsagePlanKey",
    "apigateway:GetUsagePlanKeys",
    "lambda:GetLayerVersionByArn",
    "s3:GetPart",
    "s3control:GetDataAccess",
    // These return a new login.
    "sts:GetDelegatedAccessToken",
    "sts:GetFederationToken",
    "sts:GetSessionToken",
    "sts:GetWebIdentityToken",
];

/// Services that IAM calls something else: our name, then IAM's.
const IAM_NAMES: &[(&str, &str)] = &[
    ("apigatewayv2", "apigateway"),
    ("efs", "elasticfilesystem"),
    ("elbv2", "elasticloadbalancing"),
    ("s3control", "s3"),
    ("sfn", "states"),
];

/// Why a list is not used at all. Then no call can be sent.
#[derive(Debug, Error)]
pub enum AllowlistError {
    /// It is not TOML, or has a field that is unknown or missing.
    #[error("the allowlist cannot be read: {0}")]
    Broken(#[from] toml::de::Error),
    /// The policy says what can never be approved, so nothing works without it.
    #[error("the read-only policy cannot be read: {0}")]
    BrokenPolicy(#[from] serde_json::Error),
    /// A list without calls is more likely a mistake.
    #[error("the allowlist is empty")]
    Empty,
    /// A policy that denies nothing is more likely a mistake.
    #[error("the read-only policy denies nothing")]
    NothingDenied,
    /// The call. One entry could approve what the other does not.
    #[error("{0} is in the allowlist twice")]
    Duplicate(String),
    /// The name as it is in the list.
    #[error("{0} must look like service:Call and start with Describe, Get or List")]
    BadName(String),
    /// The call. The deny list of the policy has it, or `ALSO_BLOCKED`.
    #[error("{0} may return secrets or stored data, so it can never be approved")]
    NeverAllowed(String),
}

/// Why a call was not sent.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Refused {
    /// The list has the call, but the owner did not approve it.
    #[error("not approved yet")]
    NotApproved,
    /// The list does not have the call.
    #[error("not on the allowlist")]
    Unknown,
    /// The method and path are not the ones that were reviewed.
    #[error("approved for another address")]
    OtherRoute,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    call: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    approved: bool,
    /// Method and path, for REST services. There, the address decides what is called, so an
    /// approval of the name alone would mean nothing.
    http: Option<String>,
    #[serde(rename = "returns")]
    _returns: String,
}

struct Rule {
    approved: bool,
    http: Option<String>,
}

/// The calls that were reviewed. Everything else is refused.
pub struct Allowlist {
    rules: BTreeMap<String, Rule>,
    local_only: bool,
}

/// Proof that a call passed the allowlist. Only [`Allowlist::check`] can make one, and the
/// client cannot send without it.
pub(crate) struct ApprovedCall<'a> {
    call: &'a str,
    http: Option<&'a str>,
}

impl ApprovedCall<'_> {
    pub(crate) fn name(&self) -> &str {
        self.call
    }

    pub(crate) fn http(&self) -> Option<&str> {
        self.http
    }
}

impl Allowlist {
    /// The reviewed list that is built into the binary.
    pub fn built_in() -> Result<Self, AllowlistError> {
        Self::parse(ALLOWLISTS, false)
    }

    /// A list for tests. It only works with an endpoint on this machine.
    pub fn for_tests(text: &str) -> Result<Self, AllowlistError> {
        Self::parse(&[text], true)
    }

    fn parse(files: &[&str], local_only: bool) -> Result<Self, AllowlistError> {
        let denied = denied_calls()?;
        let mut rules = BTreeMap::new();
        for file in files {
            for entry in toml::from_str::<File>(file)?.call {
                let name = entry.name;
                let valid = name.split_once(':').is_some_and(|(service, call)| {
                    !service.is_empty()
                        && call.chars().all(|c| c.is_ascii_alphanumeric())
                        && READ_PREFIXES.iter().any(|prefix| call.starts_with(prefix))
                });
                if !valid {
                    return Err(AllowlistError::BadName(name));
                }
                if entry.approved && is_denied(&denied, &name) {
                    return Err(AllowlistError::NeverAllowed(name));
                }
                let rule = Rule {
                    approved: entry.approved,
                    http: entry.http,
                };
                if rules.insert(name.clone(), rule).is_some() {
                    return Err(AllowlistError::Duplicate(name));
                }
            }
        }
        if rules.is_empty() {
            return Err(AllowlistError::Empty);
        }
        Ok(Self { rules, local_only })
    }

    pub(crate) fn is_local_only(&self) -> bool {
        self.local_only
    }

    pub(crate) fn check<'a>(
        &self,
        service: &str,
        call: &'a str,
        http: Option<&'a str>,
    ) -> Result<ApprovedCall<'a>, Refused> {
        match self.rules.get(&format!("{service}:{call}")) {
            None => Err(Refused::Unknown),
            Some(rule) if rule.http.as_deref() != http => Err(Refused::OtherRoute),
            Some(rule) if !rule.approved => Err(Refused::NotApproved),
            Some(_) => Ok(ApprovedCall { call, http }),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Policy {
    statement: Vec<Statement>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Statement {
    effect: String,
    action: Vec<String>,
}

fn denied_calls() -> Result<Vec<String>, AllowlistError> {
    let denied: Vec<String> = serde_json::from_str::<Policy>(DENY)?
        .statement
        .into_iter()
        .filter(|statement| statement.effect == "Deny")
        .flat_map(|statement| statement.action)
        .collect();
    if denied.is_empty() {
        return Err(AllowlistError::NothingDenied);
    }
    let also = ALSO_BLOCKED.iter().map(|call| (*call).to_owned());
    Ok(denied.into_iter().chain(also).collect())
}

fn is_denied(denied: &[String], name: &str) -> bool {
    let iam_name = name.split_once(':').and_then(|(service, call)| {
        let (_, other) = IAM_NAMES.iter().find(|(ours, _)| *ours == service)?;
        Some(format!("{other}:{call}"))
    });
    denied.iter().any(|pattern| {
        matches(pattern, name) || iam_name.as_ref().is_some_and(|name| matches(pattern, name))
    })
}

/// Matches an IAM action, which may end in `*`.
fn matches(pattern: &str, call: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => call.starts_with(prefix),
        None => call == pattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::ALLOW;

    fn entry(name: &str, approved: bool) -> String {
        format!("[[call]]\nname = \"{name}\"\napproved = {approved}\nreturns = \"x\"\n")
    }

    #[test]
    fn only_approved_calls_pass() {
        let text = entry("sqs:ListQueues", true) + &entry("sqs:ListQueueTags", false);
        let list = Allowlist::for_tests(&text).unwrap();
        assert!(list.check("sqs", "ListQueues", None).is_ok());
        assert_eq!(
            list.check("sqs", "ListQueueTags", None).err(),
            Some(Refused::NotApproved)
        );
        assert_eq!(
            list.check("sqs", "SendMessage", None).err(),
            Some(Refused::Unknown)
        );
        assert_eq!(
            list.check("iam", "ListQueues", None).err(),
            Some(Refused::Unknown)
        );
    }

    #[test]
    fn an_approval_is_for_one_address() {
        let route = "GET /functions/{Name}/urls";
        let text = entry("lambda:ListUrls", true) + &format!("http = \"{route}\"\n");
        let list = Allowlist::for_tests(&text).unwrap();
        assert!(list.check("lambda", "ListUrls", Some(route)).is_ok());
        for other in [None, Some("GET /functions/{Name}")] {
            let refused = list.check("lambda", "ListUrls", other).err();
            assert_eq!(refused, Some(Refused::OtherRoute));
        }
    }

    #[test]
    fn a_missing_or_broken_list_is_an_error() {
        for text in [
            "",
            "call = []",
            "not toml",
            "[[call]]\nname = \"sqs:ListQueues\"",
            "[[call]]\nname = \"sqs:ListQueues\"\napproved = \"yes\"\nreturns = \"x\"",
        ] {
            assert!(Allowlist::for_tests(text).is_err(), "{text}");
        }
        assert!(Allowlist::parse(&[], false).is_err());
        let twice = entry("sqs:ListQueues", false) + &entry("sqs:ListQueues", true);
        assert!(Allowlist::for_tests(&twice).is_err());
    }

    #[test]
    fn dangerous_calls_cannot_be_approved() {
        for name in [
            "sqs:ReceiveMessage",
            "sqs:DeleteQueue",
            "lambda:GetFunction",
            "s3:GetPart",
            "sts:GetSessionToken",
            "sts:GetFederationToken",
            "ssm:GetParameters",
            "apigateway:GetApiKeys",
            "sfn:GetExecutionHistory",
            "elbv2:GetTrustStoreCaCertificatesBundle",
            "s3control:GetDataAccess",
            "ec2:DescribeSpotInstanceRequests",
            "ecs:DescribeTasks",
            "logs:GetLogEvents",
            "cloudformation:GetTemplate",
            "apigateway:GetUsagePlanKeys",
            "cloudfront:GetFunction",
            "ssm:GetDocument",
            "sns:ListEndpointsByPlatformApplication",
            "secretsmanager:GetSecretValue",
            "cognito-idp:ListUsers",
            "cognito-idp:ListUserPoolClientSecrets",
            "cognito-identity:GetCredentialsForIdentity",
            "kinesis:GetRecords",
            "wafv2:GetSampledRequests",
            "cloudwatch:GetMetricData",
            "ListQueues",
            "sqs:List Queues",
        ] {
            assert!(Allowlist::for_tests(&entry(name, true)).is_err(), "{name}");
        }
    }

    /// Every entry of the two deny lists, in their order, with a call that only this entry blocks
    /// and what the call returns. Whoever removes an entry has to remove its reason here too.
    #[rustfmt::skip]
    const BLOCKED: &[(&str, &str, &str)] = &[
        // policy/deny.json
        ("ec2:DescribeInstanceAttribute", "ec2:DescribeInstanceAttribute", "user data"),
        ("ec2:Get*", "ec2:GetPasswordData", "the password of a Windows instance"),
        ("ec2:DescribeVpnConnections", "ec2:DescribeVpnConnections", "keys of the tunnels"),
        ("ec2:DescribeSpotFleetRequests", "ec2:DescribeSpotFleetRequests", "user data"),
        ("ec2:DescribeSpotInstanceRequests", "ec2:DescribeSpotInstanceRequests", "user data"),
        ("ec2:DescribeConversionTasks", "ec2:DescribeConversionTasks", "signed addresses of disk images"),
        ("ec2:DescribeImport*", "ec2:DescribeImportImageTasks", "signed addresses of disk images"),
        ("ec2:DescribeBundleTasks", "ec2:DescribeBundleTasks", "a signed upload policy"),
        ("ecs:DescribeTasks", "ecs:DescribeTasks", "environment variables"),
        ("elasticloadbalancing:GetTrustStore*", "elbv2:GetTrustStoreCaCertificatesBundle", "a signed address"),
        ("iam:GetCredentialReport", "iam:GetCredentialReport", "a report about the logins of all users"),
        ("lambda:GetDurableExecution*", "lambda:GetDurableExecutionHistory", "input and results of runs"),
        ("lambda:GetFunction", "lambda:GetFunction", "a signed address of the code"),
        ("lambda:GetLayerVersion", "lambda:GetLayerVersion", "a signed address of the code"),
        ("s3:GetObject*", "s3:GetObject", "stored data"),
        ("dynamodb:GetItem", "dynamodb:GetItem", "stored data"),
        ("kms:GetParametersForImport", "kms:GetParametersForImport", "a token to import a key"),
        ("secretsmanager:GetSecretValue", "secretsmanager:GetSecretValue", "a secret"),
        ("ssm:Get*", "ssm:GetParameter", "a secret"),
        ("ssm:ListCommand*", "ssm:ListCommands", "parameters of commands"),
        ("logs:Get*", "logs:GetLogEvents", "log lines"),
        ("cloudformation:Get*", "cloudformation:GetTemplate", "a template, which can hold secrets"),
        ("ecr:GetAuthorizationToken", "ecr:GetAuthorizationToken", "a login"),
        ("ecr:GetDownloadUrlForLayer", "ecr:GetDownloadUrlForLayer", "a signed address of an image"),
        ("states:DescribeExecution", "sfn:DescribeExecution", "input and output of a run"),
        ("states:Get*", "sfn:GetExecutionHistory", "input and output of a run"),
        ("cloudformation:DescribeChangeSet", "cloudformation:DescribeChangeSet", "parameters"),
        ("cloudformation:DescribeEvents", "cloudformation:DescribeEvents", "settings of resources"),
        ("cloudformation:DescribeStackEvents", "cloudformation:DescribeStackEvents", "settings of resources"),
        ("cloudformation:DescribeStackResource*", "cloudformation:DescribeStackResourceDrifts", "settings of resources"),
        ("cloudformation:DescribeStackSet", "cloudformation:DescribeStackSet", "a template and parameters"),
        ("cloudformation:DescribeStackInstance", "cloudformation:DescribeStackInstance", "parameters"),
        ("ssm:DescribeAutomation*", "ssm:DescribeAutomationExecutions", "output of runs"),
        ("ssm:DescribeMaintenanceWindow*", "ssm:DescribeMaintenanceWindowTasks", "parameters of tasks"),
        ("ssm:DescribeAssociation", "ssm:DescribeAssociation", "parameters"),
        ("ssm:ListAssociationVersions", "ssm:ListAssociationVersions", "parameters"),
        ("ssm:ListInventoryEntries", "ssm:ListInventoryEntries", "what is on an instance"),
        ("logs:ListAnomalies", "logs:ListAnomalies", "log lines"),
        ("logs:DescribeQueries", "logs:DescribeQueries", "the text of queries"),
        ("acm:GetAcmeExternalAccountBindingCredentials", "acm:GetAcmeExternalAccountBindingCredentials", "a key"),
        ("cloudfront:Get*", "cloudfront:GetFunction", "code"),
        ("sns:GetEndpointAttributes", "sns:GetEndpointAttributes", "the token of a phone"),
        ("sns:ListEndpointsByPlatformApplication", "sns:ListEndpointsByPlatformApplication", "tokens of phones"),
        ("ec2:DescribeVerifiedAccessTrustProviders", "ec2:DescribeVerifiedAccessTrustProviders", "a client secret"),
        ("ecs:DescribeDaemonTaskDefinition", "ecs:DescribeDaemonTaskDefinition", "environment variables"),
        ("ecs:DescribeExpressGatewayService", "ecs:DescribeExpressGatewayService", "environment variables"),
        ("iam:ListVirtualMFADevices", "iam:ListVirtualMFADevices", "the seed of a device"),
        ("rds:DescribeDBProxyTargetGroups", "rds:DescribeDBProxyTargetGroups", "SQL, which can hold a password"),
        ("rds:DescribeOptionGroups", "rds:DescribeOptionGroups", "options, some of them passwords"),
        ("rds:DescribeTenantDatabases", "rds:DescribeTenantDatabases", "a new password"),
        ("lambda:GetFunctionConfiguration", "lambda:GetFunctionConfiguration", "environment variables"),
        ("lambda:ListVersionsByFunction", "lambda:ListVersionsByFunction", "environment variables"),
        ("cloudwatch:DescribeAlarmContributors", "cloudwatch:DescribeAlarmContributors", "values of a metric"),
        ("cloudwatch:DescribeAlarmHistory", "cloudwatch:DescribeAlarmHistory", "values of a metric"),
        ("cloudwatch:GetInsightRuleReport", "cloudwatch:GetInsightRuleReport", "who causes the most log lines"),
        ("cloudwatch:GetMetricData*", "cloudwatch:GetMetricData", "values of metrics"),
        ("cloudwatch:GetMetricStatistics", "cloudwatch:GetMetricStatistics", "values of a metric"),
        ("cloudwatch:GetMetricWidgetImage", "cloudwatch:GetMetricWidgetImage", "a picture of metrics"),
        ("cognito-identity:DescribeIdentity", "cognito-identity:DescribeIdentity", "a person"),
        ("cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetCredentialsForIdentity", "a login"),
        ("cognito-identity:GetId", "cognito-identity:GetId", "the ID of a person"),
        ("cognito-identity:GetOpenIdToken*", "cognito-identity:GetOpenIdToken", "a login"),
        ("cognito-identity:ListIdentities", "cognito-identity:ListIdentities", "people"),
        ("cognito-idp:DescribeUserImportJob", "cognito-idp:DescribeUserImportJob", "a signed address for a list of users"),
        ("cognito-idp:GetClientToken", "cognito-idp:GetClientToken", "a login"),
        ("cognito-idp:GetDerivedToken", "cognito-idp:GetDerivedToken", "a login"),
        ("cognito-idp:GetDevice", "cognito-idp:GetDevice", "a device of a user"),
        ("cognito-idp:GetGroup", "cognito-idp:GetGroup", "a group of users"),
        ("cognito-idp:GetTokensFromRefreshToken", "cognito-idp:GetTokensFromRefreshToken", "a login"),
        ("cognito-idp:GetUser", "cognito-idp:GetUser", "a user"),
        ("cognito-idp:GetUserAttributeVerificationCode", "cognito-idp:GetUserAttributeVerificationCode", "where a code for a user went"),
        ("cognito-idp:GetUserAuthFactors", "cognito-idp:GetUserAuthFactors", "how a user signs in"),
        ("cognito-idp:ListDevices", "cognito-idp:ListDevices", "devices of a user"),
        ("cognito-idp:ListGroups", "cognito-idp:ListGroups", "groups of users"),
        ("cognito-idp:ListUserImportJobs", "cognito-idp:ListUserImportJobs", "signed addresses for lists of users"),
        ("cognito-idp:ListUserPoolClientSecrets", "cognito-idp:ListUserPoolClientSecrets", "secrets of an app"),
        ("cognito-idp:ListUserSessions", "cognito-idp:ListUserSessions", "where a user is signed in"),
        ("cognito-idp:ListUsers*", "cognito-idp:ListUsers", "users"),
        ("cognito-idp:ListWebAuthnCredentials", "cognito-idp:ListWebAuthnCredentials", "passkeys of a user"),
        ("kinesis:GetRecords", "kinesis:GetRecords", "stored data"),
        ("kinesis:GetShardIterator", "kinesis:GetShardIterator", "a token to read stored data"),
        ("wafv2:GetDecryptedAPIKey", "wafv2:GetDecryptedAPIKey", "what an API key is for"),
        ("wafv2:GetEvent*", "wafv2:GetEvent", "web requests"),
        ("wafv2:GetRateBasedStatementManagedKeys", "wafv2:GetRateBasedStatementManagedKeys", "addresses of visitors"),
        ("wafv2:GetRevenue*", "wafv2:GetRevenueStatistics", "payments"),
        ("wafv2:GetSampledRequests", "wafv2:GetSampledRequests", "web requests"),
        ("wafv2:GetTopPathStatisticsByTraffic", "wafv2:GetTopPathStatisticsByTraffic", "web requests"),
        ("wafv2:ListAPIKeys", "wafv2:ListAPIKeys", "API keys"),
        ("wafv2:ListEvent*", "wafv2:ListEvents", "web requests"),
        ("wafv2:ListSettlementRecords", "wafv2:ListSettlementRecords", "payments"),
        // ALSO_BLOCKED
        ("apigateway:GetApiKey", "apigateway:GetApiKey", "an API key"),
        ("apigateway:GetApiKeys", "apigateway:GetApiKeys", "API keys"),
        ("apigateway:GetExport", "apigateway:GetExport", "a whole API"),
        ("apigateway:GetSdk", "apigateway:GetSdk", "generated code"),
        ("apigateway:GetUsagePlanKey", "apigateway:GetUsagePlanKey", "an API key"),
        ("apigateway:GetUsagePlanKeys", "apigateway:GetUsagePlanKeys", "API keys"),
        ("lambda:GetLayerVersionByArn", "lambda:GetLayerVersionByArn", "a signed address of the code"),
        ("s3:GetPart", "s3:GetPart", "stored data"),
        ("sts:GetDelegatedAccessToken", "sts:GetDelegatedAccessToken", "a login"),
        ("sts:GetFederationToken", "sts:GetFederationToken", "a login"),
        ("sts:GetSessionToken", "sts:GetSessionToken", "a login"),
        ("sts:GetWebIdentityToken", "sts:GetWebIdentityToken", "a login"),
    ];

    /// Entries for which no call exists that only they block inside the code. Most of them matter
    /// in IAM, for a role that has the policy.
    const NO_CALL_OF_ITS_OWN: &[&str] = &[
        // The code blocks these reads by their names, see `ALSO_BLOCKED`.
        "apigateway:GET",
        // The call belongs to `s3control`, and `ALSO_BLOCKED` has it too.
        "s3:GetDataAccess",
        // These do not start like a read, so the code refuses them anyway.
        "dynamodb:BatchGetItem",
        "dynamodb:PartiQL*",
        "dynamodb:Query",
        "dynamodb:Scan",
        "sqs:ReceiveMessage",
        "kms:Decrypt",
        "kms:GenerateDataKey*",
        "rds:Download*",
        "secretsmanager:BatchGetSecretValue",
        "logs:FilterLogEvents",
        "ecr:BatchGetImage",
        "acm:ExportCertificate",
        "cognito-identity:LookupDeveloperIdentity",
        "cognito-idp:Admin*",
        "kinesis:Receive*",
        "kinesis:SubscribeToShard",
        // This call belongs to the streams of DynamoDB, a service that cloudlore does not have.
        "dynamodb:GetRecords",
        // `s3:GetDataAccess` blocks it as well. Each of the two is there in case the other goes.
        "s3control:GetDataAccess",
    ];

    #[test]
    fn no_entry_of_the_deny_lists_can_go() {
        let denied = denied_calls().unwrap();
        let known: Vec<&str> = BLOCKED
            .iter()
            .map(|(entry, ..)| *entry)
            .chain(NO_CALL_OF_ITS_OWN.iter().copied())
            .collect();
        for entry in &known {
            assert!(denied.iter().any(|d| d == entry), "{entry} is gone");
        }
        for entry in &denied {
            let times = known.iter().filter(|known| *known == entry).count();
            assert_eq!(times, 1, "{entry} needs one line in this test");
        }
        for (entry, call, returns) in BLOCKED {
            let refused = Allowlist::for_tests(&self::entry(call, true)).err();
            assert!(
                matches!(refused, Some(AllowlistError::NeverAllowed(_))),
                "{call} returns {returns}"
            );
            let others: Vec<String> = denied.iter().filter(|d| d != entry).cloned().collect();
            assert!(
                !is_denied(&others, call),
                "{call} does not show what {entry} is for"
            );
        }
    }

    /// In IAM, all reads of API Gateway are one action, so only the addresses tell them apart.
    #[test]
    fn no_address_of_the_deny_list_can_go() {
        let policy: serde_json::Value = serde_json::from_str(DENY).unwrap();
        let resources: Vec<&serde_json::Value> = policy["Statement"]
            .as_array()
            .unwrap()
            .iter()
            .inspect(|statement| assert_eq!(statement["Effect"], "Deny"))
            .map(|statement| &statement["Resource"])
            .collect();
        let addresses = serde_json::json!([
            "arn:aws:apigateway:*::/apikeys*",
            "arn:aws:apigateway:*::/usageplans/*/keys*",
            "arn:aws:apigateway:*::/restapis/*/stages/*/exports/*",
            "arn:aws:apigateway:*::/restapis/*/stages/*/sdks/*",
            "arn:aws:apigateway:*::/apis/*/exports/*"
        ]);
        assert_eq!(resources, [&addresses, &serde_json::json!("*")]);
    }

    #[test]
    fn the_built_in_list_is_valid() {
        assert!(!Allowlist::built_in().unwrap().is_local_only());
    }

    /// Names of IAM actions that differ from the name of the call.
    const OTHER_ACTIONS: &[(&str, &str)] = &[
        (
            "s3:GetBucketAccelerateConfiguration",
            "s3:GetAccelerateConfiguration",
        ),
        ("s3:GetBucketEncryption", "s3:GetEncryptionConfiguration"),
        (
            "s3:GetBucketLifecycleConfiguration",
            "s3:GetLifecycleConfiguration",
        ),
        ("s3:GetBucketReplication", "s3:GetReplicationConfiguration"),
        ("s3:GetPublicAccessBlock", "s3:GetBucketPublicAccessBlock"),
        ("s3:ListBuckets", "s3:ListAllMyBuckets"),
        (
            "s3control:GetPublicAccessBlock",
            "s3:GetAccountPublicAccessBlock",
        ),
    ];

    #[test]
    fn the_policy_allows_every_approved_call() {
        let policy: serde_json::Value = serde_json::from_str(ALLOW).unwrap();
        let allowed: Vec<&str> = policy["Statement"]
            .as_array()
            .unwrap()
            .iter()
            .inspect(|statement| assert_eq!(statement["Effect"], "Allow"))
            .flat_map(|statement| statement["Action"].as_array().unwrap())
            .map(|action| action.as_str().unwrap())
            .collect();
        for name in Allowlist::built_in().unwrap().rules.keys() {
            // This one needs no permission.
            if name == "sts:GetCallerIdentity" {
                continue;
            }
            let (service, call) = name.split_once(':').unwrap();
            let service = IAM_NAMES
                .iter()
                .find(|(ours, _)| *ours == service)
                .map_or(service, |(_, iam)| *iam);
            let action = match OTHER_ACTIONS.iter().find(|(ours, _)| ours == name) {
                Some((_, action)) => (*action).to_owned(),
                None if service == "apigateway" => "apigateway:GET".to_owned(),
                None => format!("{service}:{call}"),
            };
            assert!(
                allowed.iter().any(|pattern| matches(pattern, &action)),
                "{name} needs {action}"
            );
        }
    }

    /// AWS refuses a longer one. Spaces and line breaks do not count.
    #[test]
    fn each_policy_fits_into_one_iam_policy() {
        for policy in [ALLOW, DENY] {
            let size = policy.chars().filter(|c| !c.is_whitespace()).count();
            assert!(size <= 6144, "{size}");
        }
    }
}
