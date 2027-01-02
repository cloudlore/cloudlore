#!/usr/bin/env python3
"""Asks AWS again through the official AWS CLI and compares the answers with a cloudlore copy.

  python3 scripts/verify-copy.py --copy ./cloudlore --profile NAME

It prints only what differs, and a table of what it compared and what it could not compare.

It is a second opinion. The list of calls below was written by hand from the commands of the AWS
CLI, and the CLI does the paging and the reading of answers. Nothing here comes from cloudlore's
plans or code. It needs Python 3.9 or later and the AWS CLI version 2, and nothing else.

What it does not do:
- It cannot change anything. It only runs the pairs in COMMANDS, which all list, describe or get
  settings, and it checks that right before each run. Every pair is also a call on cloudlore's own
  approved allowlist, and none returns a secret value or stored data. Some answers can hold secrets
  that somebody put into a setting, such as environment variables. They stay in memory.
- It never prints the value of a setting, except yes/no and plain numbers that AWS itself defines.
- It hides account numbers in everything it prints. Names of resources and settings are shown.
- It writes no files.

Exit code: 0 no difference, 1 differences, 2 it could not run, 3 no difference but some checks
could not be made.
"""
import argparse
import collections
import concurrent.futures
import copy as copying
import datetime
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

# ---------------------------------------------------------------------------------------------
# The only commands this script can run.

COMMANDS = {
    "sts": "get-caller-identity",
    "acm": "list-certificates describe-certificate",
    "apigateway": "get-rest-apis get-stages get-resources get-authorizers get-vpc-links get-account",
    "apigatewayv2": "get-apis get-stages get-integrations get-routes get-authorizers"
    " get-domain-names get-api-mappings get-vpc-links",
    "application-autoscaling": "describe-scalable-targets describe-scaling-policies describe-scheduled-actions",
    "autoscaling": "describe-auto-scaling-groups describe-launch-configurations describe-policies"
    " describe-scheduled-actions describe-notification-configurations describe-lifecycle-hooks",
    "cloudformation": "describe-stacks list-stack-resources",
    "cloudfront": "list-distributions",
    "cloudwatch": "describe-alarms list-metric-streams get-metric-stream",
    "cognito-identity": "list-identity-pools get-identity-pool-roles",
    "cognito-idp": "list-user-pools list-user-pool-clients list-identity-providers list-resource-servers"
    " describe-user-pool describe-user-pool-domain get-user-pool-mfa-config get-log-delivery-configuration",
    "dynamodb": "list-tables describe-table describe-continuous-backups describe-time-to-live"
    " describe-kinesis-streaming-destination get-resource-policy",
    "ec2": "describe-instances describe-vpcs describe-subnets describe-route-tables"
    " describe-internet-gateways describe-nat-gateways describe-vpc-endpoints describe-security-groups describe-volumes"
    " describe-addresses describe-launch-templates describe-launch-template-versions"
    " describe-network-interfaces describe-network-acls",
    "ecr": "describe-repositories describe-pull-through-cache-rules get-repository-policy"
    " get-lifecycle-policy",
    "ecs": "list-clusters list-services list-task-definition-families describe-clusters"
    " describe-services describe-task-definition",
    "efs": "describe-file-systems describe-mount-targets describe-access-points"
    " describe-mount-target-security-groups describe-file-system-policy describe-backup-policy"
    " describe-lifecycle-configuration describe-replication-configurations",
    "eks": "list-clusters list-nodegroups list-addons list-fargate-profiles list-access-entries"
    " list-pod-identity-associations list-associated-access-policies describe-cluster"
    " describe-nodegroup describe-addon describe-fargate-profile describe-access-entry"
    " describe-pod-identity-association",
    "elasticache": "describe-replication-groups describe-cache-clusters describe-serverless-caches"
    " describe-cache-subnet-groups",
    "elbv2": "describe-load-balancers describe-target-groups describe-listeners describe-rules"
    " describe-target-health",
    "events": "list-event-buses list-rules list-connections list-api-destinations"
    " describe-event-bus list-targets-by-rule",
    "firehose": "list-delivery-streams",
    "iam": "get-account-authorization-details list-instance-profiles list-roles",
    "kinesis": "list-streams list-stream-consumers describe-stream-summary get-resource-policy",
    "kms": "list-keys list-aliases describe-key get-key-policy get-key-rotation-status list-grants",
    "lambda": "list-functions list-event-source-mappings get-policy list-function-url-configs"
    " list-function-event-invoke-configs",
    "logs": "describe-log-groups describe-resource-policies describe-metric-filters"
    " describe-subscription-filters",
    "rds": "describe-db-instances describe-db-clusters describe-db-subnet-groups",
    "resourcegroupstaggingapi": "get-resources",
    "route53": "list-hosted-zones get-hosted-zone list-resource-record-sets",
    "s3api": "list-buckets get-bucket-policy get-public-access-block get-bucket-acl"
    " get-bucket-ownership-controls get-bucket-encryption get-bucket-versioning get-bucket-logging"
    " get-bucket-notification-configuration get-bucket-replication get-bucket-website"
    " get-bucket-lifecycle-configuration",
    "s3control": "get-public-access-block",
    "scheduler": "list-schedule-groups list-schedules get-schedule",
    "secretsmanager": "list-secrets get-resource-policy",
    "sns": "list-topics get-topic-attributes list-subscriptions-by-topic",
    "sqs": "list-queues get-queue-attributes",
    "ssm": "describe-parameters",
    "stepfunctions": "list-state-machines describe-state-machine list-activities",
    "wafv2": "list-web-acls list-rule-groups list-ip-sets list-regex-pattern-sets get-web-acl get-rule-group"
    " get-ip-set get-regex-pattern-set get-permission-policy list-resources-for-web-acl"
    " list-logging-configurations",
}
COMMANDS = {service: frozenset(names.split()) for service, names in COMMANDS.items()}

# A second check that does not depend on the list above being right.
READS = re.compile(r"(list|describe|get)-[a-z0-9-]+\Z")
NEVER = re.compile(
    r"secret-value|parameters?\Z|parameters?-by|parameter-history|get-object|get-function\Z|log-events"
    r"|query-results|log-record|password|token|credential|get-item|get-records|console-output"
    r"|user-data|instance-attribute|receive|decrypt|data-key|export|api-keys?\Z|template\Z"
    r"|execution-history|download|public-key|shard-iterator|sampled-requests|metric-data|metric-statistics"
    r"|metric-widget|user-pool-client\Z|identity-provider\Z|list-users|get-user\Z|get-id\Z|list-identities"
)
NEVER_EXCEPT = {("ssm", "describe-parameters")}
# Options that would change where the call goes, what it prints or what it reads from this computer.
BAD_OPTIONS = re.compile(
    r"--(endpoint-url|profile|region|output|query|debug|no-sign|no-verify|ca-bundle|cli-|generate)"
)

# An answer that only says that something is not set.
NOT_SET = {
    "NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration", "OwnershipControlsNotFoundError",
    "ServerSideEncryptionConfigurationNotFoundError", "ReplicationConfigurationNotFoundError",
    "NoSuchWebsiteConfiguration", "NoSuchLifecycleConfiguration", "PolicyNotFoundException",
    "RepositoryPolicyNotFoundException", "LifecyclePolicyNotFoundException", "PolicyNotFound",
    "ReplicationNotFound", "WAFNonexistentItemException",
}
DENIED = re.compile(r"AccessDenied|Unauthorized|AuthorizationError|Forbidden|NotAuthorized|OptInRequired|\A403\Z")
LOGIN = re.compile(r"ExpiredToken|InvalidClientTokenId|UnrecognizedClient|SignatureDoesNotMatch|InvalidToken")

HIDDEN = "[hidden]"
PARALLEL = 8


class Stop(Exception):
    """The script cannot go on."""


class CallError(Exception):
    """One call did not work. `code` is AWS's name for the error, never the message."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code
        self.reason = "denied" if DENIED.search(code) else "failed, " + code


def check_command(service, command, args):
    """Refuses everything that is not on the list, or that could be bent into something else."""
    if command not in COMMANDS.get(service, ()):
        raise Stop(f"refused to run a command that is not on the list: {service} {command}")
    if not READS.match(command) or (NEVER.search(command) and (service, command) not in NEVER_EXCEPT):
        raise Stop(f"refused to run a command that is not a harmless read: {service} {command}")
    for arg in args:
        value = arg.split("=", 1)[1] if arg.startswith("--") and "=" in arg else arg
        if BAD_OPTIONS.match(arg):
            raise Stop("refused an option that changes how the AWS CLI works")
        # The CLI would read such a value from a file on this computer.
        if re.match(r"\s*(file|fileb)://", value):
            raise CallError("a name that the AWS CLI would read as a file")


class Aws:
    """Runs the AWS CLI, at most PARALLEL at the same time."""

    def __init__(self, profile, region, endpoint):
        self.region = region
        self.options = ["--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"]
        if profile:
            self.options += ["--profile", profile]
        if endpoint:
            self.options += ["--endpoint-url", endpoint]
        self.environment = dict(os.environ, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off")
        # An address in the config file must not count, and one in the environment must.
        ignored = "false" if os.environ.get("AWS_ENDPOINT_URL") else "true"
        self.environment["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = ignored
        self.environment.setdefault("AWS_RETRY_MODE", "standard")
        self.environment.setdefault("AWS_MAX_ATTEMPTS", "6")
        self.slots = threading.Semaphore(PARALLEL)
        self.lock = threading.Lock()
        self.count = [0]
        self.skeletons = {}

    def in_region(self, region):
        """The same, for another region. They share the limits and the count."""
        other = copying.copy(self)
        other.region = region
        return other

    def run(self, service, command, args, extra=()):
        check_command(service, command, args)
        line = ["aws", service, command, *args, *self.options, *extra]
        with self.slots:
            with self.lock:
                self.count[0] += 1
            done = subprocess.run(
                line, env=self.environment, stdin=subprocess.DEVNULL, capture_output=True, check=False
            )
        text = done.stdout.decode("utf-8", "replace")
        if done.returncode == 0:
            return json.loads(text) if text.strip() else {}
        # Only AWS's name for the error leaves this function. The message can hold names and values.
        message = done.stderr.decode("utf-8", "replace")
        found = re.search(r"An error occurred \(([A-Za-z0-9._:-]+)\)", message)
        code = found[1] if found else f"exit code {done.returncode}"
        if "Could not connect" in message:
            code = "no connection"
        if LOGIN.search(code) or "Unable to locate credentials" in message or "aws sso login" in message:
            raise Stop("the login does not work or has expired. Log in again and start over.")
        raise CallError(code)

    def call(self, service, command, *args, optional=(), region=None):
        """One command with all its pages. `optional` are arguments that an older CLI may not know."""
        extra = ("--region", region or self.region)
        try:
            answer = self.run(service, command, [*args, *optional], extra)
        except CallError as error:
            if not optional or error.code not in ("ParamValidation", "exit code 252"):
                raise
            answer, optional = self.run(service, command, args, extra), ()
        # The CLI follows the pages of most calls. For the few others, do it here.
        marker = "--next-marker" if service == "wafv2" else "--marker"
        for _ in range(1000):
            for field, option in (("NextToken", "--next-token"), ("nextToken", "--next-token"),
                                  ("position", "--position"), ("NextMarker", marker)):
                token = answer.get(field)
                if token:
                    break
            else:
                return answer
            page = self.run(service, command, [*args, *optional, f"{option}={token}"], extra)
            del answer[field]
            if service == "wafv2" and not any(isinstance(x, list) and x for x in page.values()):
                return answer  # WAF can say that there is more when there is not.
            for name, value in page.items():
                if isinstance(value, list) and isinstance(answer.get(name), list):
                    answer[name] += value
                else:
                    answer[name] = value
        raise CallError("too many pages")

    def fields(self, service, command):
        """Every field that this version of the CLI knows in an answer. Sends nothing to AWS."""
        key = (service, command)
        if key not in self.skeletons:
            try:
                self.skeletons[key] = self.run(service, command, [], ("--region", self.region, "--generate-cli-skeleton", "output"))
            except (CallError, ValueError):
                self.skeletons[key] = {}
        return self.skeletons[key]


# ---------------------------------------------------------------------------------------------
# Printing without giving anything away.

class Mask:
    def __init__(self, account):
        dashed = f"{account[:4]}-{account[4:8]}-{account[8:]}"
        self.own = re.compile("|".join(re.escape(x) for x in (account, dashed) if x.strip("-")) or r"(?!)")

    def __call__(self, text):
        text = "".join(c if c.isprintable() else "?" for c in str(text))
        text = self.own.sub("<account>", text)
        # Numbers of other accounts.
        text = re.sub(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])", "<account>", text)
        return text if len(text) <= 220 else text[:217] + "..."


def show_key(key):
    """A name inside a path. Anything that does not look like a plain name is left out."""
    return key if re.fullmatch(r"[A-Za-z$][\w$.:/-]{0,60}", key, re.A) else "{..}"


# ---------------------------------------------------------------------------------------------
# Comparing an answer of the CLI with what the copy kept of the original answer.
#
# The CLI gives numbers, yes/no, dates and its own field names. The copy keeps what AWS sent: in XML
# everything is text, empty lists are empty text, and EC2 calls its fields `ipPermissions`.

# Names of the CLI, and what AWS calls the same field in its answers. Only what the general rules in
# `plain` do not cover.
ALIASES = {
    "description": {"groupdescription"},
    "entries": {"entryset"},
    "isdefault": {"default"},
    "licensespecifications": {"licenseset"},
    "natgatewayaddresses": {"natgatewayaddressset"},
    "productcodeid": {"productcode"},
    "productcodetype": {"type"},
    "publicdnsname": {"dnsname"},
    "publicipaddress": {"ipaddress"},
    "securitygroups": {"groupset"},
    "state": {"instancestate", "status"},
    "statetransitionreason": {"reason"},
    "useridgrouppairs": {"groups"},
    "grants": {"accesscontrollist"},
    "key": {"s3key"},
    "lambdafunctionarn": {"cloudfunction"},
    "lambdafunctionconfigurations": {"cloudfunctionconfiguration"},
    "queuearn": {"queue"},
    "topicarn": {"topic"},
}
# Belongs to the paging or to the transport, not to the resource.
ENVELOPE = {
    "istruncated", "truncated", "maxitems", "marker", "nextmarker", "nexttoken", "startingtoken",
    "position", "responsemetadata", "nextrecordname", "nextrecordtype", "nextrecordidentifier",
    "requestcharged", "grantcount", "__type",
}
# Changes without anybody changing a setting.
LIVE = {
    "rolelastused", "storedbytes", "itemcount", "tablesizebytes", "indexsizebytes",
    "approximatenumberofmessages", "approximatenumberofmessagesdelayed",
    "approximatenumberofmessagesnotvisible", "availableipaddresscount", "lastaccesseddate",
    "latestrestorabletime", "earliestrestorabletime", "latestrestorabledatetime",
    "earliestrestorabledatetime", "runningcount", "pendingcount", "events", "runningtaskscount",
    "pendingtaskscount", "activeservicescount", "registeredcontainerinstancescount", "statistics",
    "runningtaskcount", "pendingtaskcount", "requestedtaskcount", "healthytaskcount",
    "targethealth", "lastprocessingresult", "lastevaluatedat", "lastauthorizedtime",
    "percentprogress", "warmthroughput", "stabilitystatus", "failedtasks", "imagescanfindings",
    "lastlaunchtime", "bytesusedforcache", "statevalue", "statereason", "statereasondata",
    "stateupdatedtimestamp", "statetransitionedtimestamp", "sizeinbytes", "lastreplicatedtimestamp",
    "openshardcount", "estimatednumberofusers",
}
# The copy leaves these out on purpose or by design, always, so they say nothing about one resource.
KNOWN_GAPS = {
    "grantee.type": "the copy leaves out who-kind of a bucket's access list",
    "transitiondefaultminimumobjectsize": "S3 only says it in a header",
}
# Here the order has a meaning.
ORDERED = {"command", "entrypoint", "terminationpolicies", "layers", "cachebehaviors"}
# If two items of a list differ in one of these, they are two different items.
IDENTITY = {"id", "arn", "name", "key", "sid", "groupid", "versionid", "versionnumber", "statement"}

DATE = re.compile(
    r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?\Z"
)
NUMBER = re.compile(r"-?\d+(\.\d+)?([eE][+-]?\d+)?\Z")


def seconds(value):
    """A date of the CLI or of AWS as seconds since 1970, or None."""
    found = DATE.match(value) if isinstance(value, str) else None
    if not found:
        return None
    try:
        base = datetime.datetime(*(int(x) for x in found.groups()[:6]), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    zone, shift = found[8], 0
    if zone and zone != "Z":
        shift = (int(zone[1:3]) * 60 + int(zone[-2:])) * (-60 if zone[0] == "-" else 60)
    return base.timestamp() - shift + float("0." + (found[7] or "0"))


def number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return float(value) if isinstance(value, str) and NUMBER.match(value) else None


def parsed(value):
    """Reads a policy or other JSON inside a text, also if it is encoded like an address."""
    if not isinstance(value, str):
        return value
    text = value.strip()
    if text[:3].upper() in ("%7B", "%5B"):
        text = urllib.parse.unquote(text)
    if text[:1] in ("{", "["):
        try:
            return json.loads(text)
        except ValueError:
            pass
    return value


def empty(value):
    """AWS and the CLI write "nothing" in many ways. All of them count as missing."""
    # Kinesis writes a policy that is not there as `{}`.
    if value in (None, "", "{}"):
        return True
    if isinstance(value, dict):
        return all(empty(x) for x in value.values())
    return isinstance(value, list) and all(empty(x) for x in value)


def plain(name):
    """`tagSet` and `Tags`, or `Rule` and `Rules`, are the same."""
    name = name.lower()
    if name.endswith("set") and len(name) > 4:
        name = name[:-3]
    if name.endswith(("sses", "xes")):
        return name[:-2]
    return name[:-1] if name.endswith("s") and not name.endswith("ss") else name


def has_hidden(value):
    if isinstance(value, dict):
        return any(HIDDEN in k or has_hidden(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_hidden(x) for x in value)
    return isinstance(value, str) and HIDDEN in value


class Result:
    """What came out of one comparison."""

    def __init__(self):
        self.differences = []  # (path, "missing" / "extra" / "different", text to show)
        self.skipped = collections.Counter()
        self.unsure = set()  # names of fields that could not be compared, to print
        self.values = 0

    def add(self, other):
        self.differences += other.differences
        self.unsure |= other.unsure
        self.skipped.update(other.skipped)
        self.values += other.values


def pair_keys(ours, theirs, free):
    """Which field of the CLI is which field of the copy. Exact names first, then looser rules."""
    pairs, left, right = [], list(ours), list(theirs)
    rules = [lambda a, b: a == b]
    if not free:
        rules += [
            lambda a, b: a.lower() == b.lower(),
            lambda a, b: plain(a) == plain(b),
            lambda a, b: b.lower() in ALIASES.get(a.lower(), ()),
        ]
    for same in rules:
        for a in list(left):
            b = next((x for x in right if same(a, x)), None)
            if b is not None:
                pairs.append((a, b))
                left.remove(a)
                right.remove(b)
    return pairs, left, right


def shape_at(shape, keys):
    """The part of the CLI's list of fields at this path. "map" if the user chooses the names."""
    for key in keys:
        if isinstance(shape, list):
            shape = shape[0] if shape else None
        if not isinstance(shape, dict):
            return "map" if shape is not None else None
        if list(shape) == ["KeyName"]:
            shape = shape["KeyName"]
        elif key in shape:
            shape = shape[key]
        else:
            return None
    if isinstance(shape, list):
        shape = shape[0] if shape else None
    if isinstance(shape, dict):
        return "map" if list(shape) == ["KeyName"] else shape
    # A text in the CLI that holds JSON.
    return "map" if shape is not None else None


class Fields:
    """What the CLI knows at a path of an answer."""

    def __init__(self, at=lambda keys: None, renames=False):
        self.at = at
        # Only EC2 and S3 have names in their answers that differ from those of the CLI. Only there
        # an unknown name in the copy can be a field that we know under another name.
        self.renames = renames


def compare(ours, theirs, fields=Fields(), path="", keys=(), free=False):
    """`ours` is from the CLI, `theirs` from the copy."""
    result = Result()
    name = keys[-1].lower() if keys else ""
    if not isinstance(ours, (dict, list)) or not isinstance(theirs, (dict, list)):
        ours, was, theirs = parsed(ours), ours, parsed(theirs)
        # Names inside a policy are the user's own. They are the same on both sides.
        free = free or (isinstance(was, str) and isinstance(ours, (dict, list)))
    if theirs == HIDDEN or (isinstance(theirs, str) and HIDDEN in theirs):
        result.skipped["hidden in the copy"] += 1
        return result
    if empty(ours) and empty(theirs):
        return result

    if isinstance(ours, list) or (isinstance(theirs, list) and empty(ours)):
        compare_lists(result, ours or [], as_list(ours, theirs), fields, path, keys, free, name in ORDERED)
        return result
    # XML does not say whether something is a list, so the copy can have a list of one.
    if isinstance(theirs, list) and len(theirs) == 1:
        theirs = theirs[0]
    if isinstance(ours, dict) and (isinstance(theirs, dict) or empty(theirs)):
        compare_dicts(result, ours, theirs or {}, fields, path, keys, free)
        return result
    if isinstance(theirs, dict) and empty(ours):
        compare_dicts(result, {}, theirs, fields, path, keys, free)
        return result

    result.values += 1
    if empty(theirs) or empty(ours):
        result.differences.append((path, "missing" if empty(theirs) else "extra", ""))
    elif isinstance(ours, (dict, list)) or isinstance(theirs, (dict, list)):
        result.differences.append((path, "different", ""))
    elif not same_scalar(ours, theirs):
        result.differences.append((path, "different", "" if free else harmless(name, ours, theirs)))
    return result


def same_scalar(ours, theirs):
    def text(value):
        return str(value).lower() if isinstance(value, bool) else str(value)

    if text(ours) == text(theirs):
        return True
    a, b = seconds(ours), seconds(theirs)
    if a is not None:
        # The copy can have a date as a number, in seconds or in milliseconds.
        b = b if b is not None else number(theirs)
        return b is not None and (abs(a - b) <= 1 or abs(a - b / 1000) <= 1)
    if isinstance(ours, bool) or isinstance(theirs, bool):
        return text(ours) == text(theirs).lower()
    # Two texts such as "1.10" and "1.1" are versions, not numbers.
    if isinstance(ours, (int, float)) or isinstance(theirs, (int, float)):
        a, b = number(ours), number(theirs)
        return a is not None and a == b
    return False


def harmless(name, ours, theirs):
    """Yes/no and small numbers that AWS itself defines may be shown. Everything else may be secret."""
    if re.search(r"pass|secret|token|key|code|pin|auth|value|id\Z", name):
        return ""
    small = isinstance(ours, bool) or (isinstance(ours, int) and abs(ours) < 100000)
    if small and re.fullmatch(r"true|false|-?\d{1,5}", str(theirs), re.I):
        return f"AWS {str(ours).lower()}, copy {str(theirs).lower()}"
    return ""


def as_list(ours, theirs):
    """XML lists can be wrapped, or be a single value if there is only one item."""
    if empty(theirs):
        return []
    if isinstance(theirs, list):
        return theirs
    if isinstance(theirs, dict) and len(theirs) == 1:
        key, value = next(iter(theirs.items()))
        names = {k.lower() for item in ours or [] if isinstance(item, dict) for k in item}
        if key.lower() not in names:
            return value if isinstance(value, list) else [] if empty(value) else [value]
    return [theirs]


def compare_dicts(result, ours, theirs, fields, path, keys, free):
    ours = {k: v for k, v in ours.items() if not empty(v) and k.lower() not in ENVELOPE}
    theirs = {k: v for k, v in theirs.items() if not empty(v) and k.lower() not in ENVELOPE}
    pairs, left, right = pair_keys(ours, theirs, free)
    for a, b in pairs:
        if not free and a.lower() in LIVE:
            result.skipped["live state, not a setting"] += 1
        else:
            result.add(compare(ours[a], theirs[b], fields, f"{path}.{show_key(a)}", (*keys, a), free))
    if not free:
        left = [k for k in left if not known_gap(result, keys, k)]
        right = [k for k in right if not known_gap(result, keys, k)]
    if not left and not right:
        return
    known = "map" if free else fields.at(keys)
    # A field that this CLI does not know. It may be new, or have another name in AWS's answer.
    unknown = []
    if known != "map":
        names = {k.lower() for k in known or ()}
        unknown = [k for k in right if k.lower() not in names]
    hidden_names = any(HIDDEN in k for k in right)
    for k in left:
        renamed = fields.renames and any(not compare(ours[k], theirs[u], fields, "", keys).differences for u in unknown)
        if renamed or hidden_names:
            result.skipped["not certain which field it is"] += 1
            result.unsure.add(show_key(k))
        else:
            result.values += 1
            result.differences.append((f"{path}.{show_key(k)}", "missing", ""))
    for k in right:
        if k in unknown:
            result.skipped["the CLI does not know the field"] += 1
            result.unsure.add(show_key(k))
        elif HIDDEN not in k:
            if has_hidden(theirs[k]) and not left:
                # It is there and AWS does not have it, whatever the value is.
                result.skipped["hidden in the copy"] += 1
            result.values += 1
            result.differences.append((f"{path}.{show_key(k)}", "extra", ""))


def known_gap(result, keys, key):
    name = key.lower()
    if name in LIVE:
        result.skipped["live state, not a setting"] += 1
        return True
    parent = keys[-1].lower() if keys else ""
    reason = KNOWN_GAPS.get(name) or KNOWN_GAPS.get(f"{parent}.{name}")
    if reason:
        result.skipped[reason] += 1
    return bool(reason)


def label(item):
    """Which item of a list it is, if it has an ID or a name."""
    if isinstance(item, dict):
        for wanted in ("sid", "id", "groupid", "name", "key"):
            for k, v in item.items():
                if k.lower() == wanted and isinstance(v, (str, int)) and HIDDEN not in str(v):
                    return f"[{show_key(str(v))}]"
    return "[]"


def compare_lists(result, ours, theirs, fields, path, keys, free, ordered):
    ours = [x for x in ours if not empty(x)]
    theirs = [x for x in theirs if not empty(x)]

    def one(a, b):
        return compare(a, b, fields, path + label(a), keys, free)

    if ordered:
        for a, b in zip(ours, theirs):
            result.add(one(a, b))
        left, right = ours[len(theirs):], theirs[len(ours):]
    else:
        # First take out what is plainly equal, so that the slow part below only sees the rest.
        known = collections.defaultdict(list)
        for j, b in enumerate(theirs):
            known[fingerprint(b)].append(j)
        left, taken = [], set()
        for a in ours:
            mark = fingerprint(a)
            same = known.get(mark) if mark is not None else None
            if same:
                j = same.pop()
                taken.add(j)
                if free or not isinstance(a, (dict, list)):
                    result.values += leaves(a)
                else:
                    result.add(one(a, theirs[j]))
            else:
                left.append(a)
        right = [b for j, b in enumerate(theirs) if j not in taken]
        if len(left) * len(right) > 40000:
            result.skipped["the list is too long to compare"] += 1
            return
        options = []
        for i, a in enumerate(left):
            for j, b in enumerate(right):
                found = one(a, b)
                bad = len(found.differences)
                # Two items belong together if they are mostly the same.
                if bad == 0 or (isinstance(a, dict) and bad * 2 <= found.values and not clash(a, b)):
                    options.append((bad, sum(found.skipped.values()), i != j, i, j, found))
        used_left, used_right = set(), set()
        for _, _, _, i, j, found in sorted(options, key=lambda x: x[:5]):
            if i not in used_left and j not in used_right:
                used_left.add(i)
                used_right.add(j)
                result.add(found)
        left = [x for i, x in enumerate(left) if i not in used_left]
        right = [x for j, x in enumerate(right) if j not in used_right]
    for items, how in ((left, "missing"), (right, "extra")):
        for item in items:
            result.values += 1
            result.differences.append((path + label(item), how, "an item of the list"))


def leaves(value):
    """How many single values this holds."""
    if isinstance(value, dict):
        return sum(leaves(v) for v in value.values())
    return sum(leaves(v) for v in value) if isinstance(value, list) else int(not empty(value))


def fingerprint(value):
    """The same for two items that are plainly equal. None if that is hard to say."""
    def simple(x):
        if isinstance(x, dict):
            return {plain(k): simple(v) for k, v in x.items() if not empty(v) and k.lower() not in ENVELOPE}
        if isinstance(x, list):
            return sorted((simple(v) for v in x if not empty(v)), key=lambda v: json.dumps(v, sort_keys=True))
        return str(x).lower() if isinstance(x, bool) else str(x)

    return None if has_hidden(value) else json.dumps(simple(value), sort_keys=True)


def clash(a, b):
    """Whether two items have different IDs or names."""
    if not isinstance(b, dict):
        return True
    names = {k.lower(): v for k, v in b.items()}
    return any(
        k.lower() in IDENTITY and isinstance(v, (str, int)) and k.lower() in names
        and not has_hidden(names[k.lower()]) and str(v) != str(names[k.lower()])
        for k, v in a.items()
    )


CHANGED = re.compile(r"creat|modif|updat|launchtime|starttime|registeredat|importedat|lastchanged|attachtime", re.I)


def newest_change(value, name=""):
    """The latest date in an answer that says when something was made or changed."""
    if isinstance(value, dict):
        return max((newest_change(v, k) for k, v in value.items() if k.lower() not in LIVE), default=0)
    if isinstance(value, list):
        return max((newest_change(v, name) for v in value), default=0)
    if CHANGED.search(name):
        date = seconds(value)
        if date is None and isinstance(value, (int, float)) and not isinstance(value, bool):
            date = value / 1000 if value > 1e11 else value
        return date or 0
    return 0


# ---------------------------------------------------------------------------------------------
# The copy.

Resource = collections.namedtuple("Resource", "id service type name arn tags config region")


class Copy:
    def __init__(self, folder):
        path = os.path.abspath(os.path.join(folder, "cloudlore.db"))
        if not os.path.isfile(path):
            raise Stop("there is no cloudlore.db in that folder")
        db = sqlite3.connect("file:" + urllib.parse.quote(path) + "?mode=ro", uri=True)
        try:
            self.meta = dict(db.execute("SELECT key, value FROM meta"))
            rows = db.execute("SELECT id, service, type, name, arn, tags, config, region FROM resources")
            self.resources = {
                r[0]: Resource(*r[:5], json.loads(r[5] or "{}"), json.loads(r[6] or "{}") or {}, r[7]) for r in rows
            }
            self.links = list(db.execute("SELECT from_id, kind, to_id, to_ref FROM links"))
            # What the copy itself says it is missing.
            self.gaps = set(db.execute(
                "SELECT service, lower(call), coalesce(parent, ''), region FROM coverage"
                " WHERE status IN ('denied', 'failed', 'partial')"
            ))
        finally:
            db.close()
        self.by_type = collections.defaultdict(dict)
        for r in self.resources.values():
            self.by_type[r.service, r.type][r.id] = r

    def of(self, service, kind, place):
        """The resources of one type, by ID. `place` is a region, or None for all."""
        return {i: r for i, r in self.by_type.get((service, kind), {}).items() if place in (None, r.region)}

    def find(self, service, kind, arn, name, place=None):
        found = self.resources.get(arn) if arn else None
        if found:
            return found if (found.service, found.type) == (service, kind) else None
        for r in self.of(service, kind, place).values():
            if (arn and r.arn == arn) or (not arn and r.name == name):
                return r
        return None

    def has_gap(self, service, call, place, *parents):
        wanted = (service, call.lower())
        return any(g[:2] == wanted and g[2] in ("", *parents) and place in (None, g[3]) for g in self.gaps)


# ---------------------------------------------------------------------------------------------
# What one service has, according to the CLI.

# Services that give the same answer in every region.
ONCE = {"cloudfront", "iam", "route53", "s3", "s3control"}

class Service:
    def __init__(self, name, aws, copy, account, partition, region, synced):
        # Where its resources are. None if one region says everything.
        self.place = None if name in ONCE else region
        self.name, self.aws, self.copy = name, aws, copy
        self.account, self.partition, self.region, self.synced = account, partition, region, synced
        self.command_name = {"s3": "s3api", "sfn": "stepfunctions"}.get(name, name)
        self.lock = threading.Lock()
        self.found = collections.defaultdict(dict)  # type -> key -> (arn, name, item)
        self.complete = set()  # types whose list came back whole
        self.compared = self.equal = self.values = 0
        self.differences = {}  # key -> (line, date of the last change)
        self.skipped = collections.Counter()
        self.unsure = set()
        self.not_checked = collections.Counter()
        self.expected = set()  # (from type, from arn, kind, to type, to reference)
        self.link_types = set()  # (from type, kind, to type) that are complete

    def arn(self, service, rest, region=None, account=None):
        region = self.region if region is None else region
        account = self.account if account is None else account
        return f"arn:{self.partition}:{service}:{region}:{account}:{rest}"

    def own_id(self, kind, rest):
        """What the copy calls something that AWS gives no ARN."""
        return f"{self.partition}/{self.account}/{self.region}/{self.name}/{kind}/{rest}"

    def call(self, command, *args, **options):
        return self.aws.call(self.command_name, command, *args, **options)

    def ask(self, command, *args, not_set=(), **options):
        """Like `call`, but a call that does not work is noted, and gives None."""
        try:
            return self.call(command, *args, **options)
        except CallError as error:
            if error.code in NOT_SET or error.code in not_set:
                return {}
            self.failed(command, error)
            return None

    def failed(self, command, error):
        with self.lock:
            self.not_checked[f"{command}: {error.reason}"] += 1

    def items(self, kinds, command, field, *args, **options):
        """The items of a list call. `kinds` are the types that are unknown if it does not work."""
        answer = self.ask(command, *args, **options)
        if answer is None:
            return None
        self.complete.update(kinds.split())
        for part in field.split("."):
            answer = (answer or {}).get(part)
        return answer or []

    def many(self, function, items):
        items = list(items)
        with concurrent.futures.ThreadPoolExecutor(max_workers=PARALLEL) as pool:
            return list(pool.map(function, items))

    def parents(self, kind, command, items, function):
        """A list call that runs once per parent. If one fails, the whole type is not complete."""
        answers = self.many(function, items)
        if all(a is not None for a in answers):
            self.complete.add(kind)
        return [a or [] for a in answers]

    def add(self, kind, arn, name, call=None, item=None):
        """A resource exists. With `call`, also compares the item with what the copy has of it."""
        with self.lock:
            self.found[kind][arn or name] = (arn, name, item)
        if call:
            self.settings(kind, arn, name, call, item)

    def settings(self, kind, arn, name, call, item, wrapped=False):
        """Compares the answer of one call. `call` is the command, `wrapped` if the copy has a list."""
        if item is None:
            return
        resource = self.copy.find(self.name, kind, arn, name, self.place)
        if resource is None:
            return  # Reported as missing.
        wanted = call.replace("-", "")
        theirs = next((v for k, v in resource.config.items() if k.lower() == wanted), None)
        if empty(theirs) and self.copy.has_gap(self.name, wanted, self.place, arn, name, resource.id):
            with self.lock:
                self.skipped["the copy says itself that it is missing"] += 1
            return
        fields = Fields(lambda keys: self.fields_at(call, item, keys), self.name in ("ec2", "s3"))
        result = compare(item, theirs, fields)
        changed = newest_change(item)
        with self.lock:
            self.compared += 1
            self.values += result.values
            self.skipped.update(result.skipped)
            self.unsure |= result.unsure
            if not result.differences:
                self.equal += 1
            for path, how, text in result.differences:
                key = ("setting", self.name, kind, arn or name, call, path, how)
                where = path.lstrip(".") or "(all)"
                words = {"missing": "missing in the copy", "extra": "only in the copy", "different": "different"}
                line = f"{self.name}/{kind} {arn or name}  {call}  {where}: {words[how]}"
                self.differences[key] = (line + (f" ({text})" if text else ""), changed)

    def fields_at(self, call, item, keys):
        """Finds the item inside the full answer that the CLI describes, then follows the path."""
        full = self.aws.fields(self.command_name, call)
        names = set(item) if isinstance(item, dict) else set()
        if isinstance(item, list):
            names = {k for x in item if isinstance(x, dict) for k in x}
        best, score = full, -1

        def look(shape, depth):
            nonlocal best, score
            if isinstance(shape, list) and shape:
                look(shape[0], depth)
            elif isinstance(shape, dict):
                hits = len(names & set(shape))
                if hits > score:
                    best, score = shape, hits
                if depth < 4:
                    for x in shape.values():
                        look(x, depth + 1)

        look(full, 0)
        return shape_at(best, keys)

    def link(self, from_type, from_arn, kind, to_type, reference):
        if reference:
            with self.lock:
                self.expected.add((from_type, from_arn, kind, to_type, reference))

    def covers(self, kind, to_type, *from_types):
        """All links of this kind between these types are in `expected`."""
        for from_type in from_types:
            self.link_types.add((from_type, kind, to_type))


SECURITY_GROUP, ROLE, KEY, QUEUE = "ec2/security-group", "iam/role", "kms/key", "sqs/queue"
PROFILE, TARGET_GROUP, TASK = "iam/instance-profile", "elbv2/target-group", "ecs/task-definition"


def tail(text, separator="/"):
    return text.rsplit(separator, 1)[-1]


def batches(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


# ---------------------------------------------------------------------------------------------
# One function per service. Each says which commands list its resources and which show their settings.

def acm(s):
    sizes = "RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"
    items = s.items("certificate", "list-certificates", "CertificateSummaryList", "--includes", f"keyTypes={sizes}")
    for c in items or []:
        s.add("certificate", c["CertificateArn"], c.get("DomainName"), "list-certificates", c)

    def details(c):
        arn = c["CertificateArn"]
        s.settings("certificate", arn, None, "describe-certificate", s.ask("describe-certificate", f"--certificate-arn={arn}"))

    s.many(details, items or [])


def apigateway(s):
    def arn(rest):
        return s.arn("apigateway", rest, account="")

    apis = s.items("rest-api", "get-rest-apis", "items") or []
    for a in apis:
        s.add("rest-api", arn(f"/restapis/{a['id']}"), a.get("name"), "get-rest-apis", a)

    def details(a):
        me, option = arn(f"/restapis/{a['id']}"), f"--rest-api-id={a['id']}"
        s.settings("rest-api", me, None, "get-resources", s.ask("get-resources", option, "--embed", "methods"))
        s.settings("rest-api", me, None, "get-authorizers", s.ask("get-authorizers", option))
        answer = s.ask("get-stages", option)
        return None if answer is None else [(me, x) for x in answer.get("item") or []]

    for stages in s.parents("stage", "get-stages", apis, details):
        for me, x in stages:
            s.add("stage", f"{me}/stages/{x['stageName']}", x["stageName"], "get-stages", x)
    for v in s.items("vpc-link", "get-vpc-links", "items") or []:
        s.add("vpc-link", arn(f"/vpclinks/{v['id']}"), v.get("name"), "get-vpc-links", v)
    account = s.ask("get-account")
    if account is not None:
        s.complete.add("account")
        s.add("account", None, "account", "get-account", account)


def apigatewayv2(s):
    def arn(rest):
        return s.arn("apigateway", rest, account="")

    apis = s.items("api", "get-apis", "Items") or []
    for a in apis:
        s.add("api", arn(f"/apis/{a['ApiId']}"), a.get("Name"), "get-apis", a)

    def details(a):
        me, option = arn(f"/apis/{a['ApiId']}"), f"--api-id={a['ApiId']}"
        for command in ("get-integrations", "get-routes", "get-authorizers"):
            s.settings("api", me, None, command, s.ask(command, option))
        answer = s.ask("get-stages", option)
        return None if answer is None else [(me, x) for x in answer.get("Items") or []]

    for stages in s.parents("stage", "get-stages", apis, details):
        for me, x in stages:
            s.add("stage", f"{me}/stages/{x['StageName']}", x["StageName"], "get-stages", x)
    for d in s.items("domain-name", "get-domain-names", "Items") or []:
        me = arn(f"/domainnames/{d['DomainName']}")
        s.add("domain-name", me, d["DomainName"], "get-domain-names", d)
        s.settings("domain-name", me, None, "get-api-mappings", s.ask("get-api-mappings", f"--domain-name={d['DomainName']}"))
    for v in s.items("vpc-link", "get-vpc-links", "Items") or []:
        me = arn(f"/vpclinks/{v['VpcLinkId']}")
        s.add("vpc-link", me, v.get("Name"), "get-vpc-links", v)
        for g in v.get("SecurityGroupIds") or []:
            s.link("apigatewayv2/vpc-link", me, "protected_by", SECURITY_GROUP, g)
    s.covers("protected_by", SECURITY_GROUP, "apigatewayv2/vpc-link")


def application_autoscaling(s):
    spaces = ("ecs", "dynamodb", "lambda", "rds", "elasticache", "neptune", "ec2", "appstream", "sagemaker", "comprehend",
              "cassandra", "kafka", "elasticmapreduce", "workspaces", "custom-resource")
    for kind, command, field, arn, name in (
        ("scalable-target", "describe-scalable-targets", "ScalableTargets", "ScalableTargetARN", "ResourceId"),
        ("scaling-policy", "describe-scaling-policies", "ScalingPolicies", "PolicyARN", "PolicyName"),
        ("scheduled-action", "describe-scheduled-actions", "ScheduledActions", "ScheduledActionARN", "ScheduledActionName"),
    ):
        def ask(space):
            answer = s.ask(command, f"--service-namespace={space}")
            return None if answer is None else answer.get(field) or []

        for some in s.parents(kind, command, spaces, ask):
            for x in some:
                s.add(kind, x[arn], x[name], command, x)
                if kind == "scalable-target":
                    s.link("application-autoscaling/scalable-target", x[arn], "assumes_role", ROLE, x.get("RoleARN"))


def autoscaling(s):
    managed = ("--include-managed-resources",)
    groups = s.items("group", "describe-auto-scaling-groups", "AutoScalingGroups", optional=managed) or []
    arns = {g["AutoScalingGroupName"]: g["AutoScalingGroupARN"] for g in groups}
    for g in groups:
        s.add("group", g["AutoScalingGroupARN"], g["AutoScalingGroupName"], "describe-auto-scaling-groups", g)
    for command, field in (("describe-policies", "ScalingPolicies"),
                           ("describe-scheduled-actions", "ScheduledUpdateGroupActions"),
                           ("describe-notification-configurations", "NotificationConfigurations")):
        answer = s.ask(command, optional=managed)
        for name, arn in arns.items() if answer is not None else ():
            mine = [x for x in answer.get(field) or [] if x.get("AutoScalingGroupName") == name]
            s.settings("group", arn, None, command, mine)

    def hooks(name):
        answer = s.ask("describe-lifecycle-hooks", f"--auto-scaling-group-name={name}")
        s.settings("group", arns[name], None, "describe-lifecycle-hooks", answer)
        for hook in (answer or {}).get("LifecycleHooks") or []:
            s.link("autoscaling/group", arns[name], "assumes_role", ROLE, hook.get("RoleARN"))

    s.many(hooks, arns)
    for c in s.items("launch-configuration", "describe-launch-configurations", "LaunchConfigurations") or []:
        me = c["LaunchConfigurationARN"]
        s.add("launch-configuration", me, c["LaunchConfigurationName"], "describe-launch-configurations", c)
        for g in c.get("SecurityGroups") or []:
            if g.startswith("sg-"):
                s.link("autoscaling/launch-configuration", me, "protected_by", SECURITY_GROUP, g)


def cloudformation(s):
    stacks = s.items("stack", "describe-stacks", "Stacks") or []
    for x in stacks:
        s.add("stack", x["StackId"], x["StackName"], "describe-stacks", x)
    s.many(lambda x: s.settings("stack", x["StackId"], None, "list-stack-resources",
                                s.ask("list-stack-resources", f"--stack-name={x['StackId']}")), stacks)


def cloudfront(s):
    for d in s.items("distribution", "list-distributions", "DistributionList.Items") or []:
        s.add("distribution", d["ARN"], d["Id"], "list-distributions", d)


def cloudwatch(s):
    answer = s.ask("describe-alarms", "--alarm-types", "MetricAlarm", "CompositeAlarm", "LogAlarm")
    if answer is not None:
        for kind, field in (("alarm", "MetricAlarms"), ("composite-alarm", "CompositeAlarms"), ("log-alarm", "LogAlarms")):
            s.complete.add(kind)
            for x in answer.get(field) or []:
                s.add(kind, x["AlarmArn"], x["AlarmName"], "describe-alarms", x)
                for topic in x.get("AlarmActions") or []:
                    # If its actions are off, the copy only mentions them.
                    if ":sns:" in topic and x.get("ActionsEnabled"):
                        s.link(f"cloudwatch/{kind}", x["AlarmArn"], "invokes", "sns/topic", topic)
    for x in s.items("metric-stream", "list-metric-streams", "Entries") or []:
        s.add("metric-stream", x["Arn"], x["Name"], "list-metric-streams", x)
        answer = s.ask("get-metric-stream", f"--name={x['Name']}")
        s.settings("metric-stream", x["Arn"], None, "get-metric-stream", answer)
        s.link("cloudwatch/metric-stream", x["Arn"], "assumes_role", ROLE, (answer or {}).get("RoleArn"))
        s.link("cloudwatch/metric-stream", x["Arn"], "sends_to", "firehose/delivery-stream", (answer or {}).get("FirehoseArn"))
    s.covers("assumes_role", ROLE, "cloudwatch/metric-stream")


def cognito_identity(s):
    for x in s.items("identity-pool", "list-identity-pools", "IdentityPools", "--max-results=60") or []:
        me = s.arn("cognito-identity", f"identitypool/{x['IdentityPoolId']}")
        s.add("identity-pool", me, x["IdentityPoolName"], "list-identity-pools", x)
        roles = s.ask("get-identity-pool-roles", f"--identity-pool-id={x['IdentityPoolId']}")
        s.settings("identity-pool", me, None, "get-identity-pool-roles", roles)
        for role in ((roles or {}).get("Roles") or {}).values():
            s.link("cognito-identity/identity-pool", me, "assumes_role", ROLE, role)


def cognito_idp(s):
    """The settings of apps and of other services to sign in with hold secrets, so only their lists are here."""
    pools = s.items("user-pool", "list-user-pools", "UserPools", "--max-results=60") or []

    def details(x):
        me, option = s.arn("cognito-idp", f"userpool/{x['Id']}"), f"--user-pool-id={x['Id']}"
        s.add("user-pool", me, x["Name"], "list-user-pools", x)
        for command in ("describe-user-pool", "get-user-pool-mfa-config", "get-log-delivery-configuration", "list-resource-servers"):
            answer = s.ask(command, option, *(["--max-results=50"] if command == "list-resource-servers" else []))
            s.settings("user-pool", me, None, command, answer)
            if command == "describe-user-pool":
                domain = ((answer or {}).get("UserPool") or {}).get("CustomDomain")
        if domain:
            found = s.ask("describe-user-pool-domain", f"--domain={domain}")
            s.settings("user-pool", me, None, "describe-user-pool-domain", found)

    def list_of(command, field):
        def ask(x):
            answer = s.ask(command, f"--user-pool-id={x['Id']}", "--max-results=60")
            return None if answer is None else [(x["Id"], one) for one in answer.get(field) or []]
        return ask

    s.many(details, pools)
    for some in s.parents("user-pool-client", "list-user-pool-clients", pools, list_of("list-user-pool-clients", "UserPoolClients")):
        for _, x in some:
            s.add("user-pool-client", s.own_id("user-pool-client", x["ClientId"]), x["ClientName"], "list-user-pool-clients", x)
    for some in s.parents("identity-provider", "list-identity-providers", pools, list_of("list-identity-providers", "Providers")):
        for pool, x in some:
            me = s.own_id("identity-provider", f"{pool}/{x['ProviderName']}")
            s.add("identity-provider", me, x["ProviderName"], "list-identity-providers", x)


def dynamodb(s):
    tables = s.items("table", "list-tables", "TableNames") or []

    def details(name):
        arn = s.arn("dynamodb", f"table/{name}")
        s.add("table", arn, name)
        for command in ("describe-table", "describe-continuous-backups", "describe-time-to-live",
                        "describe-kinesis-streaming-destination"):
            answer = s.ask(command, f"--table-name={name}")
            s.settings("table", arn, None, command, answer)
            if command == "describe-table" and answer:
                key = (answer["Table"].get("SSEDescription") or {}).get("KMSMasterKeyArn")
                s.link("dynamodb/table", arn, "encrypted_by", KEY, key)
            if command == "describe-kinesis-streaming-destination":
                for x in (answer or {}).get("KinesisDataStreamDestinations") or []:
                    if x.get("DestinationStatus") in ("ACTIVE", "UPDATING"):
                        s.link("dynamodb/table", arn, "sends_to", "kinesis/stream", x["StreamArn"])
        s.settings("table", arn, None, "get-resource-policy", s.ask("get-resource-policy", f"--resource-arn={arn}"))

    s.many(details, tables)
    s.covers("encrypted_by", KEY, "dynamodb/table")


def ec2(s):
    managed = ("--include-managed-resources",)

    def simple(kind, command, field, key, path=None, name=None, optional=()):
        items = s.items(kind, command, field, optional=optional) or []
        if kind == "instance":
            items = [i for r in items for i in r.get("Instances") or []]
        pairs = [(s.arn("ec2", f"{path or kind}/{x[key]}", account=x.get("OwnerId")), x) for x in items]
        for arn, x in pairs:
            s.add(kind, arn, x.get(name) if name else x[key], command, x)
        return pairs

    jobs = [
        ("vpc", "describe-vpcs", "Vpcs", "VpcId"),
        ("subnet", "describe-subnets", "Subnets", "SubnetId"),
        ("route-table", "describe-route-tables", "RouteTables", "RouteTableId"),
        ("internet-gateway", "describe-internet-gateways", "InternetGateways", "InternetGatewayId"),
        ("nat-gateway", "describe-nat-gateways", "NatGateways", "NatGatewayId", "natgateway"),
        ("vpc-endpoint", "describe-vpc-endpoints", "VpcEndpoints", "VpcEndpointId"),
        ("security-group", "describe-security-groups", "SecurityGroups", "GroupId"),
        ("network-acl", "describe-network-acls", "NetworkAcls", "NetworkAclId"),
        ("address", "describe-addresses", "Addresses", "AllocationId", "elastic-ip"),
        ("volume", "describe-volumes", "Volumes", "VolumeId", None, None, managed),
        ("network-interface", "describe-network-interfaces", "NetworkInterfaces", "NetworkInterfaceId", None, None, managed),
        ("instance", "describe-instances", "Reservations", "InstanceId", None, None, managed),
        ("launch-template", "describe-launch-templates", "LaunchTemplates", "LaunchTemplateId", None, None, managed),
    ]
    found = dict(zip((j[0] for j in jobs), s.many(lambda j: simple(*j), jobs)))

    for arn, x in found["volume"]:
        s.link("ec2/volume", arn, "encrypted_by", KEY, x.get("KmsKeyId"))
    for arn, x in found["network-interface"]:
        for g in x.get("Groups") or []:
            s.link("ec2/network-interface", arn, "protected_by", SECURITY_GROUP, g["GroupId"])
    for arn, x in found["vpc-endpoint"]:
        for g in x.get("Groups") or []:
            s.link("ec2/vpc-endpoint", arn, "protected_by", SECURITY_GROUP, g["GroupId"])
    for arn, x in found["instance"]:
        s.link("ec2/instance", arn, "assumes_role", PROFILE, (x.get("IamInstanceProfile") or {}).get("Arn"))
        for g in x.get("SecurityGroups") or []:
            s.link("ec2/instance", arn, "protected_by", SECURITY_GROUP, g["GroupId"])

    if found["launch-template"]:
        answer = s.ask("describe-launch-template-versions", "--versions", "$Latest", "$Default", optional=managed)
        for arn, t in found["launch-template"] if answer is not None else ():
            mine = [v for v in answer["LaunchTemplateVersions"] if v["LaunchTemplateId"] == t["LaunchTemplateId"]]
            s.settings("launch-template", arn, None, "describe-launch-template-versions", mine)
            for v in mine:
                data = v.get("LaunchTemplateData") or {}
                cards = [g for n in data.get("NetworkInterfaces") or [] for g in n.get("Groups") or []]
                for g in (data.get("SecurityGroupIds") or []) + cards:
                    s.link("ec2/launch-template", arn, "protected_by", SECURITY_GROUP, g)
                profile = data.get("IamInstanceProfile") or {}
                s.link("ec2/launch-template", arn, "assumes_role", PROFILE, profile.get("Arn") or profile.get("Name"))
    s.covers("encrypted_by", KEY, "ec2/volume")
    s.covers("protected_by", SECURITY_GROUP, "ec2/instance", "ec2/network-interface", "ec2/launch-template", "ec2/vpc-endpoint")
    s.covers("assumes_role", PROFILE, "ec2/instance", "ec2/launch-template")


def ecr(s):
    repositories = s.items("repository", "describe-repositories", "repositories") or []

    def details(r):
        arn, option = r["repositoryArn"], f"--repository-name={r['repositoryName']}"
        s.add("repository", arn, r["repositoryName"], "describe-repositories", r)
        for command in ("get-repository-policy", "get-lifecycle-policy"):
            s.settings("repository", arn, None, command, s.ask(command, option))
        s.link("ecr/repository", arn, "encrypted_by", KEY, (r.get("encryptionConfiguration") or {}).get("kmsKey"))

    s.many(details, repositories)
    s.covers("encrypted_by", KEY, "ecr/repository")
    for r in s.items("pull-through-cache-rule", "describe-pull-through-cache-rules", "pullThroughCacheRules") or []:
        s.add("pull-through-cache-rule", None, r["ecrRepositoryPrefix"], "describe-pull-through-cache-rules", r)


def ecs(s):
    clusters = s.items("cluster", "list-clusters", "clusterArns") or []
    for arn in clusters:
        s.add("cluster", arn, tail(arn))
    for some in batches(clusters, 100):
        include = ("--include", "ATTACHMENTS", "CONFIGURATIONS", "SETTINGS", "TAGS")
        for c in (s.ask("describe-clusters", "--clusters", *some, *include) or {}).get("clusters") or []:
            s.settings("cluster", c["clusterArn"], None, "describe-clusters", c)

    def services_of(cluster):
        answer = s.ask("list-services", f"--cluster={cluster}")
        return None if answer is None else [(cluster, x) for x in answer.get("serviceArns") or []]

    services, used, whole = s.parents("service", "list-services", clusters, services_of), set(), True
    jobs = [(some[0][0], [x for _, x in some]) for one in services for some in batches(one, 10)]
    answers = s.many(lambda j: s.ask("describe-services", f"--cluster={j[0]}", "--services", *j[1], "--include", "TAGS"), jobs)
    for _, arns in jobs:
        for arn in arns:
            s.add("service", arn, tail(arn))
    for answer in answers:
        whole = whole and answer is not None
        for x in (answer or {}).get("services") or []:
            me = x["serviceArn"]
            s.settings("service", me, None, "describe-services", x)
            running = [x] + (x.get("deployments") or []) + (x.get("taskSets") or [])
            used.update(r["taskDefinition"] for r in running if r.get("taskDefinition"))
            s.link("ecs/service", me, "runs", TASK, x.get("taskDefinition"))
            network = (x.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
            for g in network.get("securityGroups") or []:
                s.link("ecs/service", me, "protected_by", SECURITY_GROUP, g)
    s.covers("protected_by", SECURITY_GROUP, "ecs/service")
    s.covers("runs", TASK, "ecs/service")

    families = s.items("task-definition", "list-task-definition-families", "families", "--status", "ACTIVE")
    # An event rule can start a version that no service runs.
    try:
        for bus in s.aws.call("events", "list-event-buses").get("EventBuses") or []:
            rules = s.aws.call("events", "list-rules", f"--event-bus-name={bus['Name']}").get("Rules") or []
            for rule in rules:
                targets = s.aws.call("events", "list-targets-by-rule", f"--rule={rule['Name']}", f"--event-bus-name={bus['Name']}")
                for t in targets.get("Targets") or []:
                    used.add((t.get("EcsParameters") or {}).get("TaskDefinitionArn"))
    except CallError as error:
        whole = False
        s.failed("task definitions that event rules start", error)
    if not whole:
        s.complete.discard("task-definition")

    def details(name):
        answer = s.ask("describe-task-definition", f"--task-definition={name}", "--include", "TAGS")
        if answer is None:
            s.complete.discard("task-definition")
            return
        t = answer["taskDefinition"]
        me = t["taskDefinitionArn"]
        with s.lock:
            again = me in s.found["task-definition"]
        if again:
            return
        s.add("task-definition", me, t["family"], "describe-task-definition", answer)
        s.link(TASK, me, "assumes_role", ROLE, t.get("taskRoleArn"))
        s.link(TASK, me, "assumes_role", ROLE, t.get("executionRoleArn"))

    s.many(details, families or [])
    s.many(details, sorted(used - {None} - set(s.found["task-definition"])))
    s.covers("assumes_role", ROLE, TASK)


def efs(s):
    systems = s.items("file-system", "describe-file-systems", "FileSystems") or []
    commands = ("describe-file-system-policy", "describe-backup-policy", "describe-lifecycle-configuration",
                "describe-replication-configurations")

    def details(x):
        me, option = x["FileSystemArn"], f"--file-system-id={x['FileSystemId']}"
        s.add("file-system", me, x.get("Name") or x["FileSystemId"], "describe-file-systems", x)
        s.link("efs/file-system", me, "encrypted_by", KEY, x.get("KmsKeyId"))
        for command in commands:
            s.settings("file-system", me, None, command, s.ask(command, option))
        answer = s.ask("describe-mount-targets", option)
        return None if answer is None else answer.get("MountTargets") or []

    def groups_of(x):
        me = s.own_id("mount-target", x["MountTargetId"])
        s.add("mount-target", me, x["MountTargetId"], "describe-mount-targets", x)
        answer = s.ask("describe-mount-target-security-groups", f"--mount-target-id={x['MountTargetId']}")
        s.settings("mount-target", me, None, "describe-mount-target-security-groups", answer)
        for g in (answer or {}).get("SecurityGroups") or []:
            s.link("efs/mount-target", me, "protected_by", SECURITY_GROUP, g)

    s.many(groups_of, [x for some in s.parents("mount-target", "describe-mount-targets", systems, details) for x in some])
    for x in s.items("access-point", "describe-access-points", "AccessPoints") or []:
        s.add("access-point", x["AccessPointArn"], x.get("Name") or x["AccessPointId"], "describe-access-points", x)
    s.covers("encrypted_by", KEY, "efs/file-system")
    s.covers("protected_by", SECURITY_GROUP, "efs/mount-target")


def eks(s):
    clusters = s.items("cluster", "list-clusters", "clusters") or []

    def details(name):
        answer = s.ask("describe-cluster", f"--name={name}")
        c = (answer or {}).get("cluster") or {}
        arn = c.get("arn") or s.arn("eks", f"cluster/{name}")
        s.add("cluster", arn, name, "describe-cluster", answer)
        s.link("eks/cluster", arn, "assumes_role", ROLE, c.get("roleArn"))
        network = c.get("resourcesVpcConfig") or {}
        for g in [*(network.get("securityGroupIds") or []), network.get("clusterSecurityGroupId")]:
            s.link("eks/cluster", arn, "protected_by", SECURITY_GROUP, g)
        for e in c.get("encryptionConfig") or []:
            s.link("eks/cluster", arn, "encrypted_by", KEY, (e.get("provider") or {}).get("keyArn"))

    s.many(details, clusters)
    # type, list command, its field, describe command, its option, its field, its ARN, its role
    parts = [
        ("node-group", "list-nodegroups", "nodegroups", "describe-nodegroup", "--nodegroup-name", "nodegroup", "nodegroupArn", "nodeRole"),
        ("addon", "list-addons", "addons", "describe-addon", "--addon-name", "addon", "addonArn", "serviceAccountRoleArn"),
        ("fargate-profile", "list-fargate-profiles", "fargateProfileNames", "describe-fargate-profile", "--fargate-profile-name", "fargateProfile", "fargateProfileArn", "podExecutionRoleArn"),
        ("access-entry", "list-access-entries", "accessEntries", "describe-access-entry", "--principal-arn", "accessEntry", "accessEntryArn", None),
        ("pod-identity", "list-pod-identity-associations", "associations", "describe-pod-identity-association", "--association-id", "association", "associationArn", "roleArn"),
    ]
    for kind, command, field, describe, option, inner, arn_field, role in parts:
        def children(cluster):
            answer = s.ask(command, f"--cluster-name={cluster}")
            return None if answer is None else [(cluster, x) for x in answer.get(field) or []]

        def child(pair):
            cluster, x = pair
            name = x["associationId"] if isinstance(x, dict) else x
            answer = s.ask(describe, f"--cluster-name={cluster}", f"{option}={name}")
            if answer is None:
                s.complete.discard(kind)
                return
            arn = answer[inner][arn_field]
            s.add(kind, arn, name, describe, answer)
            if role:
                s.link(f"eks/{kind}", arn, "assumes_role", ROLE, answer[inner].get(role))
            if kind == "access-entry":
                policies = s.ask("list-associated-access-policies", f"--cluster-name={cluster}", f"--principal-arn={name}")
                s.settings(kind, arn, None, "list-associated-access-policies", policies)

        s.many(child, [x for some in s.parents(kind, command, clusters, children) for x in some])
    s.covers("protected_by", SECURITY_GROUP, "eks/cluster")
    s.covers("encrypted_by", KEY, "eks/cluster")
    s.covers("assumes_role", ROLE, "eks/cluster", "eks/node-group", "eks/addon", "eks/fargate-profile")


def elasticache(s):
    for kind, command, field, name, *args in (
        ("replication-group", "describe-replication-groups", "ReplicationGroups", "ReplicationGroupId"),
        ("cluster", "describe-cache-clusters", "CacheClusters", "CacheClusterId", "--show-cache-node-info"),
        ("serverless-cache", "describe-serverless-caches", "ServerlessCaches", "ServerlessCacheName"),
        ("subnet-group", "describe-cache-subnet-groups", "CacheSubnetGroups", "CacheSubnetGroupName"),
    ):
        for x in s.items(kind, command, field, *args) or []:
            s.add(kind, x["ARN"], x[name], command, x)
            me = f"elasticache/{kind}"
            s.link(me, x["ARN"], "encrypted_by", KEY, x.get("KmsKeyId"))
            for g in [g["SecurityGroupId"] for g in x.get("SecurityGroups") or []] + (x.get("SecurityGroupIds") or []):
                s.link(me, x["ARN"], "protected_by", SECURITY_GROUP, g)
    s.covers("encrypted_by", KEY, "elasticache/replication-group", "elasticache/serverless-cache")
    s.covers("protected_by", SECURITY_GROUP, "elasticache/cluster", "elasticache/serverless-cache")


def elbv2(s):
    balancers = s.items("load-balancer", "describe-load-balancers", "LoadBalancers") or []
    for b in balancers:
        me = b["LoadBalancerArn"]
        s.add("load-balancer", me, b["LoadBalancerName"], "describe-load-balancers", b)
        for g in b.get("SecurityGroups") or []:
            s.link("elbv2/load-balancer", me, "protected_by", SECURITY_GROUP, g)
    groups = s.items("target-group", "describe-target-groups", "TargetGroups") or []

    def health(g):
        me = g["TargetGroupArn"]
        s.add("target-group", me, g["TargetGroupName"], "describe-target-groups", g)
        s.settings("target-group", me, None, "describe-target-health", s.ask("describe-target-health", f"--target-group-arn={me}"))
        for b in g.get("LoadBalancerArns") or []:
            s.link("elbv2/load-balancer", b, "routes_to", TARGET_GROUP, me)

    s.many(health, groups)

    def targets(kind, me, actions):
        for a in actions or []:
            several = (a.get("ForwardConfig") or {}).get("TargetGroups") or []
            for t in [a.get("TargetGroupArn"), *(x.get("TargetGroupArn") for x in several)]:
                s.link(kind, me, "routes_to", TARGET_GROUP, t)

    def listeners_of(b):
        answer = s.ask("describe-listeners", f"--load-balancer-arn={b['LoadBalancerArn']}")
        return None if answer is None else answer.get("Listeners") or []

    listeners = [x for some in s.parents("listener", "describe-listeners", balancers, listeners_of) for x in some]
    for x in listeners:
        s.add("listener", x["ListenerArn"], str(x.get("Port")), "describe-listeners", x)
        targets("elbv2/listener", x["ListenerArn"], x.get("DefaultActions"))

    def rules_of(x):
        answer = s.ask("describe-rules", f"--listener-arn={x['ListenerArn']}")
        return None if answer is None else answer.get("Rules") or []

    for some in s.parents("listener-rule", "describe-rules", listeners, rules_of):
        for r in some:
            s.add("listener-rule", r["RuleArn"], None, "describe-rules", r)
            targets("elbv2/listener-rule", r["RuleArn"], r.get("Actions"))
    s.covers("protected_by", SECURITY_GROUP, "elbv2/load-balancer")
    s.covers("routes_to", TARGET_GROUP, "elbv2/load-balancer", "elbv2/listener", "elbv2/listener-rule")


def events(s):
    buses = s.items("event-bus", "list-event-buses", "EventBuses") or []

    def rules_of(bus):
        me = bus["Arn"]
        s.add("event-bus", me, bus["Name"], "list-event-buses", bus)
        answer = s.ask("describe-event-bus", f"--name={bus['Name']}")
        s.settings("event-bus", me, None, "describe-event-bus", answer)
        s.link("events/event-bus", me, "encrypted_by", KEY, (answer or {}).get("KmsKeyIdentifier"))
        s.link("events/event-bus", me, "sends_failures_to", QUEUE, ((answer or {}).get("DeadLetterConfig") or {}).get("Arn"))
        rules = s.ask("list-rules", f"--event-bus-name={bus['Name']}")
        return None if rules is None else rules.get("Rules") or []

    def targets_of(rule):
        me = rule["Arn"]
        s.add("rule", me, rule["Name"], "list-rules", rule)
        answer = s.ask("list-targets-by-rule", f"--rule={rule['Name']}", f"--event-bus-name={rule['EventBusName']}")
        s.settings("rule", me, None, "list-targets-by-rule", answer)
        for t in (answer or {}).get("Targets") or []:
            s.link("events/rule", me, "sends_failures_to", QUEUE, (t.get("DeadLetterConfig") or {}).get("Arn"))
            s.link("events/rule", me, "assumes_role", ROLE, t.get("RoleArn"))

    s.many(targets_of, [r for some in s.parents("rule", "list-rules", buses, rules_of) for r in some])
    for x in s.items("connection", "list-connections", "Connections") or []:
        s.add("connection", x["ConnectionArn"], x["Name"], "list-connections", x)
    for x in s.items("api-destination", "list-api-destinations", "ApiDestinations") or []:
        s.add("api-destination", x["ApiDestinationArn"], x["Name"], "list-api-destinations", x)
    s.covers("encrypted_by", KEY, "events/event-bus")
    s.covers("sends_failures_to", QUEUE, "events/event-bus", "events/rule")


def firehose(s):
    """Only which ones there are. Their settings hold secrets of other services."""
    names, more = [], []
    while True:
        answer = s.ask("list-delivery-streams", *more)
        if answer is None:
            return
        page = answer.get("DeliveryStreamNames") or []
        names += page
        if not answer.get("HasMoreDeliveryStreams") or not page:
            break
        more = [f"--exclusive-start-delivery-stream-name={names[-1]}"]
    s.complete.add("delivery-stream")
    for name in names:
        s.add("delivery-stream", s.arn("firehose", f"deliverystream/{name}"), name)


def iam(s):
    command = "get-account-authorization-details"
    answer = s.ask(command)
    if answer is not None:
        for kind, field, name in (("user", "UserDetailList", "UserName"), ("group", "GroupDetailList", "GroupName"),
                                  ("role", "RoleDetailList", "RoleName"), ("policy", "Policies", "PolicyName")):
            s.complete.add(kind)
            for x in answer.get(field) or []:
                s.add(kind, x["Arn"], x[name], command, x)
                for p in x.get("AttachedManagedPolicies") or []:
                    s.link(f"iam/{kind}", x["Arn"], "has_policy", "iam/policy", p["PolicyArn"])
        s.covers("has_policy", "iam/policy", "iam/user", "iam/group", "iam/role")
    for r in (s.ask("list-roles") or {}).get("Roles") or []:
        # A second list of the roles. Both must be in the copy.
        s.add("role", r["Arn"], r["RoleName"], "list-roles", [r])
    for p in s.items("instance-profile", "list-instance-profiles", "InstanceProfiles") or []:
        s.add("instance-profile", p["Arn"], p["InstanceProfileName"], "list-instance-profiles", p)
        for r in p.get("Roles") or []:
            s.link(PROFILE, p["Arn"], "assumes_role", ROLE, r["Arn"])
    s.covers("assumes_role", ROLE, PROFILE)


def kinesis(s):
    streams = s.items("stream", "list-streams", "StreamSummaries") or []

    def details(x):
        me = x["StreamARN"]
        s.add("stream", me, x["StreamName"], "list-streams", x)
        answer = s.ask("describe-stream-summary", f"--stream-arn={me}")
        s.settings("stream", me, None, "describe-stream-summary", answer)
        s.link("kinesis/stream", me, "encrypted_by", KEY, ((answer or {}).get("StreamDescriptionSummary") or {}).get("KeyId"))
        s.settings("stream", me, None, "get-resource-policy", s.ask("get-resource-policy", f"--resource-arn={me}"))
        answer = s.ask("list-stream-consumers", f"--stream-arn={me}")
        return None if answer is None else answer.get("Consumers") or []

    for some in s.parents("consumer", "list-stream-consumers", streams, details):
        for x in some:
            me = x["ConsumerARN"]
            s.add("consumer", me, x["ConsumerName"], "list-stream-consumers", x)
            s.settings("consumer", me, None, "get-resource-policy", s.ask("get-resource-policy", f"--resource-arn={me}"))
    s.covers("encrypted_by", KEY, "kinesis/stream")


def kms(s):
    keys = s.items("key", "list-keys", "Keys", optional=("--resource-owners", "SELF", "OTHER_ACCOUNTS_VIA_RAM")) or []
    answer = s.ask("list-aliases")
    aliases = (answer or {}).get("Aliases") or []
    s.aliases = {}
    by_id = {k["KeyId"]: k["KeyArn"] for k in keys}
    for a in aliases:
        if a.get("TargetKeyId") in by_id:
            s.aliases[a["AliasName"]] = s.aliases[a["AliasArn"]] = by_id[a["TargetKeyId"]]

    def details(k):
        arn = k["KeyArn"]
        mine = [a for a in aliases if a.get("TargetKeyId") == k["KeyId"]]
        s.add("key", arn, k["KeyId"], "list-keys", k)
        if answer is not None:
            s.settings("key", arn, None, "list-aliases", mine)
        if any(a["AliasName"].startswith("alias/aws/") for a in mine):
            with s.lock:
                s.skipped["settings of keys that AWS manages"] += 1
            return
        for command, *args in (("describe-key",), ("get-key-policy", "--policy-name=default"),
                               ("get-key-rotation-status",), ("list-grants",)):
            found = s.ask(command, f"--key-id={arn}", *args, not_set=("UnsupportedOperationException",))
            s.settings("key", arn, None, command, found)

    s.many(details, keys)


def lambda_(s):
    functions = s.items("function", "list-functions", "Functions") or []
    mappings = s.ask("list-event-source-mappings")

    def details(f):
        me, option = f["FunctionArn"], f"--function-name={f['FunctionName']}"
        s.add("function", me, f["FunctionName"], "list-functions", f)
        s.settings("function", me, None, "get-policy", s.ask("get-policy", option, not_set=("ResourceNotFoundException",)))
        for command in ("list-function-url-configs", "list-function-event-invoke-configs"):
            s.settings("function", me, None, command, s.ask(command, option))
        s.link("lambda/function", me, "assumes_role", ROLE, f.get("Role"))
        s.link("lambda/function", me, "encrypted_by", KEY, f.get("KMSKeyArn"))
        s.link("lambda/function", me, "sends_failures_to", QUEUE, (f.get("DeadLetterConfig") or {}).get("TargetArn"))
        for g in (f.get("VpcConfig") or {}).get("SecurityGroupIds") or []:
            s.link("lambda/function", me, "protected_by", SECURITY_GROUP, g)
        if mappings is not None:
            # A mapping can name a version or an alias of the function after its ARN.
            mine = [m for m in mappings.get("EventSourceMappings") or []
                    if ":".join((m.get("FunctionArn") or "").split(":")[:7]) == me]
            s.settings("function", me, None, "list-event-source-mappings", mine)
            for m in mine:
                s.link("lambda/function", me, "reads_from", "", m.get("EventSourceArn"))

    s.many(details, functions)
    s.covers("assumes_role", ROLE, "lambda/function")
    s.covers("protected_by", SECURITY_GROUP, "lambda/function")
    if mappings is not None:
        s.covers("reads_from", "", "lambda/function")
        known = {f["FunctionArn"] for f in functions}
        left = [m for m in mappings.get("EventSourceMappings") or []
                if ":".join((m.get("FunctionArn") or "").split(":")[:7]) not in known]
        if left:
            s.skipped["triggers of deleted functions"] += len(left)


def logs(s):
    groups = s.items("log-group", "describe-log-groups", "logGroups") or []
    filters = s.ask("describe-metric-filters")

    def details(g):
        name = g["logGroupName"]
        arn = g.get("logGroupArn") or re.sub(r":\*\Z", "", g["arn"])
        s.add("log-group", arn, name, "describe-log-groups", g)
        if filters is not None:
            mine = [f for f in filters.get("metricFilters") or [] if f.get("logGroupName") == name]
            s.settings("log-group", arn, None, "describe-metric-filters", mine)
        s.settings("log-group", arn, None, "describe-subscription-filters",
                   s.ask("describe-subscription-filters", f"--log-group-name={name}"))
        s.link("logs/log-group", arn, "encrypted_by", KEY, g.get("kmsKeyId"))

    s.many(details, groups)
    for p in s.items("resource-policy", "describe-resource-policies", "resourcePolicies") or []:
        s.add("resource-policy", None, p["policyName"], "describe-resource-policies", p)
    s.covers("encrypted_by", KEY, "logs/log-group")


def rds(s):
    def database(kind, x, arn):
        for g in x.get("VpcSecurityGroups") or []:
            s.link(f"rds/{kind}", arn, "protected_by", SECURITY_GROUP, g["VpcSecurityGroupId"])
        s.link(f"rds/{kind}", arn, "encrypted_by", KEY, x.get("KmsKeyId"))

    for x in s.items("db-instance", "describe-db-instances", "DBInstances") or []:
        s.add("db-instance", x["DBInstanceArn"], x["DBInstanceIdentifier"], "describe-db-instances", x)
        database("db-instance", x, x["DBInstanceArn"])
    for x in s.items("db-cluster", "describe-db-clusters", "DBClusters", "--include-shared") or []:
        s.add("db-cluster", x["DBClusterArn"], x["DBClusterIdentifier"], "describe-db-clusters", x)
        database("db-cluster", x, x["DBClusterArn"])
    for x in s.items("subnet-group", "describe-db-subnet-groups", "DBSubnetGroups") or []:
        s.add("subnet-group", x["DBSubnetGroupArn"], x["DBSubnetGroupName"], "describe-db-subnet-groups", x)
    s.covers("protected_by", SECURITY_GROUP, "rds/db-instance", "rds/db-cluster")


def route53(s):
    def details(z):
        zone = tail(z["Id"])
        arn = s.arn("route53", f"hostedzone/{zone}", region="", account="")
        s.add("hosted-zone", arn, z["Name"], "list-hosted-zones", z)
        s.settings("hosted-zone", arn, None, "get-hosted-zone", s.ask("get-hosted-zone", f"--id={zone}"))
        s.settings("hosted-zone", arn, None, "list-resource-record-sets",
                   s.ask("list-resource-record-sets", f"--hosted-zone-id={zone}"))

    s.many(details, s.items("hosted-zone", "list-hosted-zones", "HostedZones") or [])


def s3(s):
    # The CLI wraps these answers in one more field than AWS sends.
    wrappers = {
        "get-public-access-block": "PublicAccessBlockConfiguration",
        "get-bucket-ownership-controls": "OwnershipControls",
        "get-bucket-encryption": "ServerSideEncryptionConfiguration",
        "get-bucket-replication": "ReplicationConfiguration",
    }
    commands = [*wrappers, "get-bucket-policy", "get-bucket-acl", "get-bucket-versioning", "get-bucket-logging",
                "get-bucket-notification-configuration", "get-bucket-website", "get-bucket-lifecycle-configuration"]
    # With a page size, S3 also says in which region a bucket is.
    buckets = s.items("bucket", "list-buckets", "Buckets", "--page-size", "1000") or []
    for b in buckets:
        s.add("bucket", s.arn("s3", b["Name"], region="", account=""), b["Name"], "list-buckets", b)

    def details(job):
        b, command = job
        me = s.arn("s3", b["Name"], region="", account="")
        answer = s.ask(command, f"--bucket={b['Name']}", region=b.get("BucketRegion"))
        if answer and command in wrappers:
            answer = answer.get(wrappers[command])
        s.settings("bucket", me, None, command, answer)
        if command == "get-bucket-encryption":
            for rule in (answer or {}).get("Rules") or []:
                key = (rule.get("ApplyServerSideEncryptionByDefault") or {}).get("KMSMasterKeyID")
                s.link("s3/bucket", me, "encrypted_by", KEY, key)

    s.many(details, [(b, command) for b in buckets for command in commands])
    s.covers("encrypted_by", KEY, "s3/bucket")


def s3control(s):
    answer = s.ask("get-public-access-block", f"--account-id={s.account}")
    if answer is not None:
        s.complete.add("public-access-block")
        s.add("public-access-block", None, "account", "get-public-access-block", answer.get("PublicAccessBlockConfiguration") or {})


def scheduler(s):
    for x in s.items("schedule-group", "list-schedule-groups", "ScheduleGroups") or []:
        s.add("schedule-group", x["Arn"], x["Name"], "list-schedule-groups", x)

    def details(x):
        me = x["Arn"]
        s.add("schedule", me, x["Name"], "list-schedules", x)
        answer = s.ask("get-schedule", f"--name={x['Name']}", f"--group-name={x['GroupName']}")
        s.settings("schedule", me, None, "get-schedule", answer)
        target = (answer or {}).get("Target") or {}
        s.link("scheduler/schedule", me, "encrypted_by", KEY, (answer or {}).get("KmsKeyArn"))
        s.link("scheduler/schedule", me, "assumes_role", ROLE, target.get("RoleArn"))
        s.link("scheduler/schedule", me, "sends_failures_to", QUEUE, (target.get("DeadLetterConfig") or {}).get("Arn"))

    s.many(details, s.items("schedule", "list-schedules", "Schedules") or [])
    s.covers("encrypted_by", KEY, "scheduler/schedule")
    s.covers("assumes_role", ROLE, "scheduler/schedule")
    s.covers("sends_failures_to", QUEUE, "scheduler/schedule")


def secretsmanager(s):
    def details(x):
        s.add("secret", x["ARN"], x["Name"], "list-secrets", x)
        s.settings("secret", x["ARN"], None, "get-resource-policy", s.ask("get-resource-policy", f"--secret-id={x['ARN']}"))
        s.link("secretsmanager/secret", x["ARN"], "encrypted_by", KEY, x.get("KmsKeyId"))

    s.many(details, s.items("secret", "list-secrets", "SecretList") or [])
    s.covers("encrypted_by", KEY, "secretsmanager/secret")


def sfn(s):
    def details(x):
        me = x["stateMachineArn"]
        s.add("state-machine", me, x["name"], "list-state-machines", x)
        answer = s.ask("describe-state-machine", f"--state-machine-arn={me}")
        s.settings("state-machine", me, None, "describe-state-machine", answer)
        s.link("sfn/state-machine", me, "assumes_role", ROLE, (answer or {}).get("roleArn"))

    s.many(details, s.items("state-machine", "list-state-machines", "stateMachines") or [])
    for x in s.items("activity", "list-activities", "activities") or []:
        s.add("activity", x["activityArn"], x["name"], "list-activities", x)
    s.covers("assumes_role", ROLE, "sfn/state-machine")


def sns(s):
    def details(x):
        me = x["TopicArn"]
        s.add("topic", me, tail(me, ":"))
        answer = s.ask("get-topic-attributes", f"--topic-arn={me}")
        s.settings("topic", me, None, "get-topic-attributes", answer)
        s.link("sns/topic", me, "encrypted_by", KEY, ((answer or {}).get("Attributes") or {}).get("KmsMasterKeyId"))
        s.settings("topic", me, None, "list-subscriptions-by-topic", s.ask("list-subscriptions-by-topic", f"--topic-arn={me}"))

    s.many(details, s.items("topic", "list-topics", "Topics") or [])
    s.covers("encrypted_by", KEY, "sns/topic")


def sqs(s):
    def details(url):
        answer = s.ask("get-queue-attributes", f"--queue-url={url}", "--attribute-names", "All")
        attributes = (answer or {}).get("Attributes") or {}
        me = attributes.get("QueueArn") or s.arn("sqs", tail(url))
        s.add("queue", me, tail(url), "get-queue-attributes", answer)
        s.link(QUEUE, me, "encrypted_by", KEY, attributes.get("KmsMasterKeyId"))
        dead = parsed(attributes.get("RedrivePolicy")) or {}
        s.link(QUEUE, me, "sends_failures_to", QUEUE, dead.get("deadLetterTargetArn"))

    # Without a page size, SQS stops at 1000 queues and does not say so.
    s.many(details, s.items("queue", "list-queues", "QueueUrls", "--page-size", "1000") or [])
    s.covers("encrypted_by", KEY, QUEUE)
    s.covers("sends_failures_to", QUEUE, QUEUE)


def ssm(s):
    for p in s.items("parameter", "describe-parameters", "Parameters") or []:
        arn = p.get("ARN") or s.arn("ssm", "parameter/" + p["Name"].lstrip("/"))
        s.add("parameter", arn, p["Name"], "describe-parameters", p)
        s.link("ssm/parameter", arn, "encrypted_by", KEY, p.get("KeyId"))
    s.covers("encrypted_by", KEY, "ssm/parameter")


def wafv2(s):
    """The tags and the places that a web ACL for CloudFront is for are in the answers of others."""
    def scope(name, **where):
        option = f"--scope={name}"
        logging = s.ask("list-logging-configurations", option, **where)
        for kind, command, field, get in (
            ("web-acl", "list-web-acls", "WebACLs", "get-web-acl"),
            ("rule-group", "list-rule-groups", "RuleGroups", "get-rule-group"),
            ("ip-set", "list-ip-sets", "IPSets", "get-ip-set"),
            ("regex-pattern-set", "list-regex-pattern-sets", "RegexPatternSets", "get-regex-pattern-set"),
        ):
            answer = s.ask(command, option, **where)
            if answer is None:
                broken.add(kind)
            for x in (answer or {}).get(field) or []:
                me = x["ARN"]
                s.add(kind, me, x["Name"], command, x)
                s.settings(kind, me, None, get, s.ask(get, option, f"--name={x['Name']}", f"--id={x['Id']}", **where))
                if kind == "rule-group":
                    s.settings(kind, me, None, "get-permission-policy", s.ask("get-permission-policy", f"--resource-arn={me}", **where))
                if kind == "web-acl":
                    for log in (logging or {}).get("LoggingConfigurations") or []:
                        for to in log["LogDestinationConfigs"] if log["ResourceArn"] == me else ():
                            s.link("wafv2/web-acl", me, "logs_to", "", to)
                if kind == "web-acl" and name == "REGIONAL":
                    for what, source in (("APPLICATION_LOAD_BALANCER", "elbv2/load-balancer"), ("API_GATEWAY", "apigateway/stage"),
                                         ("COGNITO_USER_POOL", "cognito-idp/user-pool")):
                        found = s.ask("list-resources-for-web-acl", f"--web-acl-arn={me}", f"--resource-type={what}")
                        for arn in (found or {}).get("ResourceArns") or []:
                            s.link(source, arn, "filtered_by", "wafv2/web-acl", me)

    broken = set()
    scope("REGIONAL")
    # Those for CloudFront are in one region. The copy says "global" for theirs, so one that is only in the
    # copy does not show up.
    if s.region == home_of(sorted(s.copy.meta["region"].split(","))):
        scope("CLOUDFRONT", region="us-east-1")
    s.complete.update({"web-acl", "rule-group", "ip-set", "regex-pattern-set"} - broken)


SERVICES = {
    "acm": acm, "apigateway": apigateway, "apigatewayv2": apigatewayv2,
    "application-autoscaling": application_autoscaling, "autoscaling": autoscaling,
    "cloudformation": cloudformation, "cloudfront": cloudfront, "cloudwatch": cloudwatch,
    "cognito-identity": cognito_identity, "cognito-idp": cognito_idp, "dynamodb": dynamodb, "ec2": ec2, "ecr": ecr,
    "ecs": ecs, "efs": efs, "eks": eks, "elasticache": elasticache, "elbv2": elbv2, "events": events,
    "firehose": firehose, "iam": iam, "kinesis": kinesis, "kms": kms, "lambda": lambda_, "logs": logs, "rds": rds,
    "route53": route53, "s3": s3, "s3control": s3control, "scheduler": scheduler, "secretsmanager": secretsmanager,
    "sfn": sfn, "sns": sns, "sqs": sqs, "ssm": ssm, "wafv2": wafv2,
}


# ---------------------------------------------------------------------------------------------
# Putting it together.

def home_of(regions):
    """Where cloudlore reads what belongs to no region."""
    return "us-east-1" if "us-east-1" in regions else regions[0]


def together(parts):
    """The answers of several regions as one. A type is only complete if it is in every region."""
    if len(parts) == 1:
        return parts[0]
    first = parts[0]
    s = Service(first.name, first.aws, first.copy, first.account, first.partition, first.region, first.synced)
    s.place, s.aliases = None, {}
    s.complete = set.intersection(*(p.complete for p in parts))
    s.link_types = set.intersection(*(p.link_types for p in parts))
    for p in parts:
        for kind, found in p.found.items():
            # Without an ARN, the same name can be in two regions.
            s.found[kind].update({arn or f"{p.region} {key}": (arn, name, x) for key, (arn, name, x) in found.items()})
        s.differences.update(p.differences)
        s.compared, s.equal, s.values = s.compared + p.compared, s.equal + p.equal, s.values + p.values
        s.skipped.update(p.skipped)
        s.not_checked.update(p.not_checked)
        s.unsure |= p.unsure
        s.expected |= p.expected
        for alias, key in getattr(p, "aliases", {}).items():
            s.aliases[p.region, alias] = key
    return s


class Checker:
    def __init__(self, aws, copy, account, partition):
        self.aws, self.copy, self.account, self.partition = aws, copy, account, partition
        self.regions = sorted(copy.meta["region"].split(","))
        self.home = home_of(self.regions)
        self.synced = seconds(copy.meta.get("synced_at")) or 0
        self.names = [n for n in SERVICES if n in copy.meta.get("services", ",".join(SERVICES)).split(",")]
        self.parts = {}  # service -> one Service for each region
        self.services, self.tags = {}, None  # all regions together
        self.link_counts = collections.Counter()
        self.tag_counts = collections.Counter()
        self.tags_left = set()

    def run(self, names):
        """Asks AWS about these services. An earlier answer for them is replaced."""
        def one(ask):
            name, region = ask
            aws = self.aws.in_region(region)
            s = Service(name, aws, self.copy, self.account, self.partition, region, self.synced)
            try:
                SERVICES[name](s)
            except (KeyError, TypeError, AttributeError, IndexError, ValueError) as error:
                # The answer does not look as expected. Say so, and do not trust the lists.
                s.complete.clear()
                s.link_types.clear()
                s.not_checked[f"an answer this script does not understand ({type(error).__name__})"] += 1
            return name, s

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(SERVICES)) as pool:
            asks = [(n, region) for n in names for region in ([self.home] if n in ONCE else self.regions)]
            parts = collections.defaultdict(list)
            for name, s in pool.map(one, asks):
                parts[name].append(s)
        self.parts.update(parts)
        self.services.update({name: together(all_of_it) for name, all_of_it in parts.items()})

    def ask_tags(self):
        self.tags = {}
        self.tags_error = None
        try:
            for region in dict.fromkeys((*self.regions, "us-east-1" if self.partition == "aws" else self.home)):
                answer = self.aws.call("resourcegroupstaggingapi", "get-resources", region=region)
                for x in answer.get("ResourceTagMappingList") or []:
                    self.tags[x["ResourceARN"]] = {t["Key"]: t["Value"] for t in x.get("Tags") or []}
        except CallError as error:
            self.tags_error = error.reason

    def existence(self):
        found = {}
        for s in (part for parts in self.parts.values() for part in parts):
            for kind in s.complete:
                ours, theirs = s.found[kind], self.copy.of(s.name, kind, s.place)
                matched = set()
                for key, (arn, name, item) in ours.items():
                    resource = self.copy.find(s.name, kind, arn, name, s.place)
                    if resource:
                        matched.add(resource.id)
                    # An account-wide setting that nobody set is still one row.
                    elif not (kind == "public-access-block" and empty(item)):
                        line = f"{s.name}/{kind} {key}: missing in the copy"
                        found["missing", s.name, kind, key, s.region] = (line, newest_change(item))
                for i in set(theirs) - matched:
                    if not (kind == "public-access-block" and empty(theirs[i].config)):
                        found["extra", s.name, kind, i] = (f"{s.name}/{kind} {i}: only in the copy, or deleted since", 0)
        return found

    def own_tags(self, r):
        """The tags in the answer that listed the resource, if it has any."""
        item = self.services[r.service].found[r.type].get(r.id, (None, None, None))[2] if r.service in self.services else None
        if not isinstance(item, dict):
            return None
        for part in (item, *(v for v in item.values() if isinstance(v, dict))):
            for name in ("Tags", "tags", "TagList"):
                tags = part.get(name)
                if isinstance(tags, list) and tags and isinstance(tags[0], dict):
                    return {t.get("Key", t.get("key")): t.get("Value", t.get("value", "")) for t in tags}
                if isinstance(tags, dict) and tags:
                    return tags
        return None

    def compare_tags(self):
        found, self.tag_counts, self.tags_left = {}, collections.Counter(), set()
        for r in self.copy.resources.values():
            ours = self.tags.get(r.arn) if r.arn else None
            if ours is None:
                # The tagging service leaves out what has no tags, and some types.
                ours = self.own_tags(r)
            if ours is None:
                self.tag_counts["not compared" if r.tags else "no tags on either side"] += 1
                if r.tags:
                    self.tags_left.add(f"{r.service}/{r.type}")
                continue
            result = compare(ours, r.tags, path="tags", keys=("tags",), free=True)
            self.tag_counts["hidden values"] += result.skipped["hidden in the copy"]
            self.tag_counts["different" if result.differences else "equal"] += 1
            for path, how, _ in result.differences:
                line = f"{r.service}/{r.type} {r.id}  {path}: tag {how}" + (" in the copy" if how != "different" else "")
                found["tag", r.service, r.id, path, how] = (line, 0)
        return found

    def resolve(self, to_type, reference, region):
        """All ways in which the copy may name what a setting in this region points to."""
        if region and reference.startswith("arn:") and reference.count(":") >= 5:
            region = reference.split(":")[3] or region
        names = {reference}
        if to_type == KEY and "kms" in self.services:
            keys = self.services["kms"]
            aliases = getattr(keys, "aliases", {})
            names |= {aliases.get(reference), aliases.get((region, reference))}
            names |= {arn for arn, name, _ in keys.found["key"].values() if name == reference}
        elif to_type:
            service, kind = to_type.split("/")
            if service in self.services:
                for arn, name, _ in self.services[service].found[kind].values():
                    if reference in (arn, name) and arn:
                        names.add(arn)
        # A name only means something in its own region. An ARN says which one it is in.
        elsewhere = lambda n: n != reference and n.startswith("arn:") and n.split(":")[3] not in ("", region)
        return {n for n in names if n and not (region and elsewhere(n))}

    def region_of(self, i):
        region = self.copy.resources[i].region
        return region if region in self.regions else None

    def links(self):
        found, counts = {}, collections.Counter()
        theirs = collections.defaultdict(list)
        for from_id, kind, to_id, to_ref in self.copy.links:
            theirs[from_id, kind].append((to_id, to_ref))
        used = set()
        for s in self.services.values():
            for from_type, from_arn, kind, to_type, reference in s.expected:
                if from_arn not in self.copy.resources:
                    continue  # Reported as missing.
                counts["checked"] += 1
                names = self.resolve(to_type, reference, self.region_of(from_arn))
                # A stream or a version belongs to the resource whose ARN it starts with.
                hits = [
                    (from_arn, kind, i, ref) for i, ref in theirs[from_arn, kind]
                    if i in names or ref in names or (i and any(n.startswith((i + "/", i + ":")) for n in names))
                ]
                used.update(hits)
                if not hits:
                    item = s.found[from_type.split("/")[1]].get(from_arn) if from_type.startswith(s.name + "/") else None
                    line = f"link {from_type} {from_arn}  {kind}  {reference}: missing in the copy"
                    found["link missing", from_type, from_arn, kind, reference] = (line, newest_change(item[2]) if item else 0)
        # The other way around, for the kinds of links that are fully worked out above.
        covered = set().union(*(s.link_types for s in self.services.values())) if self.services else set()
        for from_id, kind, to_id, to_ref in self.copy.links:
            source, target = self.copy.resources.get(from_id), self.copy.resources.get(to_id)
            if source is None or (target is None and to_id is not None):
                continue
            from_type = f"{source.service}/{source.type}"
            to_type = f"{target.service}/{target.type}" if target else None
            if (from_type, kind, to_type) not in covered and (from_type, kind, "") not in covered:
                continue
            if from_id not in self.services[source.service].found[source.type]:
                continue  # Reported as only in the copy.
            counts["checked"] += 1
            if (from_id, kind, to_id, to_ref) not in used:
                line = f"link {from_type} {from_id}  {kind}  {to_id or to_ref}: only in the copy"
                found["link extra", from_type, from_id, kind, to_id or to_ref] = (line, 0)
        self.link_counts = counts
        return found

    def differences(self):
        found = self.existence()
        for s in self.services.values():
            found.update(s.differences)
        found.update(self.compare_tags())
        found.update(self.links())
        return found

    def again(self, found):
        """Asks once more about the services with a difference, and keeps what is still there."""
        names, tags = set(), False
        for key in found:
            if key[0].startswith("link"):
                names.add(key[1].split("/")[0])
                names.update({"kms"} if key[3] == "encrypted_by" else {"ec2"} if key[3] == "protected_by" else ())
            elif key[0] == "tag":
                tags = True
            else:
                names.add(key[1])
        self.run([n for n in self.names if n in names])
        if tags:
            self.ask_tags()
        now = self.differences()
        return {k: v for k, v in now.items() if k in found}, sum(k not in now for k in found)


def age(then):
    minutes = max(0, int((time.time() - then) / 60))
    if minutes < 120:
        return f"{minutes} minutes"
    return f"{minutes // 60} hours" if minutes < 48 * 60 else f"{minutes // 1440} days"


def report(checker, found, gone, mask):
    """Prints everything, and returns the exit code."""
    out = lambda text="": print(mask(text))

    def title(text):
        print()
        out(text)

    synced = checker.synced
    # Something that AWS says was made or changed after the sync is no mistake of the copy.
    new = {k: v for k, v in found.items() if synced and v[1] > synced}
    real = {k: v for k, v in found.items() if k not in new}
    titles = (("missing", "Resources missing in the copy"), ("extra", "Resources that AWS does not have"),
              ("setting", "Settings"), ("tag", "Tags"), ("link", "Links"))
    for start, words in titles:
        lines = sorted(v[0] for k, v in real.items() if k[0].split()[0] == start)
        if lines:
            title(f"{words}: {len(lines)}")
            for line in lines:
                out("  " + line)
    if new:
        title(f"Changed after the sync, so not counted as differences: {len(new)}")
        for line in sorted(v[0] for v in new.values()):
            out("  " + line)

    per = collections.defaultdict(collections.Counter)
    for key in real:
        if key[0] in ("missing", "extra"):
            per[key[1]][key[0]] += 1
        elif key[0] == "setting":
            per[key[1]]["settings", key[2], key[3], key[4]] = 1
    title("service          in AWS  in copy  missing  extra | answers  equal  different  values")
    total = collections.Counter()
    for name in checker.names:
        s = checker.services[name]
        ours = sum(len(s.found[k]) for k in s.complete)
        theirs = sum(len(v) for (service, _), v in checker.copy.by_type.items() if service == name)
        row = [ours, theirs, per[name]["missing"], per[name]["extra"], s.compared, s.equal, s.compared - s.equal, s.values]
        total.update(dict(enumerate(row)))
        out("{:<16} {:>6}  {:>7}  {:>7}  {:>5} | {:>7}  {:>5}  {:>9}  {:>6}".format(name, *row))
    out("{:<16} {:>6}  {:>7}  {:>7}  {:>5} | {:>7}  {:>5}  {:>9}  {:>6}".format("total", *(total[i] for i in range(8))))
    out("An answer is one call for one resource. Values are the single settings in them that were compared.")
    t = checker.tag_counts
    out(f"Tags: {t['equal']} resources equal, {t['different']} different, {t['not compared']} not compared"
        + (f" (AWS's tagging service does not list them: {', '.join(sorted(checker.tags_left))})" if checker.tags_left else ""))
    out(f"Links: {checker.link_counts['checked']} comparisons, {sum(k[0].startswith('link') for k in real)} different")

    title("Not compared:")
    skipped = collections.defaultdict(list)
    for name in checker.names:
        for reason, n in checker.services[name].skipped.items():
            if n:
                skipped[reason].append((name, n))
    if t["hidden values"]:
        skipped["hidden in the copy"].append(("tags", t["hidden values"]))
    for reason, places in sorted(skipped.items()):
        out(f"  {reason}: {sum(n for _, n in places)} ({', '.join(f'{name} {n}' for name, n in places)})")
        if reason in ("the CLI does not know the field", "not certain which field it is"):
            for name, _ in places:
                out(f"    {name}: {', '.join(sorted(checker.services[name].unsure))}")
    unchecked = 0
    for name in checker.names:
        s = checker.services[name]
        for reason, n in sorted(s.not_checked.items()):
            unchecked += n
            out(f"  {name} not checked: {reason}" + (f" ({n} times)" if n > 1 else ""))
        for kind in sorted({k for (service, k), v in checker.copy.by_type.items() if service == name and v} - s.complete):
            unchecked += 1
            out(f"  {name}/{kind} not checked: the list is not complete, or this script has no check for it")
    for name in sorted({service for service, _ in checker.copy.by_type} - set(SERVICES)):
        unchecked += 1
        out(f"  {name} not checked: this script does not know the service")
    if checker.tags_error:
        unchecked += 1
        out(f"  tags not checked: {checker.tags_error}")
    others = collections.Counter()
    for arn in checker.tags:
        part = arn.split(":", 5)
        service = {"elasticloadbalancing": "elbv2", "elasticfilesystem": "efs", "states": "sfn"}.get(part[2], part[2])
        if len(part) == 6 and service not in SERVICES:
            others[service] += 1
    if others:
        out("  tagged resources of services that cloudlore does not copy: "
            + ", ".join(f"{k} {v}" for k, v in sorted(others.items())))
    if gone:
        out(f"  differences that were gone when asked again: {gone}")

    out()
    if real:
        out(f"RESULT: {len(real)} differences. The copy is {age(synced)} old, so some can be changes since then.")
        return 1
    if unchecked:
        out("RESULT: no differences, but some checks could not be made. See above.")
        return 3
    out("RESULT: no differences.")
    return 0


# In any section, because the CLI reads the names of sections in its own way, and takes the profile from
# more than one place. A line of the file is enough, so a file that this script cannot parse is no way out.
HISTORY = re.compile(r"^\s*cli_history\s*[=:]\s*enabled\s*$", re.IGNORECASE | re.MULTILINE)


def keeps_history(text):
    """Whether a config file of the AWS CLI makes it save every answer on disk."""
    # As text, so that `\s` also knows the spaces that are not ASCII.
    return bool(HISTORY.search(text.decode("utf-8", "replace").replace("\r", "\n")))


def config_files(environment):
    """Both files, because the CLI takes settings from the credentials file too."""
    for name, usual in (("AWS_CONFIG_FILE", "~/.aws/config"), ("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials")):
        # The CLI itself replaces `~` and variables in such a path.
        yield os.path.expanduser(os.path.expandvars(environment.get(name) or usual))


def refuse_history(environment=os.environ):
    """With `cli_history` on, the CLI saves every answer on disk. Then this script must not run."""
    for path in config_files(environment):
        try:
            with open(path, "rb") as file:
                text = file.read()
        except FileNotFoundError:
            continue
        except OSError:
            raise Stop("cannot read a config file of the AWS CLI, so cannot rule out that it saves the answers") from None
        if keeps_history(text):
            raise Stop("an AWS config file has cli_history = enabled, so the AWS CLI would save the answers on disk."
                       " Turn it off first.")


# The whole address, because Python and the AWS CLI do not read odd ones such as
# `http://localhost:1\\@127.0.0.1:2` in the same way.
LOCAL = re.compile(r"https?://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?/?\Z")


def is_local(address):
    return bool(LOCAL.match(address))


def main():
    parser = argparse.ArgumentParser(description="Compares a cloudlore copy with what the AWS CLI says.")
    parser.add_argument("--copy", help="the folder that `cloudlore sync` wrote")
    parser.add_argument("--profile", help="the AWS profile to ask with")
    parser.add_argument("--endpoint-url", help="only for a local emulator")
    parser.add_argument("--self-test", action="store_true", help="test this script. Needs no AWS login.")
    options = parser.parse_args()
    if options.self_test:
        return self_test()
    if not options.copy:
        parser.error("--copy is needed")

    addresses = [v for k, v in os.environ.items() if k.startswith("AWS_ENDPOINT_URL") and v]
    for address in [*addresses, *([options.endpoint_url] if options.endpoint_url else [])]:
        if not is_local(address):
            raise Stop("another address for AWS is set, and it is not on this computer")
    refuse_history()
    started = time.time()
    copy = Copy(options.copy)
    if not copy.meta.get("account") or not copy.meta.get("region"):
        raise Stop("the copy does not say which account and region it is of")
    mask = Mask(copy.meta["account"])
    aws = Aws(options.profile, home_of(sorted(copy.meta["region"].split(","))), options.endpoint_url)
    try:
        me = aws.call("sts", "get-caller-identity")
    except CallError as error:
        raise Stop(f"cannot ask AWS who I am: {error.reason}") from None
    except FileNotFoundError:
        raise Stop("the AWS CLI is not installed") from None
    if me["Account"] != copy.meta["account"]:
        raise Stop("this profile belongs to another account than the copy")

    checker = Checker(aws, copy, me["Account"], me["Arn"].split(":")[1])
    print(mask(f"Same account. Read from {', '.join(checker.regions)}. The copy is {age(checker.synced)} old. Asking AWS ..."))
    if copy.meta.get("complete") != "true":
        print("The copy says that it is not complete.")
    checker.run(checker.names)
    checker.ask_tags()
    found, gone = checker.differences(), 0
    if found:
        time.sleep(3)
        found, gone = checker.again(found)
    code = report(checker, found, gone, mask)
    print(f"{aws.count[0]} runs of the AWS CLI in {time.time() - started:.0f} seconds")
    return code


# ---------------------------------------------------------------------------------------------

def self_test():
    bad = []

    def check(name, good):
        if not good:
            bad.append(name)

    def diff(ours, theirs, known=None):
        found = compare(ours, theirs, Fields(lambda keys: shape_at(known, keys) if known else None, True))
        return sorted((p, how) for p, how, _ in found.differences), found

    def same(name, ours, theirs):
        check(name, diff(ours, theirs)[0] == [])

    same("text and numbers", {"Port": 5432, "On": True, "Rate": 10000}, {"Port": "5432", "On": "true", "Rate": 10000.0})
    same("empty is missing", {"Tags": [], "Name": ""}, {"tagSet": ""})
    same("missing is empty", {}, {"Certificates": "", "Matcher": {"X": []}})
    same("no policy", {"Policy": "{}"}, {"Policy": {}})
    same("dates", {"A": "2026-12-28T11:35:18.870000+00:00"}, {"A": 1798457718.87})
    same("dates in another zone", {"A": "2026-12-28T12:35:18+01:00"}, {"A": "2026-12-28T11:35:18.4Z"})
    same("dates in milliseconds", {"A": "2026-12-28T11:35:18+00:00"}, {"A": 1798457718870})
    check("other dates", diff({"A": "2026-12-28T11:35:18Z"}, {"A": "2026-12-28T11:35:21Z"})[0] == [(".A", "different")])
    check("versions are not numbers", diff({"V": "9.1"}, {"V": "9.10"})[0] == [(".V", "different")])
    check("versions can be found equal", diff({"V": "9.1"}, {"V": "9.1"})[0] == [])
    same("EC2 names", {
        "GroupName": "web", "Description": "d", "GroupId": "sg-1",
        "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 80, "UserIdGroupPairs": [{"GroupId": "sg-2"}], "IpRanges": []}],
        "Tags": [{"Key": "a", "Value": "b"}],
    }, {
        "groupName": "web", "groupDescription": "d", "groupId": "sg-1",
        "ipPermissions": [{"ipProtocol": "tcp", "fromPort": "80", "groups": [{"groupId": "sg-2"}], "ipRanges": ""}],
        "tagSet": [{"key": "a", "value": "b"}],
    })
    policy = {"Statement": [{"Action": ["a:B", "c:D"], "Effect": "Allow"}], "Version": "2012-10-17"}
    turned = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["c:D", "a:B"]}]}
    same("policy as text", {"Policy": json.dumps(policy)}, {"Policy": turned})
    same("policy encoded", {"Policy": policy}, {"Policy": urllib.parse.quote(json.dumps(turned))})
    check("policy with another action", diff(policy, {**turned, "Statement": [{"Effect": "Allow", "Action": ["c:D"]}]})[0]
          == [(".Statement[].Action[]", "missing")])
    same("wrapped list", {"Aliases": {"Quantity": 1, "Items": ["a"]}}, {"Aliases": {"Quantity": "1", "Items": {"CNAME": "a"}}})
    same("wrapped list of several", {"Items": ["a", "b"]}, {"Items": {"Method": ["b", "a"]}})
    same("list of one", {"Rules": [{"Id": "x", "Prefix": "p"}]}, {"Rule": {"Id": "x", "Prefix": ["p"]}})
    same("order of a list", {"Subnets": ["a", "b", "c"]}, {"Subnets": ["c", "a", "b"]})
    check("order of a command", diff({"command": ["a", "b"]}, {"command": ["b", "a"]})[0] != [])
    check("changed item", diff({"L": [{"Id": "1", "A": 1, "B": 2, "C": 3}]}, {"L": [{"Id": "1", "A": 1, "B": 2, "C": 4}]})[0]
          == [(".L[1]", "different")] or
          diff({"L": [{"Id": "x", "A": 1, "B": 2}]}, {"L": [{"Id": "x", "A": 1, "B": 3}]})[0] == [(".L[x].B", "different")])
    check("missing item", diff({"L": [{"Id": "x"}, {"Id": "y"}]}, {"L": [{"Id": "x"}]})[0] == [(".L[y]", "missing")])
    check("extra item", diff({"L": ["x"]}, {"L": ["x", "y"]})[0] == [(".L[]", "extra")])
    check("the same item twice", diff({"L": ["x", "x"]}, {"L": ["x"]})[0] == [(".L[]", "missing")])

    found = diff({"E": {"A": "secret", "B": "two"}, "D": "Login abc"}, {"E": {"A": HIDDEN, "B": HIDDEN}, "D": "Login " + HIDDEN})
    check("hidden is not compared", found[0] == [] and found[1].skipped["hidden in the copy"] == 3)
    check("a lost hidden setting is found", diff({"E": {"A": "s", "B": "t"}}, {"E": {"A": HIDDEN}}, {"E": {"KeyName": ""}})[0]
          == [(".E.B", "missing")])
    known = {"A": "A", "B": "B"}
    check("lost field", diff({"A": "1", "B": "2"}, {"a": "1"}, known)[0] == [(".B", "missing")])
    check("field that AWS does not have", diff({"A": "1"}, {"a": "1", "b": "2"}, known)[0] == [(".b", "extra")])
    found = diff({"A": "1"}, {"a": "1", "brandNew": "2"}, known)
    check("field that the CLI does not know", found[0] == [] and found[1].skipped["the CLI does not know the field"] == 1)
    found = diff({"A": "1", "B": "2"}, {"a": "1", "oddName": "2"}, known)
    lost = diff({"A": "1", "B": "2"}, {"a": "1", "brandNew": "3"}, known)[0]
    check("lost field next to a new one", lost == [(".B", "missing")])
    check("not certain is not a difference", found[0] == [] and found[1].skipped["not certain which field it is"] == 1)
    check("keys of users keep upper and lower case", sorted(
        x[0] for x in compare({"a": "1", "A": "2"}, {"a": "1"}, free=True).differences) == [".A"])

    text = json.dumps(compare({"Password": "hunter2", "Count": 3, "On": True}, {"Password": "other", "Count": "4", "On": "false"}).differences)
    check("values are not shown", "hunter2" not in text and "other" not in text)
    check("counts are shown", "AWS 3, copy 4" in text and "AWS true, copy false" in text)
    check("numbers in a policy are not shown", "1234" not in json.dumps(compare({"P": '{"n": 1234}'}, {"P": {"n": 9}}).differences))

    mask = Mask("123456789012")
    for text in ("arn:aws:iam::123456789012:role/x", "bucket-123456789012-logs", "x123456789012y", "1234-5678-9012",
                 "arn:aws:iam::210987654321:root"):
        check("mask " + text[:12], not re.search(r"123456789012|210987654321|1234-5678-9012", mask(text)))
    check("mask keeps the rest", mask("arn:aws:iam::123456789012:role/x") == "arn:aws:iam::<account>:role/x")
    check("no control characters", "\x1b" not in mask("a\x1b[2Jb") and "\n" not in mask("a\nb"))
    check("odd names are not shown", show_key("my secret = 5") == "{..}")

    def stops(function, *args):
        try:
            function(*args)
        except (Stop, CallError):
            return True
        return False

    def refused(service, command, *args):
        return stops(check_command, service, command, args)

    for service, command in (("secretsmanager", "get-secret-value"), ("ssm", "get-parameter"), ("ssm", "get-parameters"),
                             ("s3api", "get-object"), ("lambda", "get-function"), ("logs", "get-log-events"),
                             ("kinesis", "get-records"), ("kinesis", "get-shard-iterator"), ("cognito-idp", "list-users"),
                             ("cognito-idp", "describe-user-pool-client"), ("cognito-idp", "describe-identity-provider"),
                             ("cognito-identity", "list-identities"), ("wafv2", "get-sampled-requests"),
                             ("cloudwatch", "get-metric-data"), ("kms", "decrypt"), ("ec2", "terminate-instances"), ("iam", "create-user"), ("nope", "list-x")):
        check(f"refuses {service} {command}", refused(service, command))
        # Also if somebody adds it to the list by mistake.
        check(f"never a harmless read: {service} {command}",
              service == "nope" or not READS.match(command) or bool(NEVER.search(command)))
    check("refuses options", refused("sqs", "list-queues", "--endpoint-url=http://x") and refused("sqs", "list-queues", "--debug"))
    check("refuses files", refused("sqs", "get-queue-attributes", "--queue-url=file:///etc/passwd"))
    for service, names in COMMANDS.items():
        for command in names:
            check(f"allows {service} {command}", not refused(service, command))

    on = "region = us-east-1\ncli_history = enabled\n"
    for section in ("[default]", "[profile x]", '[profile "x"]', "[profile  x]", "[profile\tx]", "[x]", "[DEFAULT]"):
        check(f"history in {section}", keeps_history(f"[profile other]\n{section}\n{on}".encode()))
    for line in ("CLI_HISTORY=enabled", "cli_history: enabled", " cli_history = enabled ", "a = b\rcli_history=enabled\r",
                 # Copied from a web page. The CLI takes it for a space.
                 "cli_history\u00a0=\u00a0enabled\u00a0"):
        check(f"history as {line!r}", keeps_history(f"[default]\n{line}".encode()))
    for line in ("", "cli_history = disabled", "# cli_history = enabled", "my_cli_history = enabled"):
        check(f"no history in {line!r}", not keeps_history(f"[default]\n{line}\nregion = x\n".encode()))
    home = os.path.expanduser("~")
    check("the usual config files", list(config_files({})) == [f"{home}/.aws/config", f"{home}/.aws/credentials"])
    check("other config files", list(config_files({"AWS_CONFIG_FILE": "~/a", "AWS_SHARED_CREDENTIALS_FILE": "$HOME/b"}))
          == [f"{home}/a", os.path.expandvars("$HOME/b")])
    with tempfile.TemporaryDirectory() as folder:
        for name in ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
            files = {"AWS_CONFIG_FILE": f"{folder}/none", "AWS_SHARED_CREDENTIALS_FILE": f"{folder}/none"}
            check("goes on without config files", not stops(refuse_history, files))
            with open(f"{folder}/{name}", "w") as file:
                file.write("[x]\ncli_history = enabled\n")
            check(f"refuses history in {name}", stops(refuse_history, {**files, name: f"{folder}/{name}"}))
            check("refuses a config file that it cannot read", stops(refuse_history, {**files, name: folder}))

    for address in ("http://127.0.0.1:4566", "https://localhost:4566/", "http://localhost"):
        check(f"local: {address}", is_local(address))
    for address in ("http://localhost:1\\@127.0.0.1:2", "http://localhost:1#@127.0.0.1:2", "http://x@127.0.0.1", "http://0177.0.0.1",
                    "http://localhost.example.com", "http://127.0.0.1.example.com", "http://127.0.0.1\n", "ftp://localhost", "localhost"):
        check(f"not local: {address!r}", not is_local(address))
    for name in bad:
        print("FAILED:", name)
    print("Self-test failed" if bad else "Self-test passed")
    return 1 if bad else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Stop as stop:
        print(f"Stopped: {stop}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
