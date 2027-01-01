#!/usr/bin/env python3
"""Plants fake secrets in an AWS account, looks for them in a cloudlore copy, and removes them again.

  python3 scripts/plant-secrets.py plant --profile NAME
  python3 scripts/plant-secrets.py check --run ID --copy FOLDER [--log FILE]
  python3 scripts/plant-secrets.py clean --run ID --profile NAME

The owner runs it. It is the only script here that changes a real
account, so these are its rules:

- It only makes new things. Every name has a random run ID, and it stops if a name is taken.
- It writes down each thing in a record before and after making it: ~/.cloudlore-canary/<run>.json
- `clean` never searches for things to delete. It only goes through that record.
- Right before each delete it asks AWS about that one thing again. The account, the exact name, the
  ID that AWS gave it and our tag must all fit. If one does not, or AWS does not answer, it leaves
  the thing alone and says so.
- It never empties a bucket. It deletes its own object by name. If somebody put anything else into
  the bucket, the table or the queue, that one stays.
- It never uses an option that forces a delete, and it cannot run any command outside of COMMANDS.

Nothing it makes runs or can be reached from outside: the function is never called, the task and the
launch template are never started, the role has no permissions, and the security group is on nothing.

Exit code: 0 good, 1 a leak or something was left behind, 2 it could not run.
"""
import argparse
import base64
import datetime
import fcntl
import json
import os
import pathlib
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile

TAG = "cloudlore-canary-run"
PREFIX = "cloudlore-canary-"
RECORDS = pathlib.Path.home() / ".cloudlore-canary"

READS = {
    "sts": "get-caller-identity",
    "ec2": "describe-vpcs describe-security-groups describe-launch-templates",
    "iam": "get-role",
    "s3api": "head-bucket get-bucket-tagging list-object-versions",
    "dynamodb": "describe-table list-tags-of-resource scan",
    "sqs": "get-queue-url list-queue-tags get-queue-attributes",
    "lambda": "get-function-configuration list-tags",
    "ecs": "describe-task-definition",
}
MAKES = {
    "ec2": "create-security-group create-launch-template",
    "iam": "create-role",
    "s3api": "create-bucket put-object",
    "dynamodb": "create-table put-item",
    "sqs": "create-queue send-message",
    "lambda": "create-function",
    "ecs": "register-task-definition",
}
DELETES = {
    "ec2": "delete-security-group delete-launch-template",
    "iam": "delete-role",
    "s3api": "delete-object delete-bucket",
    "dynamodb": "delete-table",
    "sqs": "delete-queue",
    "lambda": "delete-function",
    "ecs": "deregister-task-definition delete-task-definitions",
}
GONE = {
    "NoSuchEntity", "404", "NoSuchBucket", "ResourceNotFoundException", "InvalidGroup.NotFound",
    "InvalidGroupId.NotFound", "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException",
}
# In this order: the function uses the role.
KINDS = ["function", "task-definition", "launch-template", "security-group", "queue", "table", "bucket", "role"]


class Stop(Exception):
    """The script cannot go on."""


class CallError(Exception):
    def __init__(self, code, message):
        super().__init__(code)
        self.code, self.message = code, message


class Aws:
    def __init__(self, profile, region):
        endpoint = os.environ.get("AWS_ENDPOINT_URL")
        # The whole address, because Python and the AWS CLI do not read odd ones in the same way.
        if endpoint and not re.match(r"https?://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?/?\Z", endpoint):
            raise Stop("AWS_ENDPOINT_URL points to something that is not this computer")
        # Then one service would answer from elsewhere, and "it is gone" would mean nothing.
        if any(name.startswith("AWS_ENDPOINT_URL_") for name in os.environ):
            raise Stop("unset the variables that start with AWS_ENDPOINT_URL_ first")
        self.options = ["--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"]
        if profile:
            self.options += ["--profile", profile]
        if region:
            self.options += ["--region", region]
        self.environment = dict(os.environ, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_CLI_ERROR_FORMAT="legacy")
        # An address in the config file must not count, and one in the environment must.
        self.environment["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] = "false" if endpoint else "true"

    def _run(self, table, service, command, args):
        if command not in table.get(service, "").split():
            raise Stop(f"refused to run a command that is not on the list: {service} {command}")
        line = ["aws", service, command, *args, *self.options]
        environment = dict(self.environment)
        if table is MAKES:
            # A second try after a lost answer can make a second one that nobody wrote down.
            environment["AWS_MAX_ATTEMPTS"] = "1"
        done = subprocess.run(
            line, env=environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False
        )
        if done.returncode:
            code = re.search(r"An error occurred \(([^)]+)\)", done.stderr)
            raise CallError(code[1] if code else "no answer", done.stderr.strip())
        return json.loads(done.stdout) if done.stdout.strip() else {}

    def read(self, service, command, *args):
        return self._run(READS, service, command, args)

    def make(self, run, service, command, *args):
        if not any(PREFIX + run in arg for arg in args):
            raise Stop(f"refused to make something without the run ID in its name: {service} {command}")
        return self._run(MAKES, service, command, args)

    def delete(self, seen, service, command, *args):
        """Only takes what `look` just returned, so nothing can be deleted without that check."""
        if not isinstance(seen, Seen) or not any(seen.target in arg for arg in args):
            raise Stop(f"refused to delete something that was not checked: {service} {command}")
        return self._run(DELETES, service, command, args)


class Seen:
    """What AWS says about one thing right now. `target` is what the delete call names."""

    def __init__(self, name, ident, tags, target):
        self.name, self.ident, self.tags, self.target = name, ident, tags, target


def pairs(tags, key="Key", value="Value"):
    return {tag[key]: tag[value] for tag in tags or []}


def look(aws, kind, name, ident):
    """Asks AWS about one thing by its exact ID, or by its exact name if we never got the ID.

    None if AWS says that it does not exist. Any other error is raised."""
    try:
        if kind == "role":
            role = aws.read("iam", "get-role", "--role-name", name)["Role"]
            return Seen(role["RoleName"], role["RoleId"], pairs(role.get("Tags")), role["RoleName"])
        if kind == "bucket":
            aws.read("s3api", "head-bucket", "--bucket", name)
            try:
                tags = pairs(aws.read("s3api", "get-bucket-tagging", "--bucket", name)["TagSet"])
            except CallError as error:
                if error.code != "NoSuchTagSet":
                    raise
                tags = {}
            return Seen(name, name, tags, name)
        if kind == "table":
            table = aws.read("dynamodb", "describe-table", "--table-name", name)["Table"]
            tags = aws.read("dynamodb", "list-tags-of-resource", "--resource-arn", table["TableArn"])
            return Seen(table["TableName"], table.get("TableId", table["TableArn"]), pairs(tags["Tags"]), name)
        if kind == "queue":
            url = aws.read("sqs", "get-queue-url", "--queue-name", name)["QueueUrl"]
            tags = aws.read("sqs", "list-queue-tags", "--queue-url", url).get("Tags") or {}
            return Seen(url.rsplit("/", 1)[-1], url, tags, url)
        if kind == "function":
            found = aws.read("lambda", "get-function-configuration", "--function-name", name)
            arn = found["FunctionArn"]
            tags = aws.read("lambda", "list-tags", "--resource", arn).get("Tags") or {}
            return Seen(found["FunctionName"], arn, tags, arn)
        if kind == "security-group":
            by = ["--group-ids", ident] if ident else ["--filters", f"Name=group-name,Values={name}"]
            groups = aws.read("ec2", "describe-security-groups", *by)["SecurityGroups"]
            if not groups:
                return None
            if len(groups) > 1:
                raise CallError("more than one has this name", "")
            return Seen(groups[0]["GroupName"], groups[0]["GroupId"], pairs(groups[0].get("Tags")), groups[0]["GroupId"])
        if kind == "launch-template":
            by = ["--launch-template-ids", ident] if ident else ["--launch-template-names", name]
            found = aws.read("ec2", "describe-launch-templates", *by)["LaunchTemplates"]
            if not found:
                return None
            ident = found[0]["LaunchTemplateId"]
            return Seen(found[0]["LaunchTemplateName"], ident, pairs(found[0].get("Tags")), ident)
        if kind == "task-definition":
            which = ident or f"{name}:1"
            found = aws.read("ecs", "describe-task-definition", "--task-definition", which, "--include", "TAGS")
            task = found["taskDefinition"]
            if task["status"] == "DELETE_IN_PROGRESS":
                return None
            arn = task["taskDefinitionArn"]
            return Seen(task["family"], arn, pairs(found.get("tags"), "key", "value"), arn)
    except CallError as error:
        # ECS has no code of its own for this.
        missing_task = kind == "task-definition" and "Unable to describe task definition" in error.message
        if error.code in GONE or missing_task:
            return None
        raise
    raise Stop(f"unknown kind {kind}")


def why_not_ours(run, entry, seen):
    """Why this is not the thing that we made, or None if everything fits."""
    if not re.fullmatch(r"[0-9a-f]{12}", run) or entry["name"] != PREFIX + run:
        return "the name in the record is not one that this script makes"
    if seen.name != entry["name"]:
        return "it has another name"
    if entry.get("id") and seen.ident != entry["id"]:
        return "it has another ID, so somebody made it again"
    if seen.tags.get(TAG) != run:
        return f"it does not have the tag {TAG}={run}"
    return None


class Record:
    def __init__(self, path, data):
        self.path, self.data = path, data

    def save(self):
        """Never leaves half a file, also if the computer stops."""
        part = self.path.with_suffix(".part")
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
            json.dump(self.data, file, indent=1)
            file.flush()
            os.fsync(file.fileno())
        os.replace(part, self.path)

    @classmethod
    def load(cls, run):
        if not re.fullmatch(r"[0-9a-f]{12}", run):
            raise Stop("a run ID has 12 characters, 0-9 and a-f")
        path = RECORDS / f"{run}.json"
        if not path.is_file():
            raise Stop(f"there is no record of this run: {path}")
        data = json.loads(path.read_text())
        if data["run"] != run:
            raise Stop("this record belongs to another run")
        return cls(path, data)


def lock(run):
    """Only one of `plant` and `clean` at a time, or one would overwrite what the other wrote down."""
    file = open(RECORDS / f"{run}.lock", "w")
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Stop("another plant or clean of this run is still going") from None
    return file


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def patient(call):
    """AWS can take some seconds until it knows something that it just made."""
    for left in range(20, -1, -1):
        try:
            return call()
        except CallError as error:
            if not left or error.code not in GONE:
                raise
            time.sleep(2)


def ask(question, answer):
    print(question, end=" ", flush=True)
    if sys.stdin.readline().strip() != answer:
        raise Stop("nothing was changed")


# --- plant


def new_markers():
    """`where` -> group, and the part of the fake secret that no other text has."""
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    word = lambda count: "".join(secrets.choice(letters) for _ in range(count))
    hidden = {
        "Lambda variable": "A", "ECS variable": "A", "launch template user data": "A",
        "S3 object": "B", "DynamoDB item": "B", "SQS message": "B", "Lambda code": "B",
    }
    markers = {where: {"group": group, "text": f"CANARY{word(12)}"} for where, group in hidden.items()}
    for number, where in enumerate(("bucket tag", "security group description", "role description", "ECS command"), 1):
        markers[f"{where}, access key"] = {"group": "C", "text": f"AKIACANARY0{number}{word(8)}"}
        markers[f"{where}, password"] = {"group": "C-password", "text": f"Blue{word(5).lower()}horse{number}"}
    return markers


def make_all(aws, record, vpc, region):
    run, name = record.data["run"], PREFIX + record.data["run"]
    text = {where: marker["text"] for where, marker in record.data["markers"].items()}
    tag = f"Key={TAG},Value={run}"

    def step(kind, make, ident):
        if look(aws, kind, name, None) is not None:
            raise Stop(f"a {kind} called {name} is already there")
        entry = {"kind": kind, "name": name, "id": None, "state": "started", "at": now().isoformat()}
        record.data["made"].append(entry)
        record.save()
        entry["id"] = ident(make())
        entry["state"] = "made"
        record.save()
        print(f"  made {kind} {name}")

    def role():
        trust = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
        return aws.make(run, "iam", "create-role", "--role-name", name, "--tags", tag,
                        "--assume-role-policy-document", json.dumps(trust), "--description",
                        f"Fake key {text['role description, access key']} login {text['role description, password']}")

    def bucket():
        tags = [{"Key": TAG, "Value": run}, {"Key": "key", "Value": text["bucket tag, access key"]},
                {"Key": "login", "Value": text["bucket tag, password"]}]
        # With the tags in the same call, there is no moment without them.
        settings = {"Tags": tags} | ({} if region == "us-east-1" else {"LocationConstraint": region})
        made = aws.make(run, "s3api", "create-bucket", "--bucket", name,
                        "--create-bucket-configuration", json.dumps(settings))
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "object.txt"
            path.write_text(text["S3 object"])
            patient(lambda: aws.make(run, "s3api", "put-object", "--bucket", name, "--key", name, "--body", str(path)))
        return made

    def table():
        made = aws.make(run, "dynamodb", "create-table", "--table-name", name, "--tags", tag,
                        "--attribute-definitions", "AttributeName=id,AttributeType=S",
                        "--key-schema", "AttributeName=id,KeyType=HASH", "--billing-mode", "PAY_PER_REQUEST")
        for _ in range(60):
            table = patient(lambda: aws.read("dynamodb", "describe-table", "--table-name", name))["Table"]
            if table["TableStatus"] == "ACTIVE":
                break
            time.sleep(2)
        item = {"id": {"S": "1"}, "note": {"S": text["DynamoDB item"]}}
        aws.make(run, "dynamodb", "put-item", "--table-name", name, "--item", json.dumps(item))
        return made

    def queue():
        made = aws.make(run, "sqs", "create-queue", "--queue-name", name, "--tags", json.dumps({TAG: run}))
        patient(lambda: aws.make(run, "sqs", "send-message", "--queue-url", made["QueueUrl"],
                                 "--message-body", text["SQS message"]))
        return made

    def tags_for(kind):
        return json.dumps([{"ResourceType": kind, "Tags": [{"Key": TAG, "Value": run}]}])

    def group():
        return aws.make(run, "ec2", "create-security-group", "--group-name", name, "--vpc-id", vpc,
                        "--tag-specifications", tags_for("security-group"), "--description",
                        f"Fake key {text['security group description, access key']}"
                        f" login {text['security group description, password']}")

    def template():
        user_data = base64.b64encode(f"export TOKEN={text['launch template user data']}".encode()).decode()
        return aws.make(run, "ec2", "create-launch-template", "--launch-template-name", name,
                        "--tag-specifications", tags_for("launch-template"),
                        "--launch-template-data", json.dumps({"UserData": user_data}))

    def task():
        container = {
            "name": "main", "image": "public.ecr.aws/docker/library/busybox:latest", "memory": 128,
            "command": ["true", f"--key={text['ECS command, access key']}", f"--login={text['ECS command, password']}"],
            "environment": [{"name": "SETTING", "value": text["ECS variable"]}],
        }
        return aws.make(run, "ecs", "register-task-definition", "--family", name,
                        "--container-definitions", json.dumps([container]), "--tags", f"key={TAG},value={run}")

    def function():
        role_arn = patient(lambda: aws.read("iam", "get-role", "--role-name", name))["Role"]["Arn"]
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "code.zip"
            with zipfile.ZipFile(path, "w") as code:
                code.writestr("main.py", f"TOKEN = \"{text['Lambda code']}\"\ndef handler(event, context):\n    pass\n")
            for left in range(20, -1, -1):
                try:
                    return aws.make(run, "lambda", "create-function", "--function-name", name, "--role", role_arn,
                                    "--runtime", "python3.13", "--handler", "main.handler",
                                    "--zip-file", f"fileb://{path}", "--tags", json.dumps({TAG: run}),
                                    "--environment", json.dumps({"Variables": {"SETTING": text["Lambda variable"]}}))
                except CallError as error:
                    # A new role takes some seconds until Lambda knows it.
                    if not left or "cannot be assumed" not in error.message:
                        raise
                    time.sleep(3)

    step("role", role, lambda made: made["Role"]["RoleId"])
    step("bucket", bucket, lambda _: name)
    step("table", table, lambda made: made["TableDescription"].get("TableId", made["TableDescription"]["TableArn"]))
    step("queue", queue, lambda made: made["QueueUrl"])
    step("security-group", group, lambda made: made["GroupId"])
    step("launch-template", template, lambda made: made["LaunchTemplate"]["LaunchTemplateId"])
    step("task-definition", task, lambda made: made["taskDefinition"]["taskDefinitionArn"])
    step("function", function, lambda made: made["FunctionArn"])


def the_region(options):
    if options.region:
        return options.region
    line = ["aws", "configure", "get", "region"] + (["--profile", options.profile] if options.profile else [])
    found = subprocess.run(line, capture_output=True, text=True, check=False).stdout.strip()
    if not found:
        raise Stop("this profile has no region, so name one with --region")
    return found


def plant(options):
    region = the_region(options)
    aws = Aws(options.profile, region)
    account = aws.read("sts", "get-caller-identity")["Account"]
    vpcs = aws.read("ec2", "describe-vpcs")["Vpcs"]
    if not vpcs:
        raise Stop("there is no network for the security group in this region")
    vpc = sorted(vpcs, key=lambda vpc: (not vpc.get("IsDefault"), vpc["VpcId"]))[0]["VpcId"]
    run = secrets.token_hex(6)
    print(f"Account {account}, region {region}, profile {options.profile or os.environ.get('AWS_PROFILE', 'default')}")
    print(f"This makes 8 new things, all called {PREFIX}{run}:")
    print("  an IAM role without permissions, an S3 bucket with one small object, a DynamoDB table with one")
    print(f"  item, an SQS queue with one message, a security group in {vpc} that is on nothing, a launch")
    print("  template, an ECS task definition and a Lambda function. The last three are never started.")
    print("All secrets in them are made up. Nothing that exists is changed.")
    ask("Type the account number to go on:", account)
    RECORDS.mkdir(mode=0o700, exist_ok=True)
    held = lock(run)
    record = Record(RECORDS / f"{run}.json", {
        "run": run, "account": account, "region": region, "markers": new_markers(), "made": [],
    })
    record.save()
    print(f"Record: {record.path}")
    profile = f" --profile {options.profile}" if options.profile else ""
    clean_line = f"python3 {sys.argv[0]} clean --run {run}{profile}"
    try:
        make_all(aws, record, vpc, region)
        held.close()
    except BaseException:
        print(f"\nIt stopped halfway. Remove what was made with:\n  {clean_line}", file=sys.stderr)
        raise
    print("\nAll planted. Next, in a new folder that you delete afterwards:")
    print(f"  cloudlore sync{profile} --region {region} --verbose --out canary-copy 2>&1 | tee canary.log")
    print(f"  python3 {sys.argv[0]} check --run {run} --copy canary-copy --log canary.log")
    print(f"  {clean_line}")
    return 0


# --- check


def shapes(text):
    """The text as it is, and the three ways that base64 can write the middle of it."""
    found = [text.encode()]
    for shift in range(3):
        coded = base64.b64encode(b"\0" * shift + text.encode())
        start = {0: 0, 1: 2, 2: 3}[shift]
        whole = (len(text) + shift) // 3 * 4
        found.append(coded[start:whole])
    return found


# What the copy must have, to know that cloudlore read the places where the secrets are.
READ = {
    "function": ['"SETTING"'],
    "task-definition": ['"SETTING"', "--key="],
    "launch-template": ['"userData"'],
    "security-group": ["Fake key"],
    "role": ["Fake key"],
    "bucket": ['"key"', '"login"', TAG],
}


def check(options):
    record = Record.load(options.run)
    folder = pathlib.Path(options.copy)
    database = folder / "cloudlore.db"
    if not database.is_file():
        raise Stop(f"this is not a copy: {folder}")
    places = {}
    for path in [p for p in sorted(folder.rglob("*")) if p.is_file()] + [pathlib.Path(p) for p in options.log]:
        # The path too, because names of resources are in it.
        places[str(path)] = str(path).encode() + b"\n" + path.read_bytes()
    # A value can be split in the database file, so every table is read as well.
    db = sqlite3.connect(f"file:{urllib.parse.quote(str(database.resolve()))}?mode=ro", uri=True)
    for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall():
        rows = db.execute(f'SELECT * FROM "{table}"').fetchall()
        cells = (cell if isinstance(cell, bytes) else str(cell).encode() for row in rows for cell in row)
        places[f"table {table}"] = b"\n".join(cells)

    # Without this, a copy that has none of it, or only the names, would pass.
    kinds = {row[0] for row in db.execute(
        "SELECT type FROM resources WHERE arn LIKE ? OR name = ?", (f"%{PREFIX}{options.run}%", PREFIX + options.run))}
    expected = {"function", "task-definition", "launch-template", "security-group", "queue", "table", "bucket", "role"}
    if missing := sorted(expected - kinds):
        raise Stop(f"the copy does not have what was planted, so this says nothing. Missing: {', '.join(missing)}")

    for kind, fields in READ.items():
        (config, tags), = db.execute("SELECT config, tags FROM resources WHERE type = ? AND (arn LIKE ? OR name = ?)",
                                     (kind, f"%{PREFIX}{options.run}%", PREFIX + options.run))
        if absent := [field for field in fields if field not in f"{config} {tags}"]:
            raise Stop(f"the copy has the {kind}, but not the field with the secret ({', '.join(absent)})."
                       " So this says nothing. Look at COVERAGE.md")
    if not all(b"Done: " in pathlib.Path(log).read_bytes() for log in options.log):
        raise Stop("the log does not have the output of a finished sync")

    leaks = {"A": 0, "B": 0, "C": 0, "C-password": 0}
    for where, marker in record.data["markers"].items():
        wanted = [text for text in shapes(marker["text"]) if len(text) >= 8]
        found = [place for place, data in places.items() if any(text in data for text in wanted)]
        leaks[marker["group"]] += bool(found)
        word = "hidden " if not found else "visible" if marker["group"] == "C-password" else "LEAK   "
        short = ", ".join(place.removeprefix(f"{folder}/") for place in found)
        print(f"  {word}  {marker['group'][0]}  {where}" + (f": {short}" if found else ""))
    print(f"Looked through {len(places)} files and tables.")
    print(f"Known limit: {leaks['C-password']} of 4 ordinary passwords in free text are visible. This is not pass or fail.")
    if leaks["A"] or leaks["B"] or leaks["C"]:
        print("RESULT: LEAK. Do not use this copy.")
        return 1
    print("RESULT: no leak.")
    return 0


# --- clean


def delete(aws, entry, seen, account):
    kind, name = entry["kind"], entry["name"]
    if kind == "role":
        aws.delete(seen, "iam", "delete-role", "--role-name", seen.target)
    elif kind == "bucket":
        owner = ["--expected-bucket-owner", account]
        inside = aws.read("s3api", "list-object-versions", "--bucket", name, *owner)
        items = (inside.get("Versions") or []) + (inside.get("DeleteMarkers") or [])
        if any(item["Key"] != name or item["VersionId"] != "null" for item in items):
            raise CallError("there is something else in the bucket", "")
        if items:
            aws.delete(seen, "s3api", "delete-object", "--bucket", seen.target, "--key", name,
                       "--version-id", "null", *owner)
        aws.delete(seen, "s3api", "delete-bucket", "--bucket", seen.target, *owner)
    elif kind == "table":
        items = aws.read("dynamodb", "scan", "--table-name", name, "--consistent-read", "--max-items", "2",
                         "--projection-expression", "id")["Items"]
        if any(item != {"id": {"S": "1"}} for item in items):
            raise CallError("there is something else in the table", "")
        aws.delete(seen, "dynamodb", "delete-table", "--table-name", seen.target)
    elif kind == "queue":
        counts = aws.read("sqs", "get-queue-attributes", "--queue-url", seen.target, "--attribute-names",
                          "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
                          "ApproximateNumberOfMessagesDelayed")["Attributes"]
        if sum(map(int, counts.values())) > 1:
            raise CallError("there is something else in the queue", "")
        aws.delete(seen, "sqs", "delete-queue", "--queue-url", seen.target)
    elif kind == "function":
        aws.delete(seen, "lambda", "delete-function", "--function-name", seen.target)
    elif kind == "security-group":
        aws.delete(seen, "ec2", "delete-security-group", "--group-id", seen.target)
    elif kind == "launch-template":
        aws.delete(seen, "ec2", "delete-launch-template", "--launch-template-id", seen.target)
    elif kind == "task-definition":
        aws.delete(seen, "ecs", "deregister-task-definition", "--task-definition", seen.target)
        aws.delete(seen, "ecs", "delete-task-definitions", "--task-definitions", seen.target)


def is_gone(aws, entry):
    """Some things take a while. A queue can take a minute."""
    for _ in range(40):
        try:
            seen = look(aws, entry["kind"], entry["name"], entry["id"])
        except CallError:
            seen = True
        if seen is None:
            return True
        time.sleep(3)
    return False


def is_new(entry):
    return now() - datetime.datetime.fromisoformat(entry["at"]) < datetime.timedelta(minutes=15)


def clean(options):
    Record.load(options.run)
    held = lock(options.run)
    # Again, because `plant` may have written until now.
    record = Record.load(options.run)
    data = record.data
    aws = Aws(options.profile, data["region"])
    account = aws.read("sts", "get-caller-identity")["Account"]
    if account != data["account"]:
        raise Stop(f"this login is for account {account}, but the run was in {data['account']}")
    entries = sorted(data["made"], key=lambda entry: KINDS.index(entry["kind"]))
    ready, kept = [], 0

    waited = 0

    def checked(entry):
        """What AWS has now, if it is certainly ours."""
        nonlocal kept, waited
        try:
            seen = look(aws, entry["kind"], entry["name"], entry["id"])
            # AWS may not show something new yet. In total, wait a minute for that.
            while seen is None and entry["state"] != "deleted" and is_new(entry) and waited < 60:
                time.sleep(3)
                waited += 3
                seen = look(aws, entry["kind"], entry["name"], entry["id"])
        except CallError as error:
            seen, reason = None, f"AWS did not say what it is: {error.code}"
        else:
            if seen is None and entry["state"] != "deleted" and is_new(entry):
                kept += 1
                print(f"  NOT FOUND     {entry['kind']} {entry['name']}: AWS may not show it yet")
                return None
            if seen is None:
                print(f"  already gone  {entry['kind']} {entry['name']}")
                return None
            reason = why_not_ours(data["run"], entry, seen)
        if reason:
            kept += 1
            print(f"  LEFT ALONE    {entry['kind']} {entry['name']}: {reason}")
            return None
        return seen

    print(f"Account {account}, region {data['region']}. Checking each thing in the record:")
    for entry in entries:
        if seen := checked(entry):
            print(f"  ours          {entry['kind']} {seen.ident}")
            ready.append(entry)
    if ready:
        ask(f"Delete these {len(ready)} and nothing else? Type delete:", "delete")
    deleted = []
    for entry in ready:
        # Again, because time went by.
        if not (seen := checked(entry)):
            continue
        # From now on the ID is known, also if making it was cut short.
        entry["id"] = seen.ident
        try:
            delete(aws, entry, seen, account)
            deleted.append(entry)
        except CallError as error:
            # The AWS CLI tries again when an answer is lost, and then it is not there any more.
            if error.code in GONE:
                deleted.append(entry)
                continue
            kept += 1
            print(f"  LEFT ALONE    {entry['kind']} {entry['name']}: {error.code}")
    for entry in deleted:
        if is_gone(aws, entry):
            entry["state"] = "deleted"
            print(f"  deleted       {entry['kind']} {entry['name']}")
        else:
            kept += 1
            print(f"  NOT GONE YET  {entry['kind']} {entry['name']}: run this again in a few minutes")
        record.save()
    held.close()
    if kept:
        print(f"RESULT: {kept} left. Run this again in 15 minutes. If they are still left, look at them in the")
        print(f"AWS console. The record stays: {record.path}")
        return 1
    print("RESULT: everything that this run made is gone.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parts = parser.add_subparsers(dest="part", required=True)
    for name in ("plant", "check", "clean"):
        part = parts.add_parser(name)
        if name != "plant":
            part.add_argument("--run", required=True)
        if name != "check":
            part.add_argument("--profile")
        if name == "plant":
            part.add_argument("--region")
        if name == "check":
            part.add_argument("--copy", required=True)
            part.add_argument("--log", action="append", required=True)
    options = parser.parse_args()
    try:
        return {"plant": plant, "check": check, "clean": clean}[options.part](options)
    except (Stop, OSError) as error:
        print(f"Stopped: {error}", file=sys.stderr)
    except CallError as error:
        # This one can have names of the account in it, but never a real secret: all of ours are fake.
        print(f"Stopped: AWS says {error.code}: {error.message}", file=sys.stderr)
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
