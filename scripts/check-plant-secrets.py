#!/usr/bin/env python3
"""Tests plant-secrets.py on the emulator, mostly that `clean` deletes nothing that is not its own.

Usage: scripts/with-emulator.sh python3 scripts/check-plant-secrets.py
Needs a debug build of cloudlore. Refuses to run anywhere else than on the emulator.
"""
import concurrent.futures
import datetime
import fcntl
import json
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = str(ROOT / "scripts/plant-secrets.py")
assert urllib.parse.urlparse(os.environ["AWS_ENDPOINT_URL"]).hostname == "127.0.0.1", "only for the emulator"
home = tempfile.TemporaryDirectory()
HOME = pathlib.Path(home.name)
ENV = dict(os.environ, HOME=home.name)


def aws(*args):
    done = subprocess.run(["aws", *args, "--output", "json"], capture_output=True, text=True, env=ENV)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout) if done.stdout.strip() else {}


assert aws("sts", "get-caller-identity")["Account"] == "000000000000", "only for the emulator"

LISTS = {
    "function": ("lambda list-functions", "Functions", "FunctionArn"),
    "launch template": ("ec2 describe-launch-templates", "LaunchTemplates", "LaunchTemplateId"),
    "security group": ("ec2 describe-security-groups", "SecurityGroups", "GroupId"),
    "queue": ("sqs list-queues", "QueueUrls", None),
    "table": ("dynamodb list-tables", "TableNames", None),
    "bucket": ("s3api list-buckets", "Buckets", "Name"),
    "role": ("iam list-roles", "Roles", "RoleId"),
    "task": ("ecs list-task-definitions", "taskDefinitionArns", None),
}


def everything():
    """What is there, asked without the script that is tested."""

    def one(kind):
        command, part, key = LISTS[kind]
        return {(kind, item[key] if key else item) for item in aws(*command.split()).get(part, [])}

    with concurrent.futures.ThreadPoolExecutor() as pool:
        return set().union(*pool.map(one, LISTS))


def script(*args, typed=""):
    done = subprocess.run([sys.executable, SCRIPT, *args], input=typed, capture_output=True, text=True, env=ENV)
    return done.returncode, done.stdout + done.stderr


def planted():
    before = set((HOME / ".cloudlore-canary").glob("*.json"))
    code, text = script("plant", "--region", "us-east-1", typed="000000000000\n")
    assert code == 0, text
    (path,) = set((HOME / ".cloudlore-canary").glob("*.json")) - before
    return path.stem, path


def change(path, edit):
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data))


def entry(data, kind):
    return next(made for made in data["made"] if made["kind"] == kind)


def clean(run):
    return script("clean", "--run", run, typed="delete\n")


start = everything()

# Without the right answer, nothing is made or deleted.
code, text = script("plant", "--region", "us-east-1", typed="yes\n")
assert code == 2 and everything() == start, text

run, path = planted()
full = everything()
assert len(full - start) == 8 and not start - full, full ^ start
code, text = script("clean", "--run", run, typed="no\n")
assert code == 2 and everything() == full, text

# The copy has all of it, and none of the secrets. With the region, as `plant` tells the owner to do it:
# the emulator shows the same launch template in every region.
copy, log = HOME / "copy", HOME / "log"
done = subprocess.run(
    [ROOT / "target/debug/cloudlore", "sync", "--region", "us-east-1", "--verbose", "--out", copy,
     "--test-allowlist", ROOT / "testdata/allowlist.toml"],
    capture_output=True, env=ENV,
)
assert done.returncode == 0, done.stderr
log.write_bytes(done.stdout + done.stderr)
code, text = script("check", "--run", run, "--copy", str(copy), "--log", str(log))
print(text)
assert code == 0, text
# It does find them, wherever they are.
markers = json.loads(path.read_text())["markers"]


def finds(where):
    other = HOME / f"log {where}"
    other.write_text(f"Done: x {markers[where]['text']} y")
    code, text = script("check", "--run", run, "--copy", str(copy), "--log", str(other))
    assert code == 1 and "RESULT: LEAK" in text, (where, text)


with concurrent.futures.ThreadPoolExecutor(4) as pool:
    list(pool.map(finds, [where for where in markers if markers[where]["group"] != "C-password"]))

# It does not say "no leak" when it did not look: without the log, the settings or the resources.
log.write_text("Done: ")
code, text = script("check", "--run", run, "--copy", str(copy))
assert code == 2, text
broken = HOME / "broken"
shutil.copytree(copy, broken, symlinks=True)
db = sqlite3.connect(broken / "cloudlore.db")
db.execute("UPDATE resources SET config = '{}', tags = '{}' WHERE type = 'function'")
db.commit()
code, text = script("check", "--run", run, "--copy", str(broken), "--log", str(log))
assert code == 2 and "not the field with the secret" in text, text
db.execute("DELETE FROM links")
db.execute("DELETE FROM resources WHERE type = 'function'")
db.commit()
db.close()
code, text = script("check", "--run", run, "--copy", str(broken), "--log", str(log))
assert code == 2 and "Missing: function" in text, text

# One service that answers from elsewhere.
ENV["AWS_ENDPOINT_URL_S3"] = "http://127.0.0.1:1"
code, text = script("clean", "--run", run, typed="delete\n")
del ENV["AWS_ENDPOINT_URL_S3"]
assert code == 2 and everything() == full, text

# Two at the same time.
held = open(HOME / f".cloudlore-canary/{run}.lock", "w")
fcntl.flock(held, fcntl.LOCK_EX)
code, text = script("clean", "--run", run, typed="delete\n")
held.close()
assert code == 2 and "still going" in text and everything() == full, text

# A record that points to things of others, or to another account.
good = path.read_text()
other_function = aws("lambda", "list-functions")["Functions"]
other_function = next(f for f in other_function if run not in f["FunctionName"])
other_group = next(g for g in aws("ec2", "describe-security-groups")["SecurityGroups"] if g["GroupName"] == "unused-sg")
other_template = next(
    t for t in aws("ec2", "describe-launch-templates")["LaunchTemplates"] if t["LaunchTemplateName"] == "web-template")


def wrong(data):
    entry(data, "function")["name"] = other_function["FunctionName"]
    entry(data, "function")["id"] = other_function["FunctionArn"]
    entry(data, "security-group")["id"] = other_group["GroupId"]
    entry(data, "launch-template")["id"] = other_template["LaunchTemplateId"]
    entry(data, "bucket")["name"] = "private-cloudlore"
    entry(data, "queue")["name"] = "jobs"
    entry(data, "table")["name"] = "orders"
    entry(data, "role")["name"] = "worker-role"
    entry(data, "task-definition")["id"] = "web:1"


change(path, wrong)
code, text = clean(run)
assert code == 1 and text.count("LEFT ALONE") == 8 and everything() == full, text
path.write_text(good)
change(path, lambda data: data.update(account="111122223333"))
code, text = clean(run)
assert code == 2 and "111122223333" in text and everything() == full, text
path.write_text(good)

# The same name, but somebody made it again: another ID.
change(path, lambda data: entry(data, "role").update(id="AROAOTHER"))
# Somebody took our tag off, put a file into the bucket, or uses the security group.
groups = aws("ec2", "describe-security-groups")["SecurityGroups"]
planted_group = next(g for g in groups if run in g["GroupName"])
group = planted_group["GroupId"]
user = next(g["GroupId"] for g in groups if g["GroupName"] == "default" and g["VpcId"] == planted_group["VpcId"])
table = aws("dynamodb", "describe-table", "--table-name", f"cloudlore-canary-{run}")["Table"]["TableArn"]
aws("dynamodb", "untag-resource", "--resource-arn", table, "--tag-keys", "cloudlore-canary-run")
aws("s3api", "put-object", "--bucket", f"cloudlore-canary-{run}", "--key", "mine.txt")
url = aws("sqs", "get-queue-url", "--queue-name", f"cloudlore-canary-{run}")["QueueUrl"]
aws("sqs", "send-message", "--queue-url", url, "--message-body", "mine")
aws("ec2", "authorize-security-group-ingress", "--group-id", user, "--protocol", "tcp",
    "--port", "443", "--source-group", group)
code, text = clean(run)
print(text)
assert code == 1 and text.count("LEFT ALONE") == 5, text
left = everything() - start
assert {kind for kind, _ in left} == {"role", "table", "bucket", "security group", "queue"}, left
assert len(aws("s3api", "list-objects-v2", "--bucket", f"cloudlore-canary-{run}")["Contents"]) == 2
assert not start - everything()

# When all of that is undone, a second run takes the rest.
change(path, lambda data: entry(data, "role").update(id=entry(json.loads(good), "role")["id"]))
aws("dynamodb", "tag-resource", "--resource-arn", table, "--tags", f"Key=cloudlore-canary-run,Value={run}")
for _ in range(60):
    if aws("dynamodb", "list-tags-of-resource", "--resource-arn", table)["Tags"]:
        break
    time.sleep(1)
aws("dynamodb", "put-item", "--table-name", f"cloudlore-canary-{run}", "--item", '{"id": {"S": "mine"}}')
code, text = clean(run)
print(text)
assert code == 1 and "something else in the table" in text and "something else in the queue" in text, text
assert {kind for kind, _ in everything() - start} == {"table", "bucket", "security group", "queue"}, text
aws("dynamodb", "delete-item", "--table-name", f"cloudlore-canary-{run}", "--key", '{"id": {"S": "mine"}}')
aws("sqs", "purge-queue", "--queue-url", url)
aws("s3api", "delete-object", "--bucket", f"cloudlore-canary-{run}", "--key", "mine.txt")
aws("ec2", "revoke-security-group-ingress", "--group-id", user, "--protocol", "tcp",
    "--port", "443", "--source-group", group)
code, text = clean(run)
assert code == 0 and everything() == start, text
code, text = clean(run)
assert code == 0 and everything() == start, text

# It was cut short before it could write down the IDs. A second run at the same time is not touched.
second, second_path = planted()
with_second = everything()
run, path = planted()
change(path, lambda data: [made.update(id=None, state="started") for made in data["made"]])
code, text = clean(run)
assert code == 0 and everything() == with_second, text
code, text = clean(second)
assert code == 0 and everything() == start, text

# Something new that AWS does not show yet is not called gone, now or later.
data = json.loads(second_path.read_text())
data["made"] = [dict(entry(data, "role"), name=f"cloudlore-canary-{second}", id=None, state="started")]
data["made"][0]["at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
second_path.write_text(json.dumps(data))
code, text = clean(second)
assert code == 1 and "NOT FOUND" in text, text

# Nothing in the script forces a delete, and it has no other way to run something.
source = pathlib.Path(SCRIPT).read_text()
assert not re.search(r"--force|--recursive|\"rb\"|\"rm\"|shell=True", source)
print("Everything that was there before is still there, and nothing else. All checks passed")
