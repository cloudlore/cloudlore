#!/usr/bin/env python3
"""Adds a mid-size company to the emulator, to compare formats: 40 apps, about 400 resources.

Usage: CLOUDLORE_EMULATOR_PORT=9303 scripts/seed-large.sh <questions.json>
Writes the questions and the right answers, worked out from the plan below and never from cloudlore's output.
With --more, adds three functions to an account that this script already filled, and writes a second set of questions.
Those are for the final numbers only. Never look at them while changing cloudlore.
The signing code is only for this test script. cloudlore itself uses AWS's crate.
"""
import base64, concurrent.futures, datetime, hashlib, hmac, io, json, os, random, re, ssl, sys, urllib.parse, urllib.request, zipfile

random.seed(7)
URL = os.environ["AWS_ENDPOINT_URL"]
assert URL.startswith("https://127.0.0.1:"), "only for the local emulator"
CRED = dict(re.findall(r"(aws_access_key_id|aws_secret_access_key)\s*=\s*(\S+)", open(os.environ["AWS_SHARED_CREDENTIALS_FILE"]).read()))
TLS = ssl.create_default_context(cafile=os.environ["AWS_CA_BUNDLE"])
HOST = urllib.parse.urlparse(URL).netloc
ACCOUNT, REGION = "000000000000", "us-east-1"


def send(service, method, path, query, headers, body):
    now = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(body).hexdigest()
    headers = {**headers, "host": HOST, "x-amz-date": now, "x-amz-content-sha256": digest}
    names = ";".join(sorted(headers))
    canonical = "\n".join([method, path, query, *(f"{k}:{headers[k]}" for k in sorted(headers)), "", names, digest])
    scope = f"{now[:8]}/{REGION}/{service}/aws4_request"
    text = "\n".join(["AWS4-HMAC-SHA256", now, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + CRED["aws_secret_access_key"]).encode()
    for part in [now[:8], REGION, service, "aws4_request"]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = f"AWS4-HMAC-SHA256 Credential={CRED['aws_access_key_id']}/{scope}, SignedHeaders={names}, Signature={signature}"
    del headers["host"]
    request = urllib.request.Request(URL + path + (f"?{query}" if query else ""), body or None, headers, method=method)
    try:
        return urllib.request.urlopen(request, context=TLS).read().decode()
    except urllib.error.HTTPError as error:
        sys.exit(f"{service} {path} {headers.get('x-amz-target', '')}: {error.code} {error.read()[:300]}")


def js(service, target, version, **body):
    headers = {"content-type": f"application/x-amz-json-{version}", "x-amz-target": target}
    return json.loads(send(service, "POST", "/", "", headers, json.dumps(body).encode()) or "{}")


def query(service, version, action, **fields):
    body = urllib.parse.urlencode({"Action": action, "Version": version, **fields}).encode()
    return send(service, "POST", "/", "", {"content-type": "application/x-www-form-urlencoded; charset=utf-8"}, body)


def each(function, items):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(function, items))


def one(text, tag):
    return re.search(rf"<{tag}>([^<]*)</{tag}>", text)[1]


iam = lambda action, **f: query("iam", "2010-05-08", action, **f)
ec2 = lambda action, **f: query("ec2", "2016-11-15", action, **f)
sqs = lambda action, **b: js("sqs", f"AmazonSQS.{action}", "1.0", **b)
ddb = lambda action, **b: js("dynamodb", f"DynamoDB_20120810.{action}", "1.0", **b)
kms = lambda action, **b: js("kms", f"TrentService.{action}", "1.1", **b)
ecs = lambda action, **b: js("ecs", f"AmazonEC2ContainerServiceV20141113.{action}", "1.1", **b)

# --- The plan. Everything below is decided before anything is created.
AREAS = ["billing", "catalog", "search", "media", "auth", "orders", "reports", "mail"]
PARTS = ["api", "import", "export", "sync", "cleanup"]
apps = [f"{area}-{part}" for area in AREAS for part in PARTS]
keys = [f"data-{area}" for area in AREAS]
# Every area has one role that several apps share. The other apps have their own.
role_of = {app: f"{app.split('-')[0]}-shared" if app.endswith(("export", "sync")) else app for app in apps}
roles = sorted(set(role_of.values()))
functions = [app for app in apps if not app.endswith("api")]
services = [app for app in apps if app.endswith(("api", "import"))]
has_dlq = {app: random.random() < 0.75 for app in apps}
table_key = {app: f"data-{app.split('-')[0]}" if random.random() < 0.5 else None for app in apps}
queue_key = {app: random.choice(keys) if random.random() < 0.4 else None for app in apps}
bucket_key = {app: random.choice(keys) if random.random() < 0.5 else None for app in apps}
# A setting of the function that names another app's queue, and the queue that triggers it.
calls = {app: random.choice([a for a in apps if a != app]) for app in functions}
trigger = {app: app if random.random() < 0.6 else None for app in functions}
# What a role may use: its own things and those of two other apps. Some through a managed policy.
extra = {role: random.sample(apps, 2) for role in roles}
readers = {f"{area}-tables-read": [f"{area}-{part}" for part in PARTS] for area in AREAS}
attached = {role: random.sample(sorted(readers), 1) for role in roles}
sg_users = [app for app in apps if app in services]
lets_in = {app: random.choice([a for a in apps if a != app]) for app in apps if random.random() < 0.5}


def arn(service, rest):
    return f"arn:aws:{service}:{REGION}:{ACCOUNT}:{rest}"


def create():
    vpc = one(ec2("DescribeVpcs", **{"Filter.1.Name": "tag:Name", "Filter.1.Value.1": "main"}), "vpcId")
    subnet = one(ec2("DescribeSubnets", **{"Filter.1.Name": "vpc-id", "Filter.1.Value.1": vpc}), "subnetId")
    key_arn = {}

    def key(name):
        made = kms("CreateKey", Description=f"Key for {name}")["KeyMetadata"]
        kms("CreateAlias", AliasName=f"alias/{name}", TargetKeyId=made["KeyId"])
        key_arn[name] = made["Arn"]

    each(key, keys)
    urls = {}

    def queues(app):
        attributes = {}
        if has_dlq[app]:
            sqs("CreateQueue", QueueName=f"{app}-dead")
            attributes["RedrivePolicy"] = json.dumps({"deadLetterTargetArn": arn("sqs", f"{app}-dead"), "maxReceiveCount": "5"})
        if queue_key[app]:
            attributes["KmsMasterKeyId"] = key_arn[queue_key[app]]
        urls[app] = sqs("CreateQueue", QueueName=app, Attributes=attributes, tags={"team": app.split("-")[0]})["QueueUrl"]

    def table(app):
        more = {"SSESpecification": {"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key_arn[table_key[app]]}} if table_key[app] else {}
        ddb("CreateTable", TableName=app, BillingMode="PAY_PER_REQUEST", KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}], **more)

    def bucket(app):
        path = f"/{app}-files-cloudlore"
        send("s3", "PUT", path, "", {}, b"")
        if bucket_key[app]:
            body = (f'<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm>'
                    f"<KMSMasterKeyID>{key_arn[bucket_key[app]]}</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>").encode()
            md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
            send("s3", "PUT", path, "encryption=", {"content-md5": md5, "content-type": "application/xml"}, body)

    each(queues, apps)
    each(table, apps)
    each(bucket, apps)

    def policy(name):
        document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:Query"],
                    "Resource": [arn("dynamodb", f"table/{app}") for app in readers[name]]}]}
        iam("CreatePolicy", PolicyName=name, PolicyDocument=json.dumps(document))

    each(policy, sorted(readers))
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": ["lambda.amazonaws.com", "ecs-tasks.amazonaws.com"]}}]})

    def role(name):
        iam("CreateRole", RoleName=name, AssumeRolePolicyDocument=trust)
        document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                    "Resource": [arn("sqs", app) for app in allowed_queues(name)]}]}
        iam("PutRolePolicy", RoleName=name, PolicyName="queues", PolicyDocument=json.dumps(document))
        for managed in attached[name]:
            iam("AttachRolePolicy", RoleName=name, PolicyArn=f"arn:aws:iam::{ACCOUNT}:policy/{managed}")

    each(role, roles)
    groups = {}

    def group(app):
        groups[app] = one(ec2("CreateSecurityGroup", GroupName=f"{app}-sg", GroupDescription=f"For {app}", VpcId=vpc), "groupId")

    each(group, apps)
    each(lambda pair: ec2("AuthorizeSecurityGroupIngress", **{"GroupId": groups[pair[0]], "IpPermissions.1.IpProtocol": "tcp", "IpPermissions.1.FromPort": "443",
                          "IpPermissions.1.ToPort": "443", "IpPermissions.1.Groups.1.GroupId": groups[pair[1]]}), lets_in.items())
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("app.py", "def handler(event, context):\n    return 'ok'\n")
    code = base64.b64encode(code.getvalue()).decode()

    def function(app):
        body = {"FunctionName": app, "Runtime": "python3.13", "Handler": "app.handler", "Role": f"arn:aws:iam::{ACCOUNT}:role/{role_of[app]}",
                "Code": {"ZipFile": code}, "Environment": {"Variables": {"NEXT_QUEUE": urls[calls[app]], "LOG_LEVEL": "info"}}}
        send("lambda", "POST", "/2015-03-31/functions", "", {"content-type": "application/json"}, json.dumps(body).encode())
        if trigger[app]:
            body = {"FunctionName": app, "EventSourceArn": arn("sqs", trigger[app])}
            send("lambda", "POST", "/2015-03-31/event-source-mappings", "", {"content-type": "application/json"}, json.dumps(body).encode())

    each(function, functions)

    def service(app):
        ecs("RegisterTaskDefinition", family=app, taskRoleArn=f"arn:aws:iam::{ACCOUNT}:role/{role_of[app]}", networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
            cpu="256", memory="512", containerDefinitions=[{"name": "app", "image": "nginx", "environment": [{"name": "TABLE", "value": arn("dynamodb", f"table/{app}")}]}])
        ecs("CreateService", cluster="main", serviceName=app, taskDefinition=app, desiredCount=0, launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [groups[app]]}})

    each(service, services)


def allowed_queues(role):
    own = [app for app in apps if role_of[app] == role]
    return sorted(set(own + extra[role]))


def questions():
    found = []

    def add(kind, ask, resources):
        found.append({"number": len(found) + 1, "kind": kind, "ask": ask, "resources": sorted(resources)})

    def users(role):
        mine = [app for app in apps if role_of[app] == role]
        return [f"lambda/function/{a}" for a in mine if a in functions] + [f"ecs/{t}/{a}" for a in mine if a in services for t in ("task-definition", "service")]

    pick = random.Random(11)
    shared = [r for r in roles if r.endswith("shared")]
    for role in pick.sample(shared, 2) + pick.sample([r for r in roles if r.endswith("import")], 3):
        add("role", f"What uses the IAM role {role}? Include ECS services that use it through their task definition.", users(role))
    for app in pick.sample([a for a in sg_users if a in lets_in.values()], 4):
        inside = [f"ec2/security-group/{a}-sg" for a, source in lets_in.items() if source == app]
        add("group", f"What uses the security group {app}-sg, and which other security groups let in traffic from it?", [f"ecs/service/{app}", *inside])
    for key in pick.sample(keys, 4):
        uses = [f"{kind}/{a}{end}" for kind, by, end in [("sqs/queue", queue_key, ""), ("dynamodb/table", table_key, ""), ("s3/bucket", bucket_key, "-files-cloudlore")] for a in apps if by[a] == key]
        add("key", f"Which resources are encrypted with the KMS key alias/{key}?", uses)
    for app in pick.sample(functions, 4):
        role = role_of[app]
        tables = {t for managed in attached[role] for t in readers[managed]}
        add("access", f"Which queues and tables do the IAM policies of the Lambda function {app}'s role allow it to use? Leave encryption keys out of it.",
            [f"sqs/queue/{q}" for q in allowed_queues(role)] + [f"dynamodb/table/{t}" for t in tables])
    for app in pick.sample(apps, 4):
        may = [r for r in roles if any(app in readers[m] for m in attached[r])]
        add("who", f"Which Lambda functions have a role whose IAM policies allow dynamodb:GetItem on the table {app}? Leave encryption keys out of it.", [f"lambda/function/{a}" for a in functions if role_of[a] in may])
    for app in pick.sample(sorted(set(calls.values())), 4):
        add("sender", f"Which Lambda functions have the address of the queue {app} in their settings, or are triggered by it?",
            {f"lambda/function/{a}" for a in functions if calls[a] == app or trigger[a] == app})
    for managed in pick.sample(sorted(set(sum(attached.values(), []))), 3):
        add("policy", f"Which Lambda functions and ECS services lose permissions if I delete the IAM policy {managed}?",
            [u for r in roles if managed in attached[r] for u in users(r) if "task-definition" not in u])
    add("unused", "Which security groups whose names end in -sg are attached to nothing, and are not named in a rule of another security group?",
        [f"ec2/security-group/{a}-sg" for a in apps if a not in services and a not in lets_in.values()] + ["ec2/security-group/unused-sg"])
    # old-sg and open-db-sg come from seed.sh.
    found[-1]["resources"] = sorted(set(found[-1]["resources"]) | {"ec2/security-group/old-sg"})
    add("dead", "Which queues have no dead-letter queue? Leave out queues that are a dead-letter queue themselves.",
        [f"sqs/queue/{a}" for a in apps if not has_dlq[a]] + ["sqs/queue/audit-log"])
    return found


# --- The second set. These roles use wildcards, an exception and a deny.
OPS = {
    "ops-relay": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": arn("sqs", "billing-*")},
        {"Effect": "Deny", "Action": "sqs:SendMessage", "Resource": arn("sqs", "billing-api")},
    ],
    "ops-sweep": [{"Effect": "Allow", "Action": "sqs:SendMessage", "NotResource": arn("sqs", "mail-*")}],
    "ops-watch": [{"Effect": "Allow", "Action": "sqs:GetQueueAttributes", "Resource": "*"}],
}


def ops_senders(queue):
    relay = queue.startswith("billing-") and queue != "billing-api"
    return ["ops-relay"] * relay + ["ops-sweep"] * (not queue.startswith("mail-"))


def create_more():
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "lambda.amazonaws.com"}}]})
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("app.py", "def handler(event, context):\n    return 'ok'\n")
    for name, statements in OPS.items():
        iam("CreateRole", RoleName=name, AssumeRolePolicyDocument=trust)
        iam("PutRolePolicy", RoleName=name, PolicyName="queues", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
        body = {"FunctionName": name, "Runtime": "python3.13", "Handler": "app.handler", "Role": f"arn:aws:iam::{ACCOUNT}:role/{name}",
                "Code": {"ZipFile": base64.b64encode(code.getvalue()).decode()}}
        send("lambda", "POST", "/2015-03-31/functions", "", {"content-type": "application/json"}, json.dumps(body).encode())


def more_questions():
    found = []

    def add(kind, ask, resources, about):
        found.append({"number": len(found) + 1, "kind": kind, "ask": ask, "resources": sorted(resources), "about": sorted(about)})

    def users(role, kinds):
        return [f"{kind}/{a}" for a in apps if role_of[a] == role for kind, those in kinds if a in those]

    functions_of, both = [("lambda/function", functions)], [("lambda/function", functions), ("ecs/service", services)]
    pick = random.Random(23)
    for app in ["billing-api", "mail-api", "billing-sync", *pick.sample([a for a in apps if a.split("-")[0] in ("search", "media", "reports")], 2)]:
        may = [r for r in roles if app in allowed_queues(r)]
        add("send", f"Which Lambda functions and ECS services may send messages to the queue {app}, going by the IAM policies of their roles? An ECS service gets its role from its task definition.",
            [u for r in may for u in users(r, both)] + [f"lambda/function/{n}" for n in ops_senders(app)],
            [f"sqs/queue/{app}", *(f"iam/role/{r}" for r in may), *(f"iam/role/{n}" for n in OPS), *(f"ecs/task-definition/{a}" for a in services)])
    for app in pick.sample([a for a in apps if sum(bool(by[a]) for by in (queue_key, table_key, bucket_key)) > 1], 3):
        add("keys", f"Which KMS keys encrypt the queue {app}, the table {app} and the bucket {app}-files-cloudlore?",
            {f"kms/key/{by[app]}" for by in (queue_key, table_key, bucket_key) if by[app]},
            [f"sqs/queue/{app}", f"dynamodb/table/{app}", f"s3/bucket/{app}-files-cloudlore"])
    for app in pick.sample([a for a in functions if role_of[a].endswith("shared")], 2):
        add("shared", f"Which other Lambda functions run with the same IAM role as the function {app}?",
            set(users(role_of[app], functions_of)) - {f"lambda/function/{app}"}, [f"lambda/function/{app}", f"iam/role/{role_of[app]}"])
    add("no-dead", "Which Lambda functions have the address of a queue in their environment variables that has no dead-letter queue?",
        # The worker comes from seed.sh, and has the address of audit-log.
        [f"lambda/function/{f}" for f in functions if not has_dlq[calls[f]]] + ["lambda/function/worker"], [f"sqs/queue/{a}" for a in apps])
    for area in pick.sample(AREAS, 2):
        add("cannot", f"Which Lambda functions with a name that starts with {area}- have the address of a queue in their environment variables that the IAM policies of their role do not let them send messages to?",
            [f"lambda/function/{f}" for f in functions if f.startswith(f"{area}-") and calls[f] not in allowed_queues(role_of[f])],
            [f"sqs/queue/{a}" for a in apps] + [f"iam/role/{r}" for r in roles])
    reached = [a for a in services if any(lets_in.get(b) == a and b in services for b in apps)]
    for app in pick.sample(reached, min(2, len(reached))):
        inside = [b for b, source in lets_in.items() if source == app]
        add("reach", f"Which ECS services have a security group that lets in traffic from the security group of the ECS service {app}?",
            [f"ecs/service/{b}" for b in inside if b in services], [f"ecs/service/{app}", f"ec2/security-group/{app}-sg", *(f"ec2/security-group/{b}-sg" for b in inside)])
    return found


if __name__ == "__main__":
    known = [f"{kind}/{a}" for a in apps for kind in ("sqs/queue", "dynamodb/table")]
    known += [f"s3/bucket/{a}-files-cloudlore" for a in apps] + [f"ec2/security-group/{a}-sg" for a in apps] + [f"sqs/queue/{a}-dead" for a in apps if has_dlq[a]]
    known += [f"lambda/function/{a}" for a in functions] + [f"ecs/{t}/{a}" for a in services for t in ("service", "task-definition")]
    known += [f"iam/role/{r}" for r in roles] + [f"iam/policy/{p}" for p in readers] + [f"kms/key/{k}" for k in keys]
    more = "--more" in sys.argv
    if more:
        known += [f"{kind}/{name}" for name in OPS for kind in ("lambda/function", "iam/role")]
    if "--only-questions" not in sys.argv:
        create_more() if more else create()
    asked = more_questions() if more else questions()
    json.dump({"known": sorted(known), "questions": asked}, open(sys.argv[1], "w"), indent=1)
    print(f"{len(known)} resources, {len(asked)} questions")
