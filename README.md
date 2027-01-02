# cloudlore

A local, read-only copy of your AWS account that AI agents can ask questions.

`cloudlore sync` reads the configuration of your account once and writes it to files and a SQLite database on your machine. Your agent then answers "what uses this database?" or "is this role still needed?" from that copy. It needs no AWS login for that and sends no calls to AWS.

- **It only reads.** The binary has a fixed list of read calls. It cannot send any other, whatever your profile may do. Only the login itself, such as taking on a role, is left to AWS's own library.
- **Secrets stay out.** Environment variable values, user data, and what cloudlore recognizes as a password or key are removed before a file is written. Secrets Manager and Parameter Store give their names, never their values.
- **It talks to AWS only.** There is no telemetry, no update check and no account to make.
- **It says what it does not know.** Every call that failed or was left out is in `COVERAGE.md`, and each answer ends with how old the copy is and what is missing.

```console
$ cloudlore used-by orders-db
## rds/db-instance/orders-db
Used by:
- mentions in DescribeTaskDefinition.taskDefinition.containerDefinitions.environment.value: ecs/task-definition/web
Used by, through those:
- runs ecs/task-definition/web: ecs/service/web
- routes_to ecs/service/web: elbv2/target-group/web
...
Its security groups let these connect (only who may, not who does):
- tcp 5432 from ec2/security-group/web-sg: ec2/instance/bastion, ecs/service/cron, ecs/service/web
...
Copied from AWS account 111122223333 at 2026-12-28T23:17:04Z (0 hours ago). Every planned call worked for 36 services in us-east-1 and global.
```

## Install

macOS 13 or newer, and Linux, on ARM and Intel:

```bash
curl -fsSL https://github.com/cloudlore/cloudlore/releases/latest/download/install.sh | sh
```

It checks the checksum and puts one file into `~/.local/bin`. [Read the script first](https://github.com/cloudlore/cloudlore/blob/main/install.sh) if you like. With Rust, you can build it yourself:

```bash
cargo install --locked --git https://github.com/cloudlore/cloudlore --tag v0.2.0 cloudlore-cli
```

To check that GitHub built a file from this code:

```bash
gh attestation verify cloudlore-0.2.0-aarch64-apple-darwin.tar.gz --repo cloudlore/cloudlore \
  --signer-workflow cloudlore/cloudlore/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
```

**To update,** run the same install command again. cloudlore never looks for updates by itself. To hear about new versions, choose "Watch", "Custom", "Releases" on GitHub.

**If macOS blocks it.** The programs are not signed with an Apple certificate. The install command above is not affected. If you download a file with a browser instead, macOS says that it cannot check the program. Check the file as above, unpack it, and then take off the mark that the browser left:

```bash
xattr -d com.apple.quarantine cloudlore-0.2.0-aarch64-apple-darwin/cloudlore
```

## Start

```bash
cloudlore sync                              # asks which profile and regions, then copies
cloudlore skill --into ~/.claude/skills     # teach your agent the commands
```

Open your agent in the folder that holds the copy, not inside it. Then ask something like "which roles does nothing use?" or "what breaks if I delete the queue orders?". It works with any agent that can run commands or read files. `AGENTS.md` in the copy explains the rest to it.

The copy is in the folder `cloudlore`. Only you can read it, and git ignores it. The exception on macOS is a folder whose access rules (ACLs) pass rights on to everything in it, as some shared folders have. Do not put a copy there. It has no known secrets, but it is still a map of your infrastructure, so treat it like one.

**Your own files.** A sync replaces the whole folder of the copy. If it has files that you added or changed, the sync stops and names them, and deletes nothing. Only `cloudlore.db` is replaced without a look inside, so make no tables of your own in it. Keep notes and agent settings next to the copy, not inside.

## Commands

| Command | What it does |
|---|---|
| `cloudlore sync` | Copy the account, or refresh the copy. Later syncs read the same regions, and `--choose` asks for the profile and the regions again. A sync that fails leaves the old copy as it was. So does one whose login lost many permissions since. If it lost a few, the new copy names them. |
| `cloudlore show NAME` | Settings, links, and what its policies allow |
| `cloudlore used-by NAME` | What uses it, also through others, and whose policies allow access |
| `cloudlore find [TEXT]` | Search by name, type, tag or setting |
| `cloudlore unused [TYPE]` | What nothing in the copy uses |
| `cloudlore diff` | What changed since the copy before |
| `cloudlore coverage` | What is missing, and why |
| `cloudlore sql "QUERY"` | One query on the copy, which can only read |

Only `sync` contacts AWS. `cloudlore sync --dry-run` prints every call it would make after the login, and sends nothing. `cloudlore completions zsh` prints completions for your shell.

## What it copies

ACM, API Gateway, Application Auto Scaling, Auto Scaling, CloudFormation, CloudFront, CloudWatch alarms and metric streams (not the metrics), CloudWatch Logs (groups, not their contents), Cognito (pools and apps, not the people in them), Data Firehose, DynamoDB (tables, not items), EC2 and VPC, ECR, ECS, EFS (not the files), EKS, ElastiCache, ELB, EventBridge with its Scheduler, IAM, Kinesis Data Streams (not the records), KMS, Lambda, RDS, Route 53, S3 (buckets, not objects), Secrets Manager (names only), SNS, SQS, Step Functions, Parameter Store (names only) and WAF.

If you use a service that is not here, the copy says so when AWS lists something of it that has tags. So nobody takes "not read" for "not there". The limits that an AWS organization sets for its accounts are not read.

It does not work yet with AWS China, GovCloud, FIPS addresses, several accounts in one copy, or Windows outside of WSL.

## Permissions

Any profile works, also an administrator. cloudlore takes your login from the same places as the AWS CLI: `--profile`, then `AWS_PROFILE`, then `AWS_DEFAULT_PROFILE`. If none of these names a profile and you have several, `sync` shows a list to pick from. In a script, where nobody can answer, it stops and lists them. If the CLI and AWS's library for Rust would pick different logins, it stops and names both. It prints the account and the login before it copies, and never writes AWS keys to the copy.

If you want AWS to enforce the limit too, make a role with [policy/allow.json](https://github.com/cloudlore/cloudlore/blob/main/policy/allow.json) and [policy/deny.json](https://github.com/cloudlore/cloudlore/blob/main/policy/deny.json), and use `--strict`. cloudlore then refuses a profile whose own policies allow more, and prints both policies. It cannot see rights that a bucket, key, queue or secret gives the login in its own policy. Without `--strict`, AWS's `ReadOnlyAccess` works too, but it can also read your data.

Calls that need permission you do not have become gaps in the copy. The sync goes on.

## What it costs and who notices

cloudlore costs nothing, but AWS bills some of the calls. KMS, S3, Secrets Manager, SNS and SQS charge per request, a small part of a cent for each key, bucket, secret, topic and queue. CloudWatch does the same after the first million requests of a month. Other services give their read calls for free. AWS's price list has the last word. The reads show up in CloudTrail. If you use GuardDuty, a login that suddenly reads settings of every service can give an alert, so tell whoever watches them.

## Speed

An account with a few hundred resources takes less than a minute. For Lambda, CloudWatch, CloudWatch Logs, SNS, Route 53, EventBridge Scheduler, Kinesis, Firehose, WAF, Cognito and API Gateway, cloudlore uses at most half of the request limits that AWS publishes, because your own systems share them. For the others it slows down as soon as AWS asks for it. The limit of Logs makes accounts with many log groups slow: AWS allows 5 questions a second about their subscriptions, so 700 log groups take about 5 minutes. WAF allows one question a second about what a web ACL protects, and there are eight kinds of things to ask about, so each web ACL of a region takes about 16 seconds.

## If something goes wrong

**"you are not logged in to AWS".** cloudlore uses the login you already have and never logs in for you. Log in the way you always do, then run it again. A profile that asks for an MFA code does not work yet. Use one that is already logged in.

**Behind a proxy.** cloudlore uses `HTTPS_PROXY` and `NO_PROXY`, for the login too. Addresses on this machine never go through a proxy. On an EC2 server or in a container, the login comes from the machine itself and never goes through a proxy. If the proxy opens TLS traffic, your system must trust its certificate, or `AWS_CA_BUNDLE` must name the file with it. SOCKS proxies do not work. On macOS, cloudlore uses the HTTPS proxy from the system settings if no variable names one. It does not read the exceptions there, so name them in `NO_PROXY`. Automatic proxy configuration does not work.

**Something is missing.** `cloudlore coverage` says why. `cloudlore sync --verbose` shows each request with its time and error code, but no answers.

**To remove everything.** Delete the folder `cloudlore`, and `.cloudlore.new`, `.cloudlore.old` and `.cloudlore.lock` next to it. Those are only there if a sync was stopped, and `.cloudlore.old` can be a whole copy. Then delete `~/.local/bin/cloudlore`, and `cloudlore` in the skills folder of your agent if you saved the skill there. Nothing else is written, except that AWS's own library can renew the login that `aws sso login` or `aws login` keeps in `~/.aws`, or in the folder that `AWS_LOGIN_CACHE_DIRECTORY` names.

## More

- [What it promises, the known risks, and how to report a security problem](https://github.com/cloudlore/cloudlore/blob/main/SECURITY.md)
- [Changes](https://github.com/cloudlore/cloudlore/blob/main/CHANGELOG.md)
- [How it works, and how to help](https://github.com/cloudlore/cloudlore/blob/main/CONTRIBUTING.md)

Apache 2.0. Not made or supported by Amazon.
