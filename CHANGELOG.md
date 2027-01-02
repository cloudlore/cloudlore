# Changes

## Unreleased

- To check a download of a version after 0.2.0, `gh attestation verify` needs `--source-ref refs/heads/main` in place of the tag.

## 0.2.0 (2027-01-02)

- Eight more services: EventBridge Scheduler, Application Auto Scaling, CloudWatch alarms and metric streams, EFS, Kinesis Data Streams, Data Firehose, WAF and Cognito.
- `used-by` and `unused` know them: what a web ACL protects, which tasks and functions use a file system, who reads from a stream, what an alarm watches and tells, and what people sign in to.
- An alarm and a scaling setting do not count as use of what they watch or scale.
- A DynamoDB table shows the Kinesis stream that gets its changes.
- `used-by` says so if it only finds alarms, scaling, own parts or a stack, and still says what else it cannot know.
- Settings that say `more than one has this name` were shown as if the other resource was gone.
- The activity stream of a database, logs of ElastiCache in Firehose, and IDs inside hidden text, such as in the start script of a server, now give links.
- If you use `policy/allow.json`, update the role. Without that, the new calls become gaps.

Security:

- A name, tag or ID from AWS could look like a sentence of cloudlore, for example in the notes of `diff`. All of them are marked as data now.
- An address that other programs read as another machine, such as `http://0177.0.0.1`, is refused.
- `--strict` refuses a profile if AWS's answer leaves out a list of its policies.
- Passwords with quotes, commas, `&` or spaces in them are hidden as a whole, also in addresses such as `postgres://ann:x'y@host`.
- A secret in JSON, in a tag or in an argument of a command is hidden if the same name counts in a plain text, such as `jwt`, `Authorization` or `routing_key`.
- A secret is no longer missed if one more name stands in front of it, as in `# db password` above `"password": "x"`.
- More is recognized: `secret key X`, `pswd`, rows of Markdown tables, secrets of Kubernetes in YAML and JSON, commands of PowerShell in base64, what gzip made on a Mac, SNMP programs, and more kinds of tokens.
- Settings such as `auth: cognito`, `token: none` and `TOKEN_ISSUER=https://...` stay readable, and so do ARNs that end in names such as `auth-tokens`.
- An identity pool of Cognito shows the names of its login providers again.
- Texts with signs that are not English are searched as fast as others. Before, it took about 75 times as long.

Answers:

- `unused` no longer lists functions that read from a queue, a stream or Kafka or have a URL, parts of an EKS cluster, and the default event bus. Things that run, and stacks, have lists of their own. `used-by`, `show` and the view `unused` say the same.
- `used-by` shows policies for what is inside an API or a custom domain, and counts `application-autoscaling` actions for scaling policies and scheduled actions.
- A policy that lets everyone in the account use something counts as possible use.
- Log groups that AWS names itself belong to their database, cluster, API stage or SNS topic.
- New links: pull-through cache rules and their images, ECS Exec, the providers of a Cognito app, CloudFront to a function URL, the secret of an EventBridge connection, and 14 more kinds of metrics for alarms.
- A name with a space or bracket no longer leads to another resource.
- Alarms with their actions off, Firehose settings that are off and EFS replicas no longer look active.
- `used-by`, `show` and `find` take addresses, such as the URL of a queue, `s3://bucket/key` or the host name of a database.
- `sql` says if tags could not be read, and takes a query that starts with a comment.

`diff`:

- It no longer says that a task definition is gone when one call had failed, or that every DynamoDB table changed after an update of cloudlore.
- One changed tag of a Cognito pool or an EKS cluster is one change.
- After an update that hides secrets differently, it leaves out values with something hidden, and names them. They could have shown the rest of an old secret.

Sync:

- If the AWS login ends during a sync, cloudlore asks its source for new keys and goes on. It stops if they are of another account, role or user.
- A login that gets no answer ends after about a minute. The message for a login that fails tells an ended login from a missing network, a busy AWS, a wrong clock or a wrong setting.
- `retry_mode = legacy` in the AWS config no longer crashes cloudlore.
- If some regions cannot be reached, `sync` reads the others and names the missing ones.
- `sync` no longer crashes if the program that reads its output stops early, as in `cloudlore sync | head -1`. It finishes the copy.
- Kinesis and other services that say in their own words that they are busy are asked again.
- Two different things with the same ID are a gap. Before, one was left out in silence.
- An error or a web page that comes instead of settings is a gap, and so is an answer above 64 MB or two minutes.
- A sync deleted links that you had put into the copy. It now stops and names them.
- Small and empty regions are read about three times as fast, and copies with many equal names are written much faster.
- A wrong `--region` or `--only` ends with exit code 2, as `--help` says.

The program is about 40% smaller, and the installer gives up when the server stops answering.

## 0.1.0 (2026-12-31)

The first release.

- `sync` copies the configuration of 25 AWS services, in one or more regions, to files and a SQLite database.
- `show`, `used-by`, `find`, `unused`, `diff`, `coverage` and `sql` answer questions from the copy, without a login.
- `unused` and `used-by` also say what cloudlore did not look at, such as older versions of a launch template. So "nothing uses it" never stands alone if nobody can know.
- `used-by` names what applies to a resource from outside, such as the block on public access of a bucket and the policies for the cluster of a database or the event bus of a rule. Answers about a role say when it was last used.
- A sync never deletes files that you put into the copy, and keeps the old copy if a list or many settings can no longer be read.
- `skill` teaches these commands to an AI agent.
- `--strict` refuses a profile whose own policies allow more than reading.
- Programs for macOS 13 or newer and for Linux, on ARM and Intel.
