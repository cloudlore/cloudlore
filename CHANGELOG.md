# Changes

## Unreleased

- Eight more services: EventBridge Scheduler, Application Auto Scaling, CloudWatch alarms and metric streams, EFS, Kinesis Data Streams, Data Firehose, WAF and Cognito.
- `used-by` and `unused` know them: what a web ACL protects, which tasks and functions use a file system, who reads from a stream, what an alarm watches and tells, and what people sign in to.
- An alarm and a scaling setting do not count as use of what they watch or scale.
- A DynamoDB table shows the Kinesis stream that gets its changes.
- `used-by` says so if it only finds alarms, scaling, own parts or a stack, and still says what else it cannot know.
- Settings that say `more than one has this name` were shown as if the other resource was gone.
- The activity stream of a database, logs of ElastiCache in Firehose, and IDs inside hidden text, such as in the start script of a server, now give links.
- If you use `policy/allow.json`, update the role. Without that, the new calls become gaps.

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
