# Security

## Report a problem

Use "Report a vulnerability" on the [Security page](https://github.com/cloudlore/cloudlore/security/advisories/new) of this repository. Only the maintainer sees it. Please do not open a public issue, and do not send real account data. Resource names and settings that you made up are enough.

You get an answer within 7 days. Only the newest version gets fixes.

## What counts

- cloudlore sends a call to AWS that is not on its list, or that changes something
- A secret is in the copy, in the output or in an error message
- A login or a request goes anywhere but to AWS or to this machine
- A name, tag or setting in AWS can write outside of the output folder, change the terminal, or look like cloudlore's own text to an agent
- A question to the copy changes it, or reads another file
- A sync deletes or changes a file that you made

A password in a plain sentence, such as the description "the password is hunter2", is hidden if it stands next to a word such as "password" and does not look like a word or a name. "The password is sunshine" stays visible, and that is a known limit. Behind "token" or "secret", the name of one is more likely, so there the value has to look like a program made it. On a line that only has a name such as `password:` and a value, all of the value is hidden, also with spaces, quotes and commas in it. A password that has one more name and a value in it, as in `x;port=80`, is cut there, and that is a known limit. If cloudlore misses a common format, that is a bug worth reporting.

cloudlore does not look for secrets in the name, ID or ARN of a resource. A resource named `password=example` keeps that name in the copy, because links and lookups need the real one. That is a known limit too.

## What we guarantee

No tool can promise zero risk. We promise specific things that can be tested, and we are open about the risks that remain.

Every release must pass a test for each of these. If one fails, we do not ship.

| Guarantee | How we enforce it | How we test it |
|---|---|---|
| It only sends reviewed read calls | The allowlist is built into the binary and checked at the one place that sends requests. Strict mode adds a read-only role. | Run it with credentials that can write, and confirm it never sends a call that is not on the list |
| It never makes a call whose purpose is to return a secret, a login or stored data | Such calls are blocked in the code. Strict mode also denies them in the policy we provide. Some calls for settings have a secret among the other fields, and AWS offers no way to leave it out. Examples are the environment variables of a function, the secret of an app in Cognito (`DescribeUserPoolClient`, `DescribeIdentityProvider`, `DescribeIdentityPool`) and the token of a Firehose destination (`DescribeDeliveryStream`). Those fields are removed in memory, see the next row. `check-plan.sh` fails if that policy allows a call that cloudlore does not use and that returns a field AWS marks as sensitive. | Confirm that no such call is ever sent |
| Known secret locations are never written to disk | Values are removed in memory, before anything is saved | Plant fake secrets in every known location, then search the whole output for them |
| It only talks to AWS | No telemetry, no automatic updates, no other servers. Logging in uses AWS's own `aws-config` crate, which may contact AWS's login services by itself. Those login calls are not on our allowlist. A profile or variable that sets another address is refused before anything is sent. So is one that takes the login from an address that is neither on this machine nor the fixed one of EC2 or a container. If the user has set a proxy, requests go through it, still encrypted. The login from a metadata service is not encrypted, so it never goes through a proxy. | Record all network traffic during a sync |
| It never saves AWS credentials | It uses the user's existing AWS login and keeps credentials in memory only. If the login ends during a sync, cloudlore asks the same source for new keys. It only goes on if `sts:GetCallerIdentity` says that they are of the same account and the same role or user. AWS's `aws-config` crate can renew the login of `aws sso login` or `aws login`, and then updates the file where the AWS CLI keeps it, in `~/.aws` or in the folder that `AWS_LOGIN_CACHE_DIRECTORY` names. cloudlore itself writes nothing there. | Search output, logs and error messages for test credentials |
| AWS data cannot write outside the output folder | Resource names are treated as hostile and cleaned before they become file names | Automated tests with malicious names, such as `../../.ssh/config` |

## What cloudlore protects against, and what not

It expects that people who can name or tag things in your account may be hostile, and that the agent reading the copy can be tricked. It does not protect the copy from other programs that run as you, and it does not protect `~/.aws` from an agent with a shell. Give an agent that you do not trust only the copy, in a sandbox without a login.

## Risks that remain

| Risk | Why it remains | What the user should do |
|---|---|---|
| **A serious bug, used with a powerful profile** | Without strict mode, only our code stands between an admin profile and a wrong call | Use strict mode for production and company accounts |
| **A stolen snapshot** | Even without secrets, it is a detailed map of the infrastructure | Use disk encryption, and encrypt and restrict shared copies |
| **Hidden instructions to the agent** | Anyone who can set a tag or description in the account can write text that the agent will read | Run the agent in a sandbox without credentials and with limited network access. `AGENTS.md` says to treat all content as data, but that alone is not protection. |
| **An agent that finds other credentials** | An agent with a shell on a laptop may be able to read `~/.aws` | Give the sandbox only the snapshot, as read-only |
| **Data sent to the AI provider** | The agent sends what it reads to its model | Choose an approved provider, or a model that runs locally |
| **A secret in an unexpected place** | Someone may have put a password in a resource name or free text, and scanning does not catch everything | Treat every snapshot as confidential |

## Rules for the design

- **Fail closed.** The tool refuses to run if the allowlist or the list of sensitive fields is empty or cannot be read, even though both are built into the binary. A service with no field that is secret by design may have an empty list, but only with a written note saying who checked it.
- **Check at the last moment.** The allowlist is checked where a request is sent, so no other code path can skip it.
- **New calls are off by default.** When AWS adds an API call, it is not used until someone has reviewed it.
- **Hide by default.** Environment variable values and EC2 user data are always removed, not only the ones that look like secrets. Free text such as tags and descriptions is also scanned for secrets.
- **Look inside texts too.** A text that is itself JSON is read as JSON, and its fields are hidden by name. JSON and YAML inside a longer text, and base64 in it, are looked into as well. What gzip made in base64 is hidden as a whole. The secret next to the ID of an AWS key is hidden too, although it has no name. Other texts are checked against patterns, such as tokens, passwords in addresses and password options of commands. The commands include clients of MySQL, SQL Server, Oracle, MongoDB, Cassandra, Redis, RabbitMQ, MQTT, Neo4j, SMB and LDAP, and openssl, zip, htpasswd and vault, also if the command is a list with one text per argument. In such a list one item is one argument, so everything behind `--password=` is hidden. The names of secrets are also known in German, Spanish, French, Portuguese, Dutch, Polish, Russian, Hebrew, Arabic, Vietnamese and Indonesian, and hashes of passwords are hidden too. What stands in the field of an image is read as an image, so a version of an image called `token` stays readable. So does the path of a key file, if it ends like one, or if the name is about files or TLS. Names such as `sort_key` or `s3Key` are not secret. `S3_KEY` and `HASH_KEY` in capitals are. Short sentences such as "the password is X" are recognized, if X looks like a password and not like a word. Other sentences are not, and that is a known limit.
- **Use AWS's own sensitive markers, but do not rely on them alone.** Fields that AWS's models mark as sensitive are removed, apart from a short reviewed list of exceptions. One example is the KMS key ID on S3 buckets, which is marked sensitive but is needed to show what a key encrypts. Some services, such as DynamoDB and SQS, mark nothing at all, so we also keep our own list.
- **Links without values.** If a hidden value refers to another resource, such as a queue address in an environment variable, we save the link but not the value. If the resource was not collected, we save only the start of the reference that names it, because the rest could be the secret.
- **Addresses of web services keep only their host.** API Gateway can call any address, and a key can be in its path. An address that only sends data somewhere, such as an SNS subscription, is hidden completely.
- **Strict mode checks the profile.** Without it, cloudlore accepts any profile and only sends reviewed read calls. With it, cloudlore stops if the profile can do more than that, or if it cannot tell, and names the action that is too much. It reads the policies of the login's own role, user and groups, and looks for roles that trust the login by name. It cannot see everything: a bucket, key, queue or secret can also give the login rights in its own policy.
- **Logins that do not work yet.** Roles that ask for an MFA code, and the FIPS and dual-stack addresses. cloudlore says so and stops.
- **Private files.** Only the current user can read the output folder. It is kept out of git by default, and each sync deletes the copy before it.
- **Change log data is not stored.** Quick refresh, which is not built yet, uses CloudTrail only to learn which resources changed.
- **Protected releases.** Few dependencies, automatic vulnerability checks, signed builds and a published list of components.
- **Outside review.** An independent security review before version 1.0, and a private way to report vulnerabilities from the first public release.

## Check a download

Each release has `SHA256SUMS`, and GitHub signs a statement about which commit and workflow built each file:

```bash
gh attestation verify cloudlore-0.2.0-aarch64-apple-darwin.tar.gz --repo cloudlore/cloudlore \
  --signer-workflow cloudlore/cloudlore/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
```

That proves where the file comes from, not that the code is good. `THIRD-PARTY.txt` in each download lists every library in it.
