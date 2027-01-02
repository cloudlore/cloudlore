# How to help

Bug reports help most. Run `cloudlore coverage` and `cloudlore sync --verbose`, and **take out account numbers, names and addresses before you paste anything**.

Before a larger change, open an issue first. A few rules are fixed:

- cloudlore only reads. A new call needs a review by the maintainer, who alone sets `approved = true` in `rules/allowlist/`.
- A new service is TOML in `rules/`, not Rust code. [rules/README.md](rules/README.md) says what each folder holds.
- The [rules for the design](SECURITY.md#rules-for-the-design) are fixed. No check gets weaker to make a test pass.
- No code from similar tools, not even as a model.
- Tests never use a real AWS account.

```bash
./scripts/check.sh            # format, lints and tests
./scripts/fetch-models.sh     # once: download AWS's API models, without an account
./scripts/check-plan.sh       # is every read call used, or skipped with a reason?
./scripts/dev-up.sh           # start AWS's emulator in Docker, with a test account
./scripts/check-emulator.sh   # compare a copy of it with the answers written by hand
./scripts/dev-down.sh
```

GitHub also runs `check-supply.sh`, `check-speed.sh`, `check-plan-mistakes.py` and `check-plant-secrets.py`. A release waits for all of them.

To release, merge a new version in `Cargo.toml` with its part of `CHANGELOG.md` and the commands in `README.md` and `SECURITY.md` into `main`. GitHub then builds it and makes a draft. Publishing the draft makes the tag.

## How it works

```
AWS --(reviewed read calls)--> sync --> find links --> hide secrets --> files + SQLite --> agent
```

| Part | What it does |
|---|---|
| `crates/cloudlore-plan` | Reads AWS's API models, proposes which calls to make in which order, and checks the rules. Only for development. |
| `crates/cloudlore-aws` | The login, and the one place that sends requests and checks the list of calls |
| `crates/cloudlore-core` | Links, hiding, the files, the database and the answers. It knows nothing about the network. |
| `crates/cloudlore-cli` | The commands |
| `rules/` | What to call, link and hide for each service |

The tests run against a stand-in for AWS on this machine, and against AWS's own emulator. [testdata/README.md](testdata/README.md) says where the emulator differs from AWS.
