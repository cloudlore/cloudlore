#!/usr/bin/env python3
"""Asks an agent the test questions with several setups and scores the answers.

Usage: scripts/with-emulator.sh python3 scripts/compare.py <copy> <results.jsonl> [--large questions.json] [--questions 1,2] [--times 1]
<copy> is the output folder of a sync against the emulator. Needs the `claude` command.
Finished runs in the results file are not repeated. Sends the test account's data to the model.

Every agent starts empty: no CLAUDE.md, memory, skills, plugins, hooks or MCP servers. It may run any command, but in
Claude Code's sandbox: no network, and it can only read its own folder. `check_clean` stops the test if a run had more. Claude Code still adds the date, the system and the email
address of the login, the same for every setup. Each run is saved next to the results, in <results>.runs/.
"""
import argparse, concurrent.futures, json, os, pathlib, re, shutil, sqlite3, subprocess, sys, tempfile, time, tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
READ = ["ls", "cat", "head", "tail", "grep", "find", "wc", "sort", "uniq", "jq", "cut", "tr", "sed", "awk", "readlink", "tree", "echo"]
TOOLS = ["Bash", "Glob", "Grep", "Read"]
SETUPS = [
    "1-files",
    "2-sqlite-without-links",
    # Closer to other tools, which do not hide anything. Only made when it is asked for by name.
    "2b-sqlite-nothing-hidden",
    "3-files-and-links",
    "4-aws-cli",
    # The commands and their skill. Also only made by name.
    "5-commands",
]
TASK = """You answer questions about an AWS account. {where} Use nothing else, and do not guess.
Answer in a few sentences. Then end with one line that lists every resource that belongs to the answer, and no others:
ANSWER: ["<service>/<type>/<name>", ...]
For example ["sqs/queue/orders", "ec2/security-group/web", "ecs/service/api"]. Services: dynamodb, ec2, ecs, elbv2, iam, kms, lambda, rds, s3, sqs.
Types: table, instance, volume, address, vpc, subnet, security-group, internet-gateway, network-interface, launch-template, cluster, service, task-definition, load-balancer, target-group, listener, role, user, group, policy, key, function, db-instance, subnet-group, bucket, queue. Use the Name tag if there is one, and for a key its alias without "alias/"."""
WHERE = {
    "1-files": "This folder holds a local copy of it. Start with AGENTS.md.",
    "2-sqlite-without-links": "This folder holds a local copy of it. Start with AGENTS.md.",
    "2b-sqlite-nothing-hidden": "This folder holds a local copy of it. Start with AGENTS.md.",
    "3-files-and-links": "This folder holds a local copy of it. Start with AGENTS.md.",
    "4-aws-cli": "Read it with the AWS CLI, which is logged in. The region is us-east-1. Only make read calls.",
    # An agent with the skill first loads it, which takes one step. Reading it here takes one too.
    "5-commands": "The `cloudlore` command answers questions about it. Start with SKILL.md.",
}


def section(text, title):
    """Cuts out one part of AGENTS.md."""
    return re.sub(rf"^## {title}\n.*?(?=^## |\Z)", "", text, flags=re.S | re.M)


def prepare(copy, folder):
    """One folder for each setup. Its path says nothing about the setup, and the others are not next to it."""
    folders = {name: pathlib.Path(tempfile.mkdtemp(dir=folder)) / "account" for name in SETUPS}
    for path in folders.values():
        path.mkdir()
    shutil.copytree(copy, folders["3-files-and-links"], symlinks=True, dirs_exist_ok=True)
    shutil.copytree(copy, folders["1-files"], symlinks=True, dirs_exist_ok=True)
    guide = (copy / "AGENTS.md").read_text()
    # Without a database, its columns and queries say nothing.
    guide = guide.replace(re.search(r"\*\*Ask the database first\.\*\*.*?\n\n", guide, flags=re.S)[0], "")
    files = re.sub(r"\n`access` follows.*?(?=^## )", "\n", section(guide, "Database"), flags=re.S | re.M).replace(
        "cloudlore.db                             the same resources and links, for SQL\n", ""
    )
    (folders["1-files"] / "cloudlore.db").unlink()
    (folders["1-files"] / "AGENTS.md").write_text(files)
    # What existing tools give: tables without the connections between them.
    plain = folders["2-sqlite-without-links"]
    shutil.copy(copy / "cloudlore.db", plain)
    (plain / "COVERAGE.md").write_text(re.sub(r"^## Links .*?(?=^## |\Z)", "", (copy / "COVERAGE.md").read_text(), flags=re.S | re.M))
    db = sqlite3.connect(plain / "cloudlore.db")
    db.executescript("DROP VIEW connections; DROP VIEW access; DROP VIEW unused; DROP TABLE not_used; DROP TABLE use_not_read; DROP TABLE policy_arns; DROP TABLE links; VACUUM;")
    db.close()
    guide = section(section(guide, "Files"), "Links")
    guide = re.sub(r"^- `(links|connections|access|unused|not_used|use_not_read|policy_arns)`:.*\n", "", guide, flags=re.M)
    # Keeps the example queries that do not use links.
    head, sql = guide.split("```sql\n")
    queries = [q for q in re.split(r"(?=^-- )", sql.split("```")[0], flags=re.M) if q and not re.search("links|connections|access|unused|use_not_read|policy_arns", q)]
    guide = head + "```sql\n" + "".join(queries) + "```\n"
    guide = re.sub(r"\]\(aws/[^)]*\)", "]", guide).replace(", `path`", "")
    (plain / "AGENTS.md").write_text(guide)
    open_copy = folders["2b-sqlite-nothing-hidden"]
    shutil.copytree(plain, open_copy, dirs_exist_ok=True)
    guide = re.sub(r"^- `\[hidden\]` is.*\n", "", guide, flags=re.M)
    (open_copy / "AGENTS.md").write_text(guide)
    show_variables(open_copy / "cloudlore.db")
    # The skill gets its own folder later, because every run has its own copy.
    commands = folders["5-commands"]
    shutil.copytree(copy, commands / "copy", symlinks=True)
    shutil.copy(ROOT / "target/release/cloudlore", commands / "cloudlore")
    for path in folders.values():
        path.parent.chmod(0o700)
        subprocess.run(["chmod", "-R", "a-w", path], check=True)
    return folders


def show_variables(database):
    """Puts the environment variables of the functions back, which is where our questions need them."""
    answer = subprocess.run(["aws", "lambda", "list-functions", "--output", "json"], check=True, capture_output=True, text=True)
    db = sqlite3.connect(database)
    for function in json.loads(answer.stdout)["Functions"]:
        variables = function.get("Environment", {}).get("Variables")
        if variables:
            db.execute(
                "UPDATE resources SET config = json_set(config, '$.ListFunctions.Environment.Variables', json(?)) WHERE arn = ?",
                (json.dumps(variables), function["FunctionArn"]),
            )
    db.commit()
    db.close()


def expected(large):
    """The answer key, or the questions that seed-large.py wrote. Both know every seeded resource."""
    if large:
        more = json.loads(large.read_text())
        small, _ = expected(None)
        return small | set(more["known"]), {q["number"]: q for q in more["questions"]}
    key = tomllib.loads((ROOT / "testdata/answers.toml").read_text())
    parts = [key, *(tomllib.loads(path.read_text()) for path in sorted((ROOT / "testdata/answers").glob("*.toml")))]
    known = {row["id"] for part in parts for row in part.get("resource", [])}
    return known, {q["number"]: q for q in key["question"]}


def ask(folder, setup, question, model, record):
    with tempfile.TemporaryDirectory(prefix="work-", dir=folder.parent) as work:
        try:
            return ask_in(folder, pathlib.Path(work), setup, question, model, record)
        finally:
            shutil.rmtree(long_outputs(folder), ignore_errors=True)


def long_outputs(folder):
    """Where Claude Code saves the long outputs of agents in this folder."""
    return pathlib.Path.home() / ".claude/projects" / re.sub(r"[^A-Za-z0-9]", "-", str(folder.resolve()))


def ask_in(folder, work, setup, question, model, record):
    """`work` is where Claude Code keeps the output of this agent's own commands."""
    prompt = question["ask"]
    uses_aws = setup == "4-aws-cli"
    # The AWS CLI needs the network and its login, so that setup may only run it and a few tools.
    allowed = [f"Bash({tool}:*)" for tool in READ + ["aws"]] if uses_aws else ["Bash"]
    allowed += ["Read", "Grep", "Glob"]
    command = [
        "claude", "-p", prompt, "--model", model, "--output-format", "stream-json", "--verbose",
        "--system-prompt", TASK.format(where=WHERE[setup]),
        "--tools", ",".join(TOOLS), "--allowedTools", *allowed, "--permission-mode", "dontAsk",
        "--safe-mode", "--restricted", "--disable-slash-commands", "--setting-sources", "", "--strict-mcp-config",
        "--settings", json.dumps(settings(folder, work, not uses_aws)),
        "--no-session-persistence",
    ]
    # Nothing from the shell that started this, such as the settings of another agent.
    env = {k: os.environ[k] for k in ("HOME", "PATH", "USER", "TMPDIR", "LANG") if k in os.environ}
    env["CLAUDE_CODE_TMPDIR"] = str(work)
    # Claude Code sends the temporary files of a command to a folder that all agents share. The sandbox
    # blocks it, so without this no command could use a heredoc or save a script. Claude Code sets TMPDIR
    # at the start of each command line, so the trap sets it again.
    own = work.resolve() / "tmp"
    own.mkdir()
    (work / ".zshenv").write_text(f"export TMPPREFIX={own}/zsh PATH=\"{folder.resolve()}:$PATH\"\ntrap 'export TMPDIR={own}' DEBUG\n")
    env["ZDOTDIR"] = str(work.resolve())
    if uses_aws:
        env |= {k: v for k, v in os.environ.items() if k.startswith("AWS_")}
    start = time.time()
    for attempt in (1, 2):
        try:
            done = subprocess.run(command, cwd=folder, env=env, capture_output=True, text=True, timeout=240, stdin=subprocess.DEVNULL)
            break
        except subprocess.TimeoutExpired:
            if attempt == 2:
                raise
    record.write_text(done.stdout)
    messages = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    if not messages or messages[-1]["type"] != "result":
        raise RuntimeError(f"claude failed: {done.stdout[-300:]} {done.stderr[-300:]}")
    if messages[-1].get("is_error"):
        # Such as a usage limit. It says nothing about the setup, so it is not a wrong answer.
        raise RuntimeError(f"claude failed: {messages[-1].get('result')}")
    check_clean(messages, not uses_aws, record)
    return messages, time.time() - start


def settings(folder, work, sandbox):
    return {
        "attribution": {"commit": "", "pr": ""},
        "includeGitInstructions": False,
        "sandbox": {
            "enabled": sandbox, "failIfUnavailable": True, "autoAllowBashIfSandboxed": True, "allowUnsandboxedCommands": False,
            "network": {"allowedDomains": []},
            "filesystem": {
                "denyRead": ["/Users", "/home", "/private/tmp", "/private/var/folders", "/Volumes"],
                "allowRead": [str(folder.resolve()), str(work.resolve()), str(long_outputs(folder))],
                "allowWrite": [str(work.resolve())],
            },
        },
    }


def check_clean(messages, sandbox, record):
    """Stops the test if the agent had more than the task. The sandbox keeps it inside its folder."""
    start = next(m for m in messages if m["type"] == "system" and m.get("subtype") == "init")
    extra = {k: start[k] for k in ("mcp_servers", "skills", "slash_commands") if start[k]}
    if extra or set(start["tools"]) != set(TOOLS) or any("hook" in m.get("subtype", "") for m in messages):
        raise SystemExit(f"{record}: the agent did not start empty: {extra} {start['tools']}")
    if start["sandbox_enabled"] != sandbox:
        raise SystemExit(f"{record}: wrong sandbox: {start['sandbox_enabled']}")


def parts(messages, sender, kind):
    return [p for m in messages if m["type"] == sender and isinstance(m["message"]["content"], list) for p in m["message"]["content"] if p["type"] == kind]


def score(text, question, known, real):
    """Resources that AWS made by itself do not count. `real` has everything in the account, so that invented ones do."""
    lines = re.findall(r"ANSWER:[\s*`]*(?:json\s*)?(\[.*?\])", text, flags=re.S | re.I)
    try:
        given = set(json.loads(lines[-1]))
    except (IndexError, json.JSONDecodeError, TypeError):
        return {"score": 0, "missing": ["no list"], "extra": []}
    wanted = set(question["resources"])
    missing, extra = sorted(wanted - given), sorted(e for e in given - wanted if e in known or e not in real)
    # The resource that the question is about may be listed too.
    if "about" in question:
        extra = [e for e in extra if e not in question["about"]]
    else:
        asked = set(re.findall(r"[A-Za-z0-9][A-Za-z0-9_.-]*[A-Za-z0-9]", question["ask"]))
        extra = [e for e in extra if e.split("/")[-1] not in asked]
    right = 2 if not missing and not extra else 1 if wanted & given else 0
    return {"score": right, "missing": missing, "extra": extra}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("copy", type=pathlib.Path)
    parser.add_argument("results", type=pathlib.Path)
    parser.add_argument("--questions", default="1,2,5,6,7")
    parser.add_argument("--large", type=pathlib.Path, help="the questions file of seed-large.sh")
    parser.add_argument("--setups", default=",".join(name for name in SETUPS if name[:2] != "2b" and name[0] != "5"))
    parser.add_argument("--times", type=int, default=1)
    parser.add_argument("--model", default="claude-sonnet-5-6")
    options = parser.parse_args()
    assert os.environ.get("AWS_ENDPOINT_URL", "").startswith("http://127.0.0.1:"), "run this through with-emulator.sh"
    known, questions = expected(options.large)
    db = sqlite3.connect(f"file:{options.copy / 'cloudlore.db'}?mode=ro", uri=True)
    real = known | {row[0] for row in db.execute("SELECT service || '/' || type || '/' || name FROM resources")}
    db.close()
    done = set()
    if options.results.exists():
        for line in options.results.read_text().splitlines():
            row = json.loads(line)
            done.add((row["setup"], row["question"], row["time"]))
    runs = [
        (setup, int(number), time_)
        for time_ in range(options.times)
        for number in options.questions.split(",")
        for setup in options.setups.split(",")
    ]
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        folders = prepare(options.copy, folder)
        records = options.results.with_name(options.results.name + ".runs")
        records.mkdir(exist_ok=True)

        def one(run):
            setup, number, time_ = run
            record = records / f"{setup}-{number}-{time_}.jsonl"
            # Every run gets its own copy, so that no run can see traces of another one.
            own = pathlib.Path(tempfile.mkdtemp(dir=folder)) / "account"
            subprocess.run(["cp", "-Rc" if sys.platform == "darwin" else "-R", folders[setup], own], check=True)
            if setup == "5-commands":
                skill = subprocess.run([own / "cloudlore", "skill", "--from", own / "copy"], check=True, capture_output=True, text=True)
                own.chmod(0o700)
                (own / "SKILL.md").write_text(skill.stdout)
            messages, seconds = ask(own, setup, questions[number], options.model, record)
            answer = messages[-1]
            first = next(m for m in messages if m["type"] == "assistant")["message"]["usage"]
            refused = sum(bool(p.get("is_error")) for p in parts(messages, "user", "tool_result"))
            usage = answer.get("usage", {})
            tokens = {k: usage.get(k, 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")}
            return {
                "setup": setup, "question": number, "time": run[2], **score(answer.get("result") or "", questions[number], known, real),
                "read_tokens": sum(tokens.values()) - tokens["output_tokens"], "output_tokens": tokens["output_tokens"],
                "new_tokens": tokens["input_tokens"] + tokens["cache_creation_input_tokens"] + tokens["output_tokens"],
                "cost": answer.get("total_cost_usd"), "steps": answer.get("num_turns"), "seconds": round(seconds, 1),
                "start_tokens": sum(first.get(k, 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")),
                "refused": refused, "error": answer.get("is_error"), "answer": answer.get("result"),
            }

        try:
            run_all(one, [run for run in runs if run not in done], options.results)
        finally:
            subprocess.run(["chmod", "-R", "u+w", folder], check=True)


def run_all(one, runs, results):
    with concurrent.futures.ThreadPoolExecutor(4) as pool, open(results, "a") as out:
        failed = None
        works = [pool.submit(one, run) for run in runs]
        for work in concurrent.futures.as_completed(works):
            try:
                row = work.result()
            except concurrent.futures.CancelledError:
                continue
            except (Exception, SystemExit) as error:
                # Those that already run are paid for, so their answers are kept.
                failed = failed or error
                for waiting in works:
                    waiting.cancel()
                continue
            out.write(json.dumps(row) + "\n")
            out.flush()
            print(row["setup"], row["question"], "score", row["score"], "tokens", row["read_tokens"] + row["output_tokens"], "steps", row["steps"], "missing", row["missing"], "extra", row["extra"], flush=True)
    if failed:
        raise SystemExit(f"stopped: {failed}")


if __name__ == "__main__":
    main()
