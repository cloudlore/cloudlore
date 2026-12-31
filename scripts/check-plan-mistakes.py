#!/usr/bin/env python3
"""Checks the checker: plants known mistakes in copies of the plan files, one at a time, and fails
if `cloudlore-plan check` does not refuse each of them with the expected message.

Needs the models: run scripts/fetch-models.sh first. The real rule files are only read.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "release" / "cloudlore-plan"

MISTAKES = tomllib.loads((ROOT / "testdata" / "plan-mistakes.toml").read_text())["mistake"]


def check(rules):
    command = [BINARY, "check", "--models", ROOT / ".dev" / "models", "--rules", rules]
    result = subprocess.run(command, capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def plant(mistake):
    """Returns what went wrong, or nothing if the checker refused the mistake."""
    with tempfile.TemporaryDirectory() as folder:
        rules = Path(folder) / "rules"
        shutil.copytree(ROOT / "rules", rules)
        plan = rules / mistake["file"]
        text = plan.read_text()
        if mistake["old"] not in text:
            return "the plan has changed, so this mistake cannot be planted. Update testdata/plan-mistakes.toml"
        plan.write_text(text.replace(mistake["old"], mistake["new"]))
        code, output = check(rules)
    lines = [line for line in output.splitlines() if not line.startswith("warning")]
    if code == 0:
        return "not refused"
    if not any(mistake["expected"] in line for line in lines):
        return "refused, but not with the expected message:\n    " + "\n    ".join(lines[:5])
    return None


def main():
    build = ["cargo", "build", "--quiet", "--release", "--locked", "-p", "cloudlore-plan"]
    subprocess.run(build, cwd=ROOT, check=True)
    code, output = check(ROOT / "rules")
    if code != 0:
        sys.exit(f"The real rule files have problems, so nothing can be planted:\n{output}")
    workers = max(1, (os.cpu_count() or 2) // 2)
    with ThreadPoolExecutor(workers) as pool:
        results = list(pool.map(plant, MISTAKES))
    failed = [(mistake["name"], result) for mistake, result in zip(MISTAKES, results) if result]
    for name, result in failed:
        print(f"{name}: {result}")
    print(f"{len(MISTAKES) - len(failed)} of {len(MISTAKES)} planted mistakes refused")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
