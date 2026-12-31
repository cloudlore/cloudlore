#!/usr/bin/env python3
"""Lists every library in the program for one target, with its version, source, license and license text.
Stops if a library has no license text, unless scripts/licenses/ has the text for it.

Usage: scripts/third-party.py aarch64-apple-darwin
For Linux it needs the package musl-tools, whose license text it adds.
"""
import html, json, pathlib, re, subprocess, sys

target = sys.argv[1]
cargo = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]
data = json.loads(subprocess.run(cargo, check=True, capture_output=True, text=True).stdout)
packages = {p["id"]: p for p in data["packages"]}
nodes = {n["id"]: n for n in data["resolve"]["nodes"]}

# Only what ends up in the program, so not what tests and build scripts use.
todo = [p["id"] for p in packages.values() if p["name"] == "cloudlore-cli"]
seen = set()
while todo:
    one = todo.pop()
    if one in seen:
        continue
    seen.add(one)
    todo += [d["pkg"] for d in nodes[one]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

found = sorted((p for i, p in packages.items() if i in seen and p["source"]), key=lambda p: (p["name"], p["version"]))
print(f"cloudlore contains these {len(found)} libraries.\n")
for p in found:
    print(f"{p['name']} {p['version']}, {p['license'] or 'see below'}, {p['repository'] or p['source']}")
texts, missing = {}, []
kept = pathlib.Path(__file__).parent / "licenses"
for p in found:
    names = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
    # A library can contain code of others, with a license in a folder of its own.
    files = [f for f in sorted(pathlib.Path(p["manifest_path"]).parent.rglob("*"))
             if f.is_file() and f.name.upper().startswith(names) and f.suffix != ".rs"]
    files = files or [f for f in [kept / f"{p['name']}.txt"] if f.is_file()]
    who = f"{p['name']} {p['version']}"
    if not files:
        missing.append(who)
    for file in files:
        users = texts.setdefault(file.read_text(errors="replace").strip(), [])
        if who not in users:
            users.append(who)
if missing:
    sys.exit(f"no license text in {', '.join(missing)}. Look it up and put it into {kept}")

# These are in the program too, but Cargo does not know them.
root = pathlib.Path(subprocess.run(["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True).stdout.strip())
page = (root / "share/doc/rust/COPYRIGHT-library.html").read_text()
page = html.unescape(re.sub(r"<[^>]+>", "", re.sub(r"<(style|head)\b.*?</\1>", "", page, flags=re.S)))
texts[re.sub(r"\n\s*\n+", "\n\n", page).strip()] = ["The Rust standard library"]
if "musl" in target:
    texts[pathlib.Path("/usr/share/doc/musl-dev/copyright").read_text().strip()] = ["musl libc"]
for text, users in texts.items():
    print(f"\n{'=' * 80}\n{', '.join(users)}\n{'=' * 80}\n{text}")
