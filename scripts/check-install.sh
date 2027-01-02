#!/usr/bin/env bash
# Tests install.sh with a made-up release on this machine: a good one, a wrong checksum, half a script,
# missing tools and so on. Also tests the release notes, the Homebrew formula, and the checks of a
# release's files and of the repository's name.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'kill "${server:-}" 2>/dev/null && wait "$server" 2>/dev/null || true; rm -rf "$work"' EXIT
fail() { echo "FAILED: $1" >&2; exit 1; }

# Without the folders where this machine has a real cloudlore.
clean=
while IFS= read -r -d : folder; do
  [ -x "$folder/cloudlore" ] || clean=$clean:$folder
done <<< "$PATH:"
PATH=${clean#:}

release=$work/web/download/v9.9.9
mkdir -p "$release"
for target in {aarch64,x86_64}-{apple-darwin,unknown-linux-musl}; do
  name=cloudlore-9.9.9-$target
  mkdir "$work/$name"
  printf '#!/bin/sh\necho "cloudlore 9.9.9"\n' > "$work/$name/cloudlore"
  tar -czf "$release/$name.tar.gz" -C "$work" "$name"
done
sums() { python3 -c 'import hashlib,pathlib,sys
for f in sorted(pathlib.Path(sys.argv[1]).glob("*.tar.gz")): print(hashlib.sha256(f.read_bytes()).hexdigest(), "", f.name)' "$release"; }
sums > "$release/SHA256SUMS"

cat > "$work/serve.py" <<'PY'
import functools, http.server, sys, time
class Release(http.server.SimpleHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == "/latest":
            self.send_response(302)
            self.send_header("Location", "/tag/v9.9.9")
            self.end_headers()
        elif self.path == "/tag/v9.9.9":
            self.send_response(200)
            self.end_headers()
        else:
            super().do_HEAD()
    def do_GET(self):
        # Two servers that stall: one before it answers, and one in the middle of a file.
        if "/v8.8.7/" in self.path:
            time.sleep(600)
        elif "/v8.8.8/" in self.path:
            self.send_response(200)
            self.send_header("Content-Length", "5000000")
            self.end_headers()
            self.wfile.write(b"abc")
            time.sleep(600)
        else:
            super().do_GET()
    def log_message(self, *_): pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Release, directory=sys.argv[1]))
print(server.server_port, flush=True)
server.serve_forever()
PY
python3 -I "$work/serve.py" "$work/web" > "$work/port" &
server=$!
for _ in $(seq 50); do [ -s "$work/port" ] && break; sleep 0.1; done
install() { env CLOUDLORE_TEST_PORT="$(cat "$work/port")" CLOUDLORE_BIN="$work/bin" "$@" sh; }

install < install.sh
[ "$("$work/bin/cloudlore")" = "cloudlore 9.9.9" ] || fail "the program does not run"

# Runs it with these settings and expects this text, and that it works or that it does not.
expect() {
  local how=$1 text=$2; shift 2
  if install "$@" < install.sh > "$work/said" 2>&1; then said=works; else said=fails; fi
  [ "$said" = "$how" ] || fail "$text: it $said: $(cat "$work/said")"
  grep -qF -- "$text" "$work/said" || fail "it does not say '$text' but: $(cat "$work/said")"
}
expect works "Installed $(cd "$work/bin" && pwd)/cloudlore" CLOUDLORE_VERSION=v9.9.9
expect works "is not in your PATH"
expect works "Start with: cloudlore sync" PATH="$(cd "$work/bin" && pwd):$PATH"
mkdir "$work/other" "$work/few" "$work/taken" "$work/taken/cloudlore"
cp "$work/bin/cloudlore" "$work/other/"
expect works "finds another cloudlore first: $work/other/cloudlore" \
  PATH="$work/other:$(cd "$work/bin" && pwd):$PATH"
ln -s "$work/bin" "$work/link"
expect works "Start with: cloudlore sync" PATH="$work/link:$(cd "$work/bin" && pwd):$PATH"
expect works "Start with: cloudlore sync" PATH="$(cd "$work/bin" && pwd)/:$PATH"
# An older one, while the new folder is not in the PATH at all.
expect works "finds another cloudlore first: $work/other/cloudlore" PATH="$work/other:$PATH"
here=$PWD
(cd "$work" && install CDPATH="$here:/tmp" CLOUDLORE_BIN=bin < "$here/install.sh") > "$work/said" 2>&1 ||
  fail "it does not work with CDPATH: $(cat "$work/said")"
mkdir -p "$work/new/.cloudlore.new"
expect fails "is a folder" CLOUDLORE_BIN="$work/new"
mkdir "$work/linked"
echo mine > "$work/mine"
ln -s "$work/mine" "$work/linked/.cloudlore.new"
expect works "Installed" CLOUDLORE_BIN="$work/linked"
[ "$(cat "$work/mine")" = mine ] && [ ! -L "$work/linked/cloudlore" ] || fail "it wrote through a link"
expect fails "Is there a version 1.2.3?" CLOUDLORE_VERSION=1.2.3
# Without a limit, this waits for ten minutes.
SECONDS=0
expect fails "the download failed" CLOUDLORE_VERSION=8.8.7
expect fails "the download failed" CLOUDLORE_VERSION=8.8.8
[ "$SECONDS" -lt 60 ] || fail "it waited $SECONDS seconds for a server that stalls"
expect fails "is not a version" CLOUDLORE_VERSION=../../x
expect fails "cloudlore is a folder" CLOUDLORE_BIN="$work/taken"
[ -z "$(ls -A "$work/taken/cloudlore")" ] || fail "it put something into a folder of the user"
# One tool after the other is missing. `env` finds `sh` before the PATH is set.
tools="curl tar gzip awk uname mktemp"
for tool in $tools sha256sum; do
  rm -f "$work/few/"*
  for other in $tools sh sha256sum shasum sw_vers sysctl rm mkdir cp chmod mv cat perl; do
    if [ "$other" = "$tool" ] || { [ "$tool" = sha256sum ] && [ "$other" = shasum ]; }; then continue; fi
    path=$(command -v "$other" || true)
    [ -z "$path" ] || ln -s "$path" "$work/few/$other"
  done
  expect fails "$tool" PATH="$work/few"
  grep -q "is missing" "$work/said" || fail "it does not say that $tool is missing: $(cat "$work/said")"
done
if [ "$(uname)" = Darwin ]; then
  printf '#!/bin/sh\necho 12.7.6\n' > "$work/other/sw_vers"
  chmod 755 "$work/other/sw_vers"
  expect fails "needs macOS 13 or newer, and this is 12.7.6" PATH="$work/other:$PATH"
fi

echo "old" > "$work/bin/cloudlore"
for size in 500 1500 2500; do head -c "$size" install.sh | install >/dev/null 2>&1 || true; done
[ "$(cat "$work/bin/cloudlore")" = old ] || fail "half a script installed something"
sed 's/^...../00000/' "$release/SHA256SUMS" > "$work/bad" && mv "$work/bad" "$release/SHA256SUMS"
if install < install.sh 2> "$work/error"; then fail "it accepted a wrong checksum"; fi
grep -q "checksum is wrong" "$work/error" || fail "$(cat "$work/error")"
[ "$(cat "$work/bin/cloudlore")" = old ] || fail "it installed a file with a wrong checksum"

sums > "$release/SHA256SUMS"
./scripts/brew-formula.sh 9.9.9 someone/cloudlore "$release/SHA256SUMS" > "$work/cloudlore.rb"
[ "$(grep -c 'sha256 "[0-9a-f]\{64\}"' "$work/cloudlore.rb")" = 4 ] || fail "the formula lacks a checksum"
grep -q 'install "THIRD-PARTY.txt", "NOTICE"' "$work/cloudlore.rb" || fail "the formula lacks the licenses"
grep -q 'cp .*LICENSE NOTICE ' scripts/package.sh || fail "a release lacks the licenses"
commit=$(sed -n 's/^commit=.*\([0-9a-f]\{40\}\).*/\1/p' scripts/fetch-models.sh)
[ -n "$commit" ] && grep -q "$commit" NOTICE || fail "NOTICE names other API models than fetch-models.sh"
if command -v ruby >/dev/null; then ruby -c "$work/cloudlore.rb" >/dev/null; fi

printf '# Changes\n\n## 0.1.10 (2027-02-01)\n\n- ten\n\n## 0.1.1 (2027-01-01)\n\n- one\n\n## 0.1.0 (not released yet)\n\n- zero\n\n## 0.0.9 (unreleased)\n\n- nine\n\n## 0.0.8\n\n- eight\n\n## 0.0.7 (2027-13-99)\n\n- seven\n' \
  > "$work/changes"
notes() { ./scripts/release-notes.sh "$1" "$work/changes" 2>&1; }
[ "$(notes 0.1.1 | tr -d '\n')" = "- one" ] || fail "the notes of 0.1.1 are wrong: $(notes 0.1.1)"
[ "$(notes 0.1.10 | tr -d '\n')" = "- ten" ] || fail "the notes of 0.1.10 are wrong"
for version in 0.1.0 0.1 1.1 0.0.9 0.0.8 0.0.7; do if notes "$version" >/dev/null; then fail "it has notes for $version"; fi; done

# The files of a release: the four packages, and nothing that something else added.
files() { ./scripts/release-files.sh 9.9.9 "$work/dist" > "$work/said" 2>&1; }
fresh() { rm -rf "$work/dist"; mkdir "$work/dist"; cp "$release/"*.tar.gz "$work/dist/"; }
fresh
files || fail "it refuses a good release: $(cat "$work/said")"
[ "$(cat "$work/dist/SHA256SUMS")" = "$(cat "$release/SHA256SUMS")" ] || fail "SHA256SUMS is wrong"
cmp -s install.sh "$work/dist/install.sh" || fail "install.sh is not in the release"
for added in evil.tar.gz cloudlore-9.9.9-riscv64-unknown-linux-musl.tar.gz install.sh SHA256SUMS .hidden "a b"; do
  fresh; echo x > "$work/dist/$added"
  if files; then fail "it accepts a release with $added"; fi
done
linux=cloudlore-9.9.9-x86_64-unknown-linux-musl.tar.gz
fresh; rm "$work/dist/$linux"
if files; then fail "it accepts a release without a file for Linux"; fi
ln -s "$release/$linux" "$work/dist/$linux"
if files; then fail "it accepts a link in place of a file"; fi

# The name of the repository, in a copy of the files that name it.
copy=$work/names
owner() { ./scripts/check-owner.sh someone/cloudlore "$copy" > "$work/said" 2>&1; }
named() {
  rm -rf "$copy"; mkdir -p "$copy/.github"
  cp README.md SECURITY.md install.sh "$copy/"; cp -R .github/ISSUE_TEMPLATE "$copy/.github/"
  find "$copy" -type f -exec sed -i.old -E "s#[A-Za-z0-9_.-]+/cloudlore/(releases|blob|security)#someone/cloudlore/\1#g; \
    s#(--repo |--signer-workflow |repo=|github.com/)[A-Za-z0-9_.-]+/cloudlore#\1someone/cloudlore#g" {} +
  find "$copy" -name '*.old' -delete
}
named
owner || fail "it refuses the right name: $(cat "$work/said")"
for file in README.md SECURITY.md install.sh .github/ISSUE_TEMPLATE/config.yml; do
  for wrong in OWNER/cloudlore someone-else/cloudlore xsomeone/cloudlore someone/cloudlore2; do
    named; sed -i.old "s#someone/cloudlore#$wrong#" "$copy/$file"; rm "$copy/$file.old"
    if owner; then fail "it accepts $wrong in $file"; fi
  done
done
named; sed -i.old "s#--signer-workflow someone/#--signer-workflow someone-else/#" "$copy/README.md"; rm "$copy/README.md.old"
if owner; then fail "it accepts the workflow of another repository"; fi

# The commit of a release has to be on `main` of GitHub.
repo=$work/repo
on_main() { ./scripts/check-on-main.sh "$repo" > "$work/said" 2>&1; }
in_repo() { git -C "$repo" -c user.name=x -c user.email=x@example.com -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@" >/dev/null 2>&1; }
git init -q "$repo"
in_repo commit --allow-empty -m one
if on_main; then fail "it accepts a commit without knowing main"; fi
in_repo update-ref refs/remotes/origin/main HEAD
on_main || fail "it refuses the newest commit of main: $(cat "$work/said")"
in_repo commit --allow-empty -m two
if on_main; then fail "it accepts a commit that is not on main"; fi
# A local branch or a tag with that name is not the one of GitHub.
in_repo branch -f main HEAD || true
in_repo tag origin/main
if on_main; then fail "it trusts a tag called origin/main"; fi
in_repo update-ref refs/remotes/origin/main HEAD
in_repo checkout --detach HEAD~1
on_main || fail "it refuses an older commit of main: $(cat "$work/said")"

# Which version still has to be released.
to_release() { ./scripts/release-version.sh "$repo" 2> "$work/said"; }
version_is() { printf '[workspace.package]\nversion = "%s"\n\n[dependencies]\na = { version = "3.0" }\n' "$1" > "$repo/Cargo.toml"; }
changes_are() { printf '# Changes\n\n## %s\n\n- new\n\n## 0.1.0 (2027-01-01)\n\n- old\n' "$1" > "$repo/CHANGELOG.md"; }
docs_are() { for file in README SECURITY; do echo "verify cloudlore-$1-x.tar.gz --source-ref $2" > "$repo/$file.md"; done; }
in_repo tag v0.1.0
in_repo tag v0.2.0-rc1
docs_are 0.1.0 refs/tags/v0.1.0
version_is 0.1.0; changes_are Unreleased
released=$(to_release) || fail "it stops a merge after a release: $(cat "$work/said")"
[ -z "$released" ] || fail "it releases 0.1.0 again"
version_is 0.2.0
if to_release > /dev/null; then fail "it releases changes that the notes leave out"; fi
grep -q "starts with: Unreleased" "$work/said" || fail "it does not say what is wrong: $(cat "$work/said")"
changes_are "0.2.0 (2027-01-02)"
in_repo branch v0.2.0
for wrong in "0.1.0 refs/heads/main" "0.2.0 refs/tags/v0.2.0"; do
  # shellcheck disable=SC2086
  docs_are $wrong
  if to_release > /dev/null; then fail "it releases 0.2.0 with the command for $wrong"; fi
done
docs_are 0.2.0 refs/heads/main
[ "$(to_release)" = 0.2.0 ] || fail "it does not release 0.2.0: $(cat "$work/said")"
in_repo tag v0.2.0
[ -z "$(to_release)" ] || fail "it releases 0.2.0 again"
echo 'version = "0.3.0"' >> "$repo/Cargo.toml"
if to_release > /dev/null; then fail "it accepts two versions"; fi
echo "The installer, the release notes, the formula and the checks of a release work"
