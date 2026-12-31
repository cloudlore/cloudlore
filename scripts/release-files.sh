#!/usr/bin/env bash
# Checks that a folder holds the four packages of a release and nothing else, and adds what else
# belongs to the release: SHA256SUMS and install.sh.
# Usage: ./scripts/release-files.sh 0.1.0 dist
set -euo pipefail
version=$1 folder=$2
expected=
for target in {aarch64,x86_64}-{apple-darwin,unknown-linux-musl}; do
  expected+="cloudlore-$version-$target.tar.gz"$'\n'
done
found=$(ls -A "$folder" | LC_ALL=C sort)
if [ "$found" != "$(printf %s "$expected" | LC_ALL=C sort)" ]; then
  printf 'A release has these files:\n%sbut %s has:\n%s\n' "$expected" "$folder" "$found" >&2
  exit 1
fi
for file in $expected; do
  if [ ! -f "$folder/$file" ] || [ -L "$folder/$file" ]; then echo "$file is not a file" >&2; exit 1; fi
done
if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
# shellcheck disable=SC2086
(cd "$folder" && "${sum[@]}" -- $expected) > "$folder/SHA256SUMS"
cp "$(dirname "$0")/../install.sh" "$folder/"
