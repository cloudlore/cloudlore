#!/usr/bin/env bash
# Prints the version in Cargo.toml if it still has to be released, which means that it has no tag.
# Prints nothing if it has one. Fails if the changelog does not start with a version without a tag, or
# if the command to check a download is not the one for it.
# Usage: ./scripts/release-version.sh [folder]
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"
version=$(sed -n 's/^version = "\([0-9][0-9A-Za-z.-]*\)"$/\1/p' Cargo.toml)
[ "$(wc -w <<< "$version")" -eq 1 ] || { echo "Cargo.toml has no version, or more than one" >&2; exit 1; }
if git show-ref --verify --quiet "refs/tags/v$version"; then exit 0; fi
# Changes under another heading would be in the program, but not in its notes.
first=$(awk '$1 == "##" {print $2; exit}' CHANGELOG.md)
[ "$first" = "$version" ] ||
  { echo "$version is not released yet, but CHANGELOG.md starts with: ${first:-nothing}" >&2; exit 1; }
# The build runs for a commit on `main`, before there is a tag.
for file in README.md SECURITY.md; do
  for text in "cloudlore-$version-" "--source-ref refs/heads/main"; do
    grep -qF -- "$text" "$file" || { echo "$file does not say: $text" >&2; exit 1; }
  done
done
echo "$version"
