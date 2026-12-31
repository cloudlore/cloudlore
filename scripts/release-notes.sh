#!/usr/bin/env bash
# Prints what CHANGELOG.md says about one version. Fails if it says nothing, or has no date for it.
# Usage: ./scripts/release-notes.sh 0.1.0 [CHANGELOG.md]
set -euo pipefail
version=$1 file=${2:-$(dirname "$0")/../CHANGELOG.md}
# The whole word, because 0.1.10 starts with 0.1.1 too.
title=$(awk -v v="$version" '$1 == "##" && $2 == v' "$file")
[ -n "$title" ] || { echo "$file has no part about $version" >&2; exit 1; }
[[ $title =~ ^##\ [^\ ]+\ \(20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])\)$ ]] ||
  { echo "$file has no date for $version, such as: ## $version (2027-01-15)" >&2; exit 1; }
notes=$(awk -v v="$version" '$1 == "##" {on = $2 == v; next} on' "$file")
[ -n "$notes" ] || { echo "$file says nothing about $version" >&2; exit 1; }
printf '%s\n' "$notes"
