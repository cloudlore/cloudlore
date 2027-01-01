#!/usr/bin/env bash
# Checks that every link and command for users names this repository, and not another one.
# Usage: ./scripts/check-owner.sh owner/cloudlore [folder]
set -euo pipefail
repo=$1
cd "${2:-$(dirname "$0")/..}"
for file in README.md SECURITY.md install.sh .github/ISSUE_TEMPLATE; do
  names=$(grep -rHnoE '(github(usercontent)?\.com/|--repo[ =]|--signer-workflow[ =]|repo=)[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' "$file" || true)
  [ -n "$names" ] || { echo "$file names no repository" >&2; exit 1; }
  while IFS= read -r name; do
    # The owner and the repository are the last two parts.
    [ "$(sed -E 's|.*[/= ]([^/= ]+/[^/]+)$|\1|' <<< "$name")" = "$repo" ] ||
      { echo "This is not $repo: $name" >&2; exit 1; }
  done <<< "$names"
done
