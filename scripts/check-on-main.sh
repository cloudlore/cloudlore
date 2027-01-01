#!/usr/bin/env bash
# Checks that the commit that is checked out is on the `main` of GitHub, so that somebody reviewed it.
# Usage: ./scripts/check-on-main.sh [folder]
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"
git merge-base --is-ancestor HEAD refs/remotes/origin/main ||
  { echo "This commit is not on main, so it is no release" >&2; exit 1; }
