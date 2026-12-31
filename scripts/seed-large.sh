#!/usr/bin/env bash
# Adds many resources to a running, seeded emulator. Only to compare formats. See seed-large.py.
set -euo pipefail
. "$(dirname "$0")/env.sh"
require_emulator
python3 "$ROOT/scripts/seed-large.py" "$@"
