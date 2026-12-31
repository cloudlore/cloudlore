#!/usr/bin/env bash
# Runs a command against the emulator, with the corrections in emulator-fixes.py.
# Usage: ./scripts/with-emulator.sh aws rds describe-db-instances
set -euo pipefail
. "$(dirname "$0")/env.sh"
export PATH="$PATH:$HOME/.cargo/bin"
require_emulator
port_file=$(mktemp)
python3 "$ROOT/scripts/emulator-fixes.py" "$AWS_ENDPOINT_URL" "$AWS_CA_BUNDLE" "$port_file" &
fixes=$!
trap 'kill $fixes; wait $fixes 2>/dev/null || true; rm -f "$port_file"' EXIT
for _ in $(seq 50); do [ -s "$port_file" ] && break; sleep 0.1; done
[ -s "$port_file" ] || { echo "emulator-fixes.py did not start" >&2; exit 1; }
AWS_ENDPOINT_URL=http://127.0.0.1:$(cat "$port_file") "$@"
