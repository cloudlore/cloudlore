#!/usr/bin/env bash
# Runs cloudlore against the emulator, with the test allowlist. It cannot reach real AWS.
# Usage: ./scripts/dev-cloudlore.sh sync --out my-copy
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$PATH:$HOME/.cargo/bin"
cargo build -q --locked --manifest-path "$root/Cargo.toml" -p cloudlore-cli
"$root/scripts/with-emulator.sh" "$root/target/debug/cloudlore" "$@" \
  --test-allowlist "$root/testdata/allowlist.toml"
