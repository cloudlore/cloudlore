#!/usr/bin/env bash
# Measures the slowest parts on made-up large accounts. Fails if one is far slower than usual.
# Needs no network. Run it while nothing else is busy.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
said=$(mktemp)
trap 'rm -f "$said"' EXIT
cargo test --quiet --release --locked -p cloudlore-core --lib --test ask --test pages -- \
  --ignored --nocapture --test-threads=1 | tee "$said"
# Without this, a renamed test would go missing without a word.
[ "$(grep -c "1 passed" "$said")" = 3 ] || { echo "not all three parts were measured" >&2; exit 1; }
