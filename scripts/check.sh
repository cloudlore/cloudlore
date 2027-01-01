#!/usr/bin/env bash
# Everything that must pass before work is called done.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
# The links between the comments. Private ones too, because they are for whoever works on this.
RUSTDOCFLAGS="-D warnings" cargo doc --quiet --workspace --no-deps --document-private-items --locked
cargo test --workspace --locked
for f in scripts/*.sh; do bash -n "$f"; done
sh -n install.sh
./scripts/check-install.sh >/dev/null
python3 scripts/verify-copy.py --self-test
echo "All checks passed"
