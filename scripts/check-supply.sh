#!/usr/bin/env bash
# Checks the dependencies: known vulnerabilities, licenses and where they come from.
# Contacts crates.io and the RustSec database. Installs its two tools into .dev/tools the first time.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.dev/tools/bin:$HOME/.cargo/bin:$PATH"
# Fixed versions, because the release runs this too. Look at a new version before you raise a number.
tool() {
  [ "$("$1" --version 2>/dev/null)" = "$1 $2" ] || cargo install --locked --root .dev/tools "$1@$2"
}
tool cargo-deny 0.22.3
tool cargo-audit 0.23.0
cargo deny check
cargo audit --deny warnings
echo "Dependencies OK"
