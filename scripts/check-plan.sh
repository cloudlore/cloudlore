#!/usr/bin/env bash
# Checks that the plan files in rules/plan mention every read call in AWS's API models.
# Needs the models: run scripts/fetch-models.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo run --quiet --locked -p cloudlore-plan -- check --models .dev/models --rules rules
