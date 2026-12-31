#!/usr/bin/env bash
# Builds the program for one target and packs it into dist/, with what belongs to it.
# Usage: ./scripts/package.sh aarch64-apple-darwin
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
target=$1
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
folder=cloudlore-$version-$target
built=${CARGO_TARGET_DIR:-target}/$target/release/cloudlore
# The oldest macOS that the program runs on. README.md and install.sh name it too.
export MACOSX_DEPLOYMENT_TARGET=13.0
cargo build --release --locked -p cloudlore-cli --target "$target"
if [[ $target == *-apple-darwin ]]; then
  oldest=$(otool -l "$built" | awk '$1 == "minos" {print $2}')
  [ "$oldest" = "$MACOSX_DEPLOYMENT_TARGET" ] || { echo "it needs macOS $oldest" >&2; exit 1; }
fi
rm -rf "dist/$folder"
mkdir -p "dist/$folder/completions"
cp "$built" LICENSE NOTICE README.md CHANGELOG.md "dist/$folder/"
for shell in bash zsh fish; do "$built" completions "$shell" > "dist/$folder/completions/cloudlore.$shell"; done
python3 scripts/third-party.py "$target" > "dist/$folder/THIRD-PARTY.txt"
tar -czf "dist/$folder.tar.gz" -C dist "$folder"
rm -rf "dist/$folder"
echo "dist/$folder.tar.gz"
