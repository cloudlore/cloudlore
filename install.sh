#!/bin/sh
# Installs cloudlore for the current user. No root, no changes to your shell's files.
#
# Run it again to update. It replaces the program and nothing else.
#
#   CLOUDLORE_VERSION=0.1.0       another version than the newest
#   CLOUDLORE_BIN=~/bin           another folder than ~/.local/bin
#
# To remove it: rm ~/.local/bin/cloudlore
set -eu

repo=cloudlore/cloudlore
base=https://github.com/$repo/releases
only='=https'
patience=60
# For scripts/check-install.sh, which serves a release from this machine.
if [ -n "${CLOUDLORE_TEST_PORT:-}" ]; then
  base=http://127.0.0.1:$CLOUDLORE_TEST_PORT
  only='=http'
  patience=2
fi

fail() { echo "Error: $1" >&2; exit 1; }
# Gives up if nothing arrives for a while. A slow download may take as long as it needs.
get() {
  curl --proto "$only" --tlsv1.2 --connect-timeout 20 --speed-limit 1 --speed-time "$patience" -fsSL "$@"
}

# In a function, so that a download that stops halfway runs nothing.
main() {
  for tool in curl tar gzip awk uname mktemp; do
    command -v "$tool" >/dev/null || fail "$tool is missing. Install it, then run this again."
  done
  if command -v sha256sum >/dev/null; then sum=sha256sum
  elif command -v shasum >/dev/null; then sum="shasum -a 256"
  else fail "sha256sum or shasum is missing. Install one of them, then run this again."
  fi
  [ -n "${CLOUDLORE_BIN:-}${HOME:-}" ] || fail "HOME is not set. Name a folder with CLOUDLORE_BIN."
  bin=${CLOUDLORE_BIN:-$HOME/.local/bin}
  # Otherwise `cd` could go elsewhere, and print where.
  unset CDPATH
  [ ! -d "$bin/cloudlore" ] || fail "$bin/cloudlore is a folder. Move it, or name another folder with CLOUDLORE_BIN."
  case "$(uname -s)" in
    Darwin) os=apple-darwin ;;
    Linux) os=unknown-linux-musl ;;
    *) fail "cloudlore runs on macOS and Linux. On Windows, use WSL." ;;
  esac
  case "$(uname -m)" in
    arm64 | aarch64) cpu=aarch64 ;;
    x86_64 | amd64) cpu=x86_64 ;;
    *) fail "there is no build for $(uname -m)" ;;
  esac
  # scripts/package.sh builds for this one.
  if [ "$os" = apple-darwin ] && macos=$(sw_vers -productVersion 2>/dev/null) && [ "${macos%%.*}" -lt 13 ]; then
    fail "cloudlore needs macOS 13 or newer, and this is $macos"
  fi
  # An Intel shell on an Apple chip says x86_64.
  if [ "$os" = apple-darwin ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then cpu=aarch64; fi

  version=${CLOUDLORE_VERSION:-}
  if [ -z "$version" ]; then
    latest=$(get -I -o /dev/null -w '%{url_effective}' "$base/latest") || fail "cannot reach $base"
    version=${latest##*/v}
    case "$version" in *[!0-9A-Za-z.-]* | "") fail "cannot tell which version is the newest" ;; esac
  fi
  version=${version#v}
  case "$version" in *[!0-9A-Za-z.-]* | "") fail "CLOUDLORE_VERSION is not a version such as 0.1.0" ;; esac

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  name=cloudlore-$version-$cpu-$os
  echo "Downloading cloudlore $version for $cpu-$os"
  get -o "$work/$name.tar.gz" "$base/download/v$version/$name.tar.gz" ||
    fail "the download failed. Is there a version $version? See $base"
  get -o "$work/SHA256SUMS" "$base/download/v$version/SHA256SUMS" || fail "the download of the checksums failed"

  wanted=$(awk -v f="$name.tar.gz" '$2 == f {print $1}' "$work/SHA256SUMS")
  actual=$($sum "$work/$name.tar.gz")
  [ -n "$wanted" ] && [ "$wanted" = "${actual%% *}" ] || fail "the checksum is wrong, so nothing was installed"

  tar -xzf "$work/$name.tar.gz" -C "$work" || fail "cannot unpack the download"
  mkdir -p "$bin" || fail "cannot make the folder $bin"
  bin=$(cd "$bin" && pwd)
  # Moved into place, so that a cloudlore that is running keeps working.
  [ ! -d "$bin/.cloudlore.new" ] || fail "$bin/.cloudlore.new is a folder. Move it, then run this again."
  # Copying to a link would write to the file behind it.
  rm -f "$bin/.cloudlore.new"
  cp "$work/$name/cloudlore" "$bin/.cloudlore.new" || fail "cannot write to $bin"
  chmod 755 "$bin/.cloudlore.new"
  mv "$bin/.cloudlore.new" "$bin/cloudlore"
  echo "Installed $bin/cloudlore"
  # The same file under another name of the folder is the same program.
  first=$(command -v cloudlore || true)
  if [ -z "$first" ]; then
    echo "$bin is not in your PATH. Add it, or start with: $bin/cloudlore sync"
  elif [ "$first" -ef "$bin/cloudlore" ]; then
    echo "Start with: cloudlore sync"
  else
    echo "Your shell finds another cloudlore first: $first"
    echo "Remove that one, or start with: $bin/cloudlore sync"
  fi
}
main
