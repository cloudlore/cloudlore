#!/usr/bin/env bash
# Compares cloudlore's output with the answer key, and checks every request and connection it made.
# Needs the emulator (scripts/dev-up.sh) and a C compiler.
set -euo pipefail
cd "$(dirname "$0")/.."
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
case "$(uname)" in Darwin) shared=(-dynamiclib) ;; *) shared=(-shared -fPIC -ldl) ;; esac
cc -Wall -Werror -o "$logs/network-log.lib" scripts/network-log.c "${shared[@]}"
export NETWORK_LOG_LIB=$logs/network-log.lib NETWORK_LOG=$logs/network REQUEST_LOG=$logs/requests
./scripts/with-emulator.sh cargo test -q --locked -p cloudlore-cli --test it -- --ignored
