#!/usr/bin/env bash
# Stops the emulator. Everything in it is lost.
set -euo pipefail
. "$(dirname "$0")/env.sh"
docker rm -f "$NAME" >/dev/null 2>&1 || true
echo "Stopped"
