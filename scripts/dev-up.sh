#!/usr/bin/env bash
# Starts a fresh AWS Emulator and fills it with the test account. Any earlier one is replaced.
set -euo pipefail
. "$(dirname "$0")/env.sh"

command -v aws >/dev/null || { echo "The AWS CLI is missing" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 1; }

echo "Building the emulator image (slow the first time only)"
docker build -q -t cloudlore-emulator "$ROOT/emulator" >/dev/null
docker rm -f "$NAME" >/dev/null 2>&1 || true
mkdir -p "$STATE"
# As the current user, who owns the folder on Linux.
docker run -d --rm --name "$NAME" --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges --read-only \
  -p "127.0.0.1:$PORT:$PORT" -v "$STATE:/home/emulator/.aws/emulator/$PORT" \
  cloudlore-emulator -p "$PORT" >/dev/null

healthy=
for _ in $(seq 60); do
  if curl -sf --cacert "$AWS_CA_BUNDLE" "$AWS_ENDPOINT_URL/__admin/health" >/dev/null 2>&1; then healthy=1; break; fi
  sleep 1
done
[ -n "$healthy" ] || { echo "The emulator did not start:" >&2; docker logs "$NAME" >&2; exit 1; }

echo "Creating the test account"
"$ROOT/scripts/seed.sh"
"$ROOT/scripts/verify-seed.sh"
echo "Ready. Try: ./scripts/aws.sh sqs list-queues"
