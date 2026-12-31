#!/usr/bin/env bash
# Runs the AWS CLI against the emulator. Usage: ./scripts/aws.sh sqs list-queues
set -euo pipefail
. "$(dirname "$0")/env.sh"
require_emulator
exec aws "$@"
