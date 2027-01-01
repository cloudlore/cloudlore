# Sourced by the other scripts. Points AWS tools at the local emulator, never at real AWS.
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PORT=${CLOUDLORE_EMULATOR_PORT:-9297}
NAME=cloudlore-emulator-$PORT
STATE=$ROOT/.dev/emulator/$PORT

unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE \
  AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN AWS_ROLE_SESSION_NAME \
  AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI \
  AWS_CONTAINER_AUTHORIZATION_TOKEN
# A per-service endpoint would win over AWS_ENDPOINT_URL.
for v in $(compgen -e | grep '^AWS_ENDPOINT_URL_' || true); do unset "$v"; done
unset AWS_IGNORE_CONFIGURED_ENDPOINT_URLS

export AWS_ENDPOINT_URL=https://127.0.0.1:$PORT
export AWS_SHARED_CREDENTIALS_FILE=$STATE/emulator_credentials
export AWS_CONFIG_FILE=$STATE/config
export AWS_CA_BUNDLE=$STATE/ca.pem
# A proxy cannot reach the emulator.
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
export AWS_EC2_METADATA_DISABLED=true AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=

require_emulator() {
  local account
  account=$(aws sts get-caller-identity --query Account --output text) || {
    echo "The emulator is not running. Start it with scripts/dev-up.sh" >&2; exit 1; }
  [ "$account" = 000000000000 ] || { echo "Refusing to run: this is not the emulator" >&2; exit 1; }
}
