#!/usr/bin/env bash
# Downloads AWS's API models for the services we cover into .dev/models.
# The commit is pinned, so everyone gets the same files. This does not contact an AWS account.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=2db75858fb106a3570a7f936172e785c7b2f12c1
base="https://raw.githubusercontent.com/aws/api-models-aws/$commit/models"

# <service>/<version>
models=(
  acm/2015-12-08
  api-gateway/2015-07-09
  apigatewayv2/2018-11-29
  application-auto-scaling/2016-02-06
  auto-scaling/2011-01-01
  cloudformation/2010-05-15
  cloudfront/2020-05-31
  cloudwatch/2010-08-01
  cloudwatch-logs/2014-03-28
  cognito-identity/2014-06-30
  cognito-identity-provider/2016-04-18
  dynamodb/2012-08-10
  ec2/2016-11-15
  ecr/2015-09-21
  ecs/2014-11-13
  efs/2015-02-01
  eks/2017-11-01
  elastic-load-balancing-v2/2015-12-01
  elasticache/2015-02-02
  eventbridge/2015-10-07
  firehose/2015-08-04
  iam/2010-05-08
  kinesis/2013-12-02
  kms/2014-11-01
  lambda/2015-03-31
  rds/2014-10-31
  route-53/2013-04-01
  s3/2006-03-01
  scheduler/2021-06-30
  secrets-manager/2017-10-17
  sfn/2016-11-23
  sns/2010-03-31
  sqs/2012-11-05
  ssm/2014-11-06
  wafv2/2019-07-29
)

mkdir -p .dev/models
# Download next to the real folder first, so a failed download never leaves half a file there.
new="$(mktemp -d .dev/models-new.XXXXXX)"
trap 'rm -rf "$new"' EXIT
for model in "${models[@]}"; do
  service="${model%/*}"
  version="${model#*/}"
  curl --fail --silent --show-error --location --max-time 60 \
    --output "$new/$service.json" \
    "$base/$service/service/$version/$service-$version.json"
done
mv "$new"/*.json .dev/models/
echo "Saved ${#models[@]} models in .dev/models"
