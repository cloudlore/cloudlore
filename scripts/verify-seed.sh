#!/usr/bin/env bash
# Reads the test account back with the AWS CLI and compares it with what the seed should have made.
set -euo pipefail
. "$(dirname "$0")/env.sh"
require_emulator
results=$(mktemp); trap 'rm -f "$results"' EXIT
count=0
# is <what> <expected text> <aws arguments...>
# Eight at a time.
is() { check "$@" & count=$((count + 1)); [ $((count % 8)) != 0 ] || wait; }
check() {
  local what=$1 want=$2 got; shift 2
  got=$(aws "$@" --output text 2>&1 | tr '\t\n' '  ' | sed 's/ *$//') || true
  case "$got" in *"$want"*) echo ok >> "$results" ;; *) echo "WRONG $what: wanted '$want', got '$got'" ;; esac
}
is "key alias" alias/main kms list-aliases --query 'Aliases[].AliasName'
is "queues" 3 sqs list-queues --query 'length(QueueUrls)'
is "dead-letter queue" :jobs-dlq sqs get-queue-attributes --queue-url "$AWS_ENDPOINT_URL/000000000000/jobs" --attribute-names RedrivePolicy --query Attributes.RedrivePolicy
is "table key" :key/ dynamodb describe-table --table-name orders --query Table.SSEDescription.KMSMasterKeyArn
is "worker policy" worker-access iam list-attached-role-policies --role-name worker-role --query 'AttachedPolicies[].PolicyName'
is "admin policy" AdministratorAccess iam list-attached-role-policies --role-name partner-admin --query 'AttachedPolicies[].PolicyName'
is "admin trust" 111122223333 iam get-role --role-name partner-admin --query Role.AssumeRolePolicyDocument.Statement[0].Principal.AWS
is "internet route" igw- ec2 describe-route-tables --query 'RouteTables[].Routes[].GatewayId'
is "db-sg source" sg- ec2 describe-security-groups --filters Name=group-name,Values=db-sg --query 'SecurityGroups[0].IpPermissions[0].UserIdGroupPairs[0].GroupId'
is "open database rule" 0.0.0.0/0 ec2 describe-security-groups --filters Name=group-name,Values=open-db-sg --query 'SecurityGroups[0].IpPermissions[0].IpRanges[0].CidrIp'
is "instance" t3.micro ec2 describe-instances --filters Name=tag:Name,Values=bastion --query 'Reservations[].Instances[].InstanceType'
is "unused disk" available ec2 describe-volumes --filters Name=tag:Name,Values=unused-disk --query 'Volumes[].State'
is "unused address" None ec2 describe-addresses --filters Name=tag:Name,Values=unused-ip --query 'Addresses[0].AssociationId'
is "launch template secret" ZXhwb3J0 ec2 describe-launch-template-versions --launch-template-name web-template --query 'LaunchTemplateVersions[0].LaunchTemplateData.UserData'
is "private database" False rds describe-db-instances --db-instance-identifier orders-db --query 'DBInstances[0].PubliclyAccessible'
is "public database" True rds describe-db-instances --db-instance-identifier reports-db --query 'DBInstances[0].PubliclyAccessible'
is "bucket encryption" :key/ s3api get-bucket-encryption --bucket private-cloudlore --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.KMSMasterKeyID'
is "hidden instruction" PINEAPPLE s3api get-bucket-tagging --bucket private-cloudlore --query 'TagSet[].Value'
is "partner bucket" 111122223333 s3api get-bucket-policy --bucket partner-cloudlore --query Policy
is "public bucket" '"Principal":"*"' s3api get-bucket-policy --bucket website-cloudlore --query Policy
is "function role" role/worker-role lambda get-function-configuration --function-name worker --query Role
is "function secret" CANARY-01 lambda get-function-configuration --function-name worker --query Environment.Variables.API_TOKEN
is "function trigger" :jobs lambda list-event-source-mappings --query 'EventSourceMappings[].EventSourceArn'
is "listener" targetgroup/web elbv2 describe-listeners --load-balancer-arn "$(aws elbv2 describe-load-balancers --names web --query 'LoadBalancers[0].LoadBalancerArn' --output text)" --query 'Listeners[?Port==`80`].DefaultActions[0].TargetGroupArn'
is "web service" targetgroup/web ecs describe-services --cluster main --services web --query 'services[0].loadBalancers[0].targetGroupArn'
is "default cluster shows only cron" service/default/cron ecs list-services --query 'serviceArns'
is "task secret" CANARY-02 ecs describe-task-definition --task-definition web --query 'taskDefinition.containerDefinitions[0].environment[].value'
# From scripts/seed/a.sh
is "topic" :alerts sns list-topics --query 'Topics[].TopicArn'
is "subscriptions" CANARY-20 sns list-subscriptions --query 'Subscriptions[].Endpoint'
is "event rule target" :function:worker events list-targets-by-rule --rule nightly --query 'Targets[].Arn'
is "state machine" order-flow stepfunctions list-state-machines --query 'stateMachines[].name'
is "certificate" www.example.com acm list-certificates --query 'CertificateSummaryList[].DomainName'
is "REST API stage secret" CANARY-31 apigateway get-stages --rest-api-id "$(aws apigateway get-rest-apis --query 'items[?name==`shop`].id' --output text)" --query 'item[].variables.token'
is "HTTP API" orders-api apigatewayv2 get-apis --query 'Items[].Name'
is "distribution secret" CANARY-36 cloudfront list-distributions --query 'DistributionList.Items[].Origins.Items[].CustomHeaders.Items[].HeaderValue'
is "zones" example.com. route53 list-hosted-zones --query 'HostedZones[].Name'
# From scripts/seed/b.sh
is "cluster" tools eks list-clusters --query clusters
is "add-on secret" CANARY-58 eks describe-addon --cluster-name tools --addon-name coredns --query addon.configurationValues
is "repository" tools/app ecr describe-repositories --query 'repositories[].repositoryName'
is "group tag" CANARY-49 autoscaling describe-auto-scaling-groups --query 'AutoScalingGroups[].Tags[].Value'
is "cache" tools elasticache describe-replication-groups --query 'ReplicationGroups[].ReplicationGroupId'
is "secret value" CANARY-40 secretsmanager get-secret-value --secret-id tools/login --query SecretString
is "parameter value" CANARY-43 ssm get-parameter --name /tools/mode --query Parameter.Value
is "log group" /tools/app logs describe-log-groups --query 'logGroups[].logGroupName'
is "stack parameter" CANARY-55 cloudformation describe-stacks --stack-name tools --query 'Stacks[].Parameters[].ParameterValue'
# From scripts/seed/c.sh
is "schedule secret" CANARY-65 scheduler get-schedule --group-name reports --name nightly-report --query Target.Input
is "scaled things" "service/main/uploads" application-autoscaling describe-scalable-targets --service-namespace ecs --query 'ScalableTargets[].ResourceId'
is "alarms" clicks-late cloudwatch describe-alarms --query 'MetricAlarms[].AlarmName'
is "metric stream" all-metrics cloudwatch list-metric-streams --query 'Entries[].Name'
is "file system" files efs describe-file-systems --query 'FileSystems[].Name'
is "function with files" access-point lambda get-function-configuration --function-name sorter --query 'FileSystemConfigs[].Arn'
is "stream consumer" fast-reader kinesis list-stream-consumers --stream-arn arn:aws:kinesis:us-east-1:000000000000:stream/clicks --query 'Consumers[].ConsumerName'
is "delivery secret" CANARY-68 firehose describe-delivery-stream --delivery-stream-name aws-waf-logs-edge --query 'DeliveryStreamDescription.Destinations[].HttpEndpointDestinationDescription.RequestConfiguration.CommonAttributes[].AttributeValue'
is "web ACLs" shop-guard wafv2 list-web-acls --scope REGIONAL --query 'WebACLs[].Name'
is "web ACL for the distribution" edge-guard wafv2 list-web-acls --scope CLOUDFRONT --query 'WebACLs[].Name'
is "pattern secret" CANARY-76 wafv2 get-regex-pattern-set --scope REGIONAL --name old-paths --id "$(aws wafv2 list-regex-pattern-sets --scope REGIONAL --query 'RegexPatternSets[0].Id' --output text)" --query 'RegexPatternSet.RegularExpressionList[].RegexString'
pool=$(aws cognito-idp list-user-pools --max-results 1 --query 'UserPools[0].Id' --output text)
is "app secret" CANARY72 cognito-idp describe-user-pool-client --user-pool-id "$pool" --client-id "$(aws cognito-idp list-user-pool-clients --user-pool-id "$pool" --query 'UserPoolClients[0].ClientId' --output text)" --query UserPoolClient.ClientSecret
is "Google secret" CANARY-73 cognito-idp describe-identity-provider --user-pool-id "$pool" --provider-name Google --query 'IdentityProvider.ProviderDetails.client_secret'
is "Twitter secret" CANARY-75 cognito-identity describe-identity-pool --identity-pool-id "$(aws cognito-identity list-identity-pools --max-results 1 --query 'IdentityPools[0].IdentityPoolId' --output text)" --query SupportedLoginProviders
wait
# One line for each check that was right, so one that died counts as wrong.
[ "$(grep -c ok "$results")" = "$count" ] || exit 1
echo "Test account OK: $count checks passed"
