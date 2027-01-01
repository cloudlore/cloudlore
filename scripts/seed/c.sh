# Sourced by seed.sh. Adds scheduler, application-autoscaling, cloudwatch, efs, kinesis, firehose, wafv2,
# cognito-idp and cognito-identity. testdata/answers/c.toml describes the result.
# Like in b.sh, everything has a key, a role, a security group and so on of its own. Only the web ACLs and
# the sign-in page are for the load balancer, the API and the distribution of the other files.

CLICKS_KEY=$(get kms create-key --description "Key of the clicks" --query KeyMetadata.Arn --policy \
  "{\"Version\":\"2012-10-17\",\"Statement\":[
   {\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::$ACCOUNT:root\"},\"Action\":\"kms:*\",\"Resource\":\"*\"}]}")
run kms create-alias --alias-name alias/clicks --target-key-id "$CLICKS_KEY"
STREAM=arn:aws:kinesis:$ARN:stream/clicks
SORTER=arn:aws:lambda:$ARN:function:sorter
CLICKS_ROLE=$(get iam create-role --role-name clicks-role --assume-role-policy-document \
  "$(trust '{"Service":["lambda.amazonaws.com","firehose.amazonaws.com","scheduler.amazonaws.com","ecs-tasks.amazonaws.com","streams.metrics.cloudwatch.amazonaws.com"]}')" --query Role.Arn)
cat > "$TMP/clicks.json" <<J
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["kinesis:GetRecords","kinesis:GetShardIterator","kinesis:DescribeStream","kinesis:DescribeStreamSummary","kinesis:ListShards"],"Resource":"$STREAM"},
 {"Effect":"Allow","Action":"lambda:InvokeFunction","Resource":"$SORTER"},
 {"Effect":"Allow","Action":["ec2:CreateNetworkInterface","ec2:DescribeNetworkInterfaces","ec2:DeleteNetworkInterface"],"Resource":"*"}]}
J
run iam put-role-policy --role-name clicks-role --policy-name clicks --policy-document "file://$TMP/clicks.json"
CLICKS_SG=$(sg clicks-sg "Files and the function that sorts clicks")
bucket clicks-cloudlore

# --- EFS, with the function that uses it
FILES=$(get efs create-file-system --creation-token files --encrypted --kms-key-id "$CLICKS_KEY" \
  --tags Key=Name,Value=files Key=note,Value=${AK}CANARY60A7Q2M9XK --query FileSystemId)
until [ "$(get efs describe-file-systems --file-system-id "$FILES" --query 'FileSystems[0].LifeCycleState')" = available ]; do sleep 1; done
MOUNT=$(get efs create-mount-target --file-system-id "$FILES" --subnet-id "$SUB_A" --security-groups "$CLICKS_SG" --query MountTargetId)
DROP=$(get efs create-access-point --file-system-id "$FILES" --tags Key=Name,Value=drop \
  --root-directory 'Path=/drop,CreationInfo={OwnerUid=1000,OwnerGid=1000,Permissions=750}' \
  --posix-user Uid=1000,Gid=1000 --query AccessPointArn)
until [ "$(get efs describe-mount-targets --mount-target-id "$MOUNT" --query 'MountTargets[0].LifeCycleState')" = available ]; do sleep 1; done
run kinesis create-stream --stream-name clicks --shard-count 1 --tags note=${AK}CANARY61A7Q2M9XK
aws kinesis wait stream-exists --stream-name clicks
printf 'def handler(event, context):\n    return "ok"\n' > "$TMP/sorter.py"
(cd "$TMP" && zip -q sorter.zip sorter.py)
run lambda create-function --function-name sorter --runtime python3.13 --handler sorter.handler \
  --role "$CLICKS_ROLE" --zip-file "fileb://$TMP/sorter.zip" \
  --vpc-config "SubnetIds=$SUB_A,SecurityGroupIds=$CLICKS_SG" --file-system-configs "Arn=$DROP,LocalMountPath=/mnt/drop"
aws lambda wait function-active-v2 --function-name sorter
ON_CALL=$(get sns create-topic --name on-call --query TopicArn)
run logs create-log-group --log-group-name /clicks/errors

seed_stream() {
  run kinesis start-stream-encryption --stream-name clicks --encryption-type KMS --key-id "$CLICKS_KEY"
  aws kinesis wait stream-exists --stream-name clicks
  run kinesis register-stream-consumer --stream-arn "$STREAM" --consumer-name fast-reader
  run lambda create-event-source-mapping --function-name sorter --event-source-arn "$STREAM" --starting-position LATEST
  run kinesis put-record --stream-name clicks --partition-key a --cli-binary-format raw-in-base64-out --data CANARY-62-p3Wz8
}

# ECS does not start anything, because no copy of the container is wanted.
seed_scaled_service() {
  local what=(--service-namespace ecs --resource-id service/main/uploads --scalable-dimension ecs:service:DesiredCount) policy
  run ecs register-task-definition --family uploads --task-role-arn "$CLICKS_ROLE" \
    --network-mode awsvpc --requires-compatibilities FARGATE --cpu 256 --memory 512 \
    --volumes "name=files,efsVolumeConfiguration={fileSystemId=$FILES,transitEncryption=ENABLED,authorizationConfig={accessPointId=${DROP##*/},iam=ENABLED}}" \
    --container-definitions '[{"name":"uploads","image":"nginx","mountPoints":[{"sourceVolume":"files","containerPath":"/files"}]}]'
  run ecs create-service --cluster main --service-name uploads --task-definition uploads --desired-count 0 --launch-type FARGATE \
    --network-configuration "awsvpcConfiguration={subnets=[$SUB_A],securityGroups=[$CLICKS_SG]}"
  run application-autoscaling register-scalable-target "${what[@]}" --min-capacity 0 --max-capacity 2
  policy=$(get application-autoscaling put-scaling-policy "${what[@]}" --policy-name more-uploads --policy-type StepScaling \
    --step-scaling-policy-configuration 'AdjustmentType=ChangeInCapacity,StepAdjustments=[{MetricIntervalLowerBound=0,ScalingAdjustment=1}]' \
    --query PolicyARN)
  run application-autoscaling put-scheduled-action "${what[@]}" --scheduled-action-name evening \
    --schedule "cron(0 20 * * ? *)" --scalable-target-action MinCapacity=0,MaxCapacity=0
  run cloudwatch put-metric-alarm --alarm-name uploads-busy --namespace AWS/ECS --metric-name CPUUtilization \
    --dimensions Name=ClusterName,Value=main Name=ServiceName,Value=uploads --statistic Average --period 60 \
    --evaluation-periods 1 --threshold 70 --comparison-operator GreaterThanThreshold --alarm-actions "$policy"
}

# AWS makes the alarms of this policy.
seed_scaled_table() {
  local what=(--service-namespace dynamodb --resource-id table/visits --scalable-dimension dynamodb:table:ReadCapacityUnits)
  run dynamodb create-table --table-name visits --provisioned-throughput ReadCapacityUnits=1,WriteCapacityUnits=1 \
    --attribute-definitions AttributeName=id,AttributeType=S --key-schema AttributeName=id,KeyType=HASH
  aws dynamodb wait table-exists --table-name visits
  run dynamodb enable-kinesis-streaming-destination --table-name visits --stream-arn "$STREAM"
  run application-autoscaling register-scalable-target "${what[@]}" --min-capacity 1 --max-capacity 5
  run application-autoscaling put-scaling-policy "${what[@]}" --policy-name visits-read --policy-type TargetTrackingScaling \
    --target-tracking-scaling-policy-configuration 'PredefinedMetricSpecification={PredefinedMetricType=DynamoDBReadCapacityUtilization},TargetValue=70'
}

seed_alarms() {
  run cloudwatch put-metric-alarm --alarm-name clicks-late --namespace AWS/Kinesis \
    --metric-name GetRecords.IteratorAgeMilliseconds --dimensions Name=StreamName,Value=clicks --statistic Maximum --period 60 \
    --evaluation-periods 1 --threshold 60000 --comparison-operator GreaterThanThreshold --alarm-actions "$ON_CALL" \
    --alarm-description "Login ${AK}CANARY63A7Q2M9XK" --tags Key=team,Value=clicks
  # On the filter of /tools/app. It tells nobody, because its actions are off.
  run cloudwatch put-metric-alarm --alarm-name tools-errors --namespace tools --metric-name errors --statistic Sum --period 60 \
    --evaluation-periods 1 --threshold 1 --comparison-operator GreaterThanThreshold --no-actions-enabled --alarm-actions "$ON_CALL"
  run cloudwatch put-composite-alarm --alarm-name something-is-wrong --alarm-rule 'ALARM("clicks-late")' --alarm-actions "$ON_CALL"
}

seed_schedule() {
  run scheduler create-schedule-group --name reports --tags Key=note,Value=${AK}CANARY64A7Q2M9XK
  cat > "$TMP/schedule.json" <<J
{"Name":"nightly-report","GroupName":"reports","ScheduleExpression":"cron(0 2 * * ? *)","FlexibleTimeWindow":{"Mode":"OFF"},
 "KmsKeyArn":"$CLICKS_KEY","Target":{"Arn":"$SORTER","RoleArn":"$CLICKS_ROLE","Input":"{\"token\":\"CANARY-65-k2Vf7\"}",
  "DeadLetterConfig":{"Arn":"arn:aws:sqs:$ARN:jobs-dlq"}}}
J
  run scheduler create-schedule --cli-input-json "file://$TMP/schedule.json"
}

# The first one copies the stream into the bucket. The second one sends to a web address, and the web ACL
# of the distribution and all metrics go there.
seed_deliveries() {
  local log='{"Enabled":true,"LogGroupName":"/clicks/errors","LogStreamName":"one"}' edge
  cat > "$TMP/archive.json" <<J
{"DeliveryStreamName":"clicks-archive","DeliveryStreamType":"KinesisStreamAsSource",
 "KinesisStreamSourceConfiguration":{"KinesisStreamARN":"$STREAM","RoleARN":"$CLICKS_ROLE"},
 "ExtendedS3DestinationConfiguration":{"RoleARN":"$CLICKS_ROLE","BucketARN":"arn:aws:s3:::clicks-cloudlore",
  "EncryptionConfiguration":{"KMSEncryptionConfig":{"AWSKMSKeyARN":"$CLICKS_KEY"}},"CloudWatchLoggingOptions":$log,
  "ProcessingConfiguration":{"Enabled":true,"Processors":[{"Type":"Lambda","Parameters":[{"ParameterName":"LambdaArn","ParameterValue":"$SORTER"}]}]}}}
J
  run firehose create-delivery-stream --cli-input-json "file://$TMP/archive.json"
  cat > "$TMP/edge.json" <<J
{"DeliveryStreamName":"aws-waf-logs-edge","DeliveryStreamType":"DirectPut",
 "DeliveryStreamEncryptionConfigurationInput":{"KeyType":"CUSTOMER_MANAGED_CMK","KeyARN":"$CLICKS_KEY"},
 "HttpEndpointDestinationConfiguration":{"RoleARN":"$CLICKS_ROLE",
  "EndpointConfiguration":{"Name":"viewer","Url":"https://logs.example.com/CANARY-66-d8Qs4","AccessKey":"CANARY-67-x5Lm9"},
  "RequestConfiguration":{"CommonAttributes":[{"AttributeName":"login","AttributeValue":"CANARY-68-h1Yc6"}]},
  "S3Configuration":{"RoleARN":"$CLICKS_ROLE","BucketARN":"arn:aws:s3:::clicks-cloudlore"}},
 "Tags":[{"Key":"note","Value":"${AK}CANARY69A7Q2M9XK"}]}
J
  edge=$(get firehose create-delivery-stream --cli-input-json "file://$TMP/edge.json" --query DeliveryStreamARN)
  until [ "$(get firehose describe-delivery-stream --delivery-stream-name aws-waf-logs-edge --query DeliveryStreamDescription.DeliveryStreamStatus)" = ACTIVE ]; do sleep 1; done
  run cloudwatch put-metric-stream --name all-metrics --firehose-arn "$edge" --role-arn "$CLICKS_ROLE" --output-format json
  seed_edge_guard "$edge"
}

seen() { echo "{\"SampledRequestsEnabled\":false,\"CloudWatchMetricsEnabled\":false,\"MetricName\":\"$1\"}"; }

# CloudFront only takes web ACLs with the scope CLOUDFRONT.
seed_edge_guard() {
  local acl site
  cat > "$TMP/edge-rules.json" <<J
[{"Name":"only-us","Priority":0,"Action":{"Block":{}},"VisibilityConfig":$(seen only-us),
  "Statement":{"NotStatement":{"Statement":{"ByteMatchStatement":{"SearchString":"CANARY-70-b9Tk2","PositionalConstraint":"EXACTLY",
   "FieldToMatch":{"SingleHeader":{"Name":"x-origin"}},"TextTransformations":[{"Priority":0,"Type":"NONE"}]}}}}}]
J
  acl=$(get wafv2 create-web-acl --name edge-guard --scope CLOUDFRONT --default-action 'Allow={}' --visibility-config "$(seen edge)" \
    --cli-binary-format raw-in-base64-out --rules "file://$TMP/edge-rules.json" --query Summary.ARN)
  run wafv2 put-logging-configuration --logging-configuration "ResourceArn=$acl,LogDestinationConfigs=$1"
  site=$(get cloudfront list-distributions --query 'DistributionList.Items[0].Id')
  run cloudfront associate-distribution-web-acl --id "$site" --web-acl-arn "$acl"
}

# A certificate for the sign-in page, a user pool, and a door in the load balancer that asks people to sign in.
seed_people() {
  local pool pool_arn app cert role guests
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$TMP/login-key.pem" -out "$TMP/login.pem" \
    -subj /CN=login.example.com -addext subjectAltName=DNS:login.example.com 2>/dev/null
  cert=$(get acm import-certificate --certificate "fileb://$TMP/login.pem" --private-key "fileb://$TMP/login-key.pem" --query CertificateArn)
  pool=$(get cognito-idp create-user-pool --pool-name people --lambda-config "PostConfirmation=$SORTER" \
    --user-pool-tags note=${AK}CANARY71A7Q2M9XK --query UserPool.Id)
  pool_arn=arn:aws:cognito-idp:$ARN:userpool/$pool
  run cognito-idp create-user-pool-domain --user-pool-id "$pool" --domain login.example.com --custom-domain-config "CertificateArn=$cert"
  run cognito-idp create-identity-provider --user-pool-id "$pool" --provider-name Google --provider-type Google \
    --provider-details client_id=shop,client_secret=CANARY-73-v6Bd1,authorize_scopes=openid --attribute-mapping email=email
  app=$(get cognito-idp create-user-pool-client --user-pool-id "$pool" --client-name shop-web --client-secret CANARY72m4Rj7CANARY72m4Rj7 \
    --allowed-o-auth-flows code --allowed-o-auth-scopes openid --allowed-o-auth-flows-user-pool-client \
    --callback-urls https://login.example.com/oauth2/idpresponse --supported-identity-providers COGNITO Google --query UserPoolClient.ClientId)
  run cognito-idp admin-create-user --user-pool-id "$pool" --username CANARY-74-s2Gx5 --message-action SUPPRESS
  run cognito-idp set-log-delivery-configuration --user-pool-id "$pool" --log-configurations \
    "LogLevel=ERROR,EventSource=userNotification,CloudWatchLogsConfiguration={LogGroupArn=arn:aws:logs:$ARN:log-group:/clicks/errors}"
  run elbv2 create-listener --load-balancer-arn "$LB" --protocol HTTPS --port 443 --certificates "CertificateArn=$cert" --default-actions \
    "[{\"Type\":\"authenticate-cognito\",\"Order\":1,\"AuthenticateCognitoConfig\":{\"UserPoolArn\":\"$pool_arn\",\"UserPoolClientId\":\"$app\",\"UserPoolDomain\":\"login.example.com\"}},
      {\"Type\":\"forward\",\"Order\":2,\"TargetGroupArn\":\"$TG\"}]"
  guests=$(get cognito-identity create-identity-pool --identity-pool-name visitors --no-allow-unauthenticated-identities \
    --supported-login-providers "api.twitter.com=shop;CANARY-75-z8Np3" \
    --cognito-identity-providers "ProviderName=cognito-idp.us-east-1.amazonaws.com/$pool,ClientId=$app" --query IdentityPoolId)
  # AWS only takes a role that names the identity pool.
  role=$(get iam create-role --role-name people-role --assume-role-policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Federated\":\"cognito-identity.amazonaws.com\"},\"Action\":\"sts:AssumeRoleWithWebIdentity\",
      \"Condition\":{\"StringEquals\":{\"cognito-identity.amazonaws.com:aud\":\"$guests\"}}}]}" --query Role.Arn)
  run cognito-identity set-identity-pool-roles --identity-pool-id "$guests" --roles "authenticated=$role"
  seed_shop_guard "$pool_arn"
}

seed_shop_guard() {
  local offices paths limits acl thing
  offices=$(get wafv2 create-ip-set --name offices --scope REGIONAL --ip-address-version IPV4 --addresses 192.0.2.0/24 --query Summary.ARN)
  paths=$(get wafv2 create-regex-pattern-set --name old-paths --scope REGIONAL \
    --regular-expression-list RegexString=CANARY-76-f7Ws0 --query Summary.ARN)
  cat > "$TMP/limits.json" <<J
[{"Name":"offices","Priority":0,"Action":{"Allow":{}},"VisibilityConfig":$(seen offices),"Statement":{"IPSetReferenceStatement":{"ARN":"$offices"}}}]
J
  limits=$(get wafv2 create-rule-group --name who-gets-in --scope REGIONAL --capacity 10 --visibility-config "$(seen limits)" \
    --rules "file://$TMP/limits.json" --tags Key=note,Value=${AK}CANARY77A7Q2M9XK --query Summary.ARN)
  cat > "$TMP/shop-rules.json" <<J
[{"Name":"group","Priority":0,"OverrideAction":{"None":{}},"VisibilityConfig":$(seen group),"Statement":{"RuleGroupReferenceStatement":{"ARN":"$limits"}}},
 {"Name":"paths","Priority":1,"Action":{"Block":{}},"VisibilityConfig":$(seen paths),
  "Statement":{"RegexPatternSetReferenceStatement":{"ARN":"$paths","FieldToMatch":{"UriPath":{}},"TextTransformations":[{"Priority":0,"Type":"NONE"}]}}},
 {"Name":"key","Priority":2,"Action":{"Count":{"CustomRequestHandling":{"InsertHeaders":[{"Name":"x-key","Value":"CANARY-78-t4Jb8"}]}}},"VisibilityConfig":$(seen key),
  "Statement":{"RegexMatchStatement":{"RegexString":"CANARY-79-y1Kc5","FieldToMatch":{"UriPath":{}},"TextTransformations":[{"Priority":0,"Type":"NONE"}]}}}]
J
  acl=$(get wafv2 create-web-acl --name shop-guard --scope REGIONAL --default-action 'Allow={}' --visibility-config "$(seen shop)" \
    --rules "file://$TMP/shop-rules.json" --query Summary.ARN)
  run logs create-log-group --log-group-name aws-waf-logs-shop
  run wafv2 put-logging-configuration --logging-configuration \
    "ResourceArn=$acl,LogDestinationConfigs=arn:aws:logs:$ARN:log-group:aws-waf-logs-shop"
  for thing in "$LB" "arn:aws:apigateway:us-east-1::/restapis/$SHOP/stages/prod" "$1"; do
    run wafv2 associate-web-acl --web-acl-arn "$acl" --resource-arn "$thing"
  done
}

seed_all stream scaled_service scaled_table alarms schedule deliveries people
