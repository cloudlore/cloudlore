# Sourced by seed.sh. Adds eks, ecr, autoscaling, elasticache, secretsmanager, ssm, logs and
# cloudformation. testdata/answers/b.toml describes the result.
# Everything here uses a key, a role, a security group and a target group of its own, so that the
# answers to the 10 questions in testdata/answers.toml stay the same.

# CloudWatch Logs only takes a key whose policy names it.
TOOLS_KEY=$(get kms create-key --description "Key of the tools" --query KeyMetadata.Arn --policy \
  "{\"Version\":\"2012-10-17\",\"Statement\":[
   {\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::$ACCOUNT:root\"},\"Action\":\"kms:*\",\"Resource\":\"*\"},
   {\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"logs.us-east-1.amazonaws.com\"},\"Action\":\"kms:*\",\"Resource\":\"*\"}]}")
run kms create-alias --alias-name alias/tools --target-key-id "$TOOLS_KEY"
TOOLS_ROLE=$(get iam create-role --role-name tools-role --assume-role-policy-document \
  "$(trust '{"Service":["eks.amazonaws.com","ec2.amazonaws.com","autoscaling.amazonaws.com","lambda.amazonaws.com","eks-fargate-pods.amazonaws.com","pods.eks.amazonaws.com"]}')" --query Role.Arn)
# Auto Scaling sends a test message to the queue as soon as it gets one.
run iam put-role-policy --role-name tools-role --policy-name send --policy-document \
  "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sqs:SendMessage\",\"sqs:GetQueueUrl\"],\"Resource\":\"arn:aws:sqs:$ARN:audit-log\"}]}"
TOOLS_SG=$(sg tools-sg "Tools")

# A function that changes the secret and receives log messages.
printf 'def handler(event, context):\n    return "ok"\n' > "$TMP/tools.py"
(cd "$TMP" && zip -q tools.zip tools.py)
TOOLS_FN=$(get lambda create-function --function-name tools --runtime python3.13 --handler tools.handler \
  --role "$TOOLS_ROLE" --zip-file "fileb://$TMP/tools.zip" --query FunctionArn)

seed_secrets() {
  local secret
  run lambda add-permission --function-name tools --statement-id secrets --action lambda:InvokeFunction \
    --principal secretsmanager.amazonaws.com
  secret=$(get secretsmanager create-secret --name tools/login --kms-key-id "$TOOLS_KEY" \
    --description "Login ${AK}CANARY41A7Q2M9XK" --secret-string CANARY-40-r6Yd2 --query ARN)
  run secretsmanager put-resource-policy --secret-id "$secret" --resource-policy \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$TOOLS_ROLE\"},\"Action\":\"secretsmanager:GetSecretValue\",\"Resource\":\"*\"}]}"
  aws lambda wait function-active-v2 --function-name tools
  run secretsmanager rotate-secret --secret-id "$secret" --rotation-lambda-arn "$TOOLS_FN" \
    --rotation-rules AutomaticallyAfterDays=30 --no-rotate-immediately
}

seed_parameters() {
  run ssm put-parameter --name /tools/password --type SecureString --key-id "$TOOLS_KEY" --value CANARY-42-w9Hf3 \
    --description "Login ${AK}CANARY44A7Q2M9XK"
  run ssm put-parameter --name /tools/mode --type String --value CANARY-43-b7Jk1
}

seed_logs() {
  run logs create-log-group --log-group-name /tools/app --kms-key-id "$TOOLS_KEY" --tags note=${AK}CANARY46A7Q2M9XK
  run logs put-retention-policy --log-group-name /tools/app --retention-in-days 14
  run logs create-log-stream --log-group-name /tools/app --log-stream-name one
  run logs put-log-events --log-group-name /tools/app --log-stream-name one \
    --log-events "timestamp=$(date +%s)000,message=CANARY-45-n2Xs8"
  run logs put-metric-filter --log-group-name /tools/app --filter-name errors --filter-pattern ERROR \
    --metric-transformations metricName=errors,metricNamespace=tools,metricValue=1
  run lambda add-permission --function-name tools --statement-id logs --action lambda:InvokeFunction \
    --principal logs.amazonaws.com
  run logs put-subscription-filter --log-group-name /tools/app --filter-name to-tools --filter-pattern ERROR \
    --destination-arn "$TOOLS_FN"
}

seed_registry() {
  local login
  run ecr create-repository --repository-name tools/app --image-scanning-configuration scanOnPush=true \
    --encryption-configuration "encryptionType=KMS,kmsKey=$TOOLS_KEY" --tags Key=note,Value=${AK}CANARY47A7Q2M9XK
  run ecr set-repository-policy --repository-name tools/app --policy-text \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"$TOOLS_ROLE\"},\"Action\":\"ecr:BatchGetImage\"}]}"
  login=$(get secretsmanager create-secret --name ecr-pullthroughcache/hub --secret-string CANARY-48-c5Lp4 --query ARN)
  run ecr create-pull-through-cache-rule --ecr-repository-prefix hub --upstream-registry-url registry-1.docker.io \
    --credential-arn "$login"
}

# The group is empty, so that it starts no servers.
seed_servers() {
  local target
  run iam create-instance-profile --instance-profile-name tools-profile
  run iam add-role-to-instance-profile --instance-profile-name tools-profile --role-name tools-role
  run ec2 create-launch-template --launch-template-name tools-template --launch-template-data \
    "{\"ImageId\":\"$AMI\",\"InstanceType\":\"t3.micro\",\"SecurityGroupIds\":[\"$TOOLS_SG\"],\"IamInstanceProfile\":{\"Name\":\"tools-profile\"}}"
  target=$(get elbv2 create-target-group --name tools --protocol HTTP --port 80 --vpc-id "$VPC" --query 'TargetGroups[0].TargetGroupArn')
  run autoscaling create-auto-scaling-group --auto-scaling-group-name tools --min-size 0 --max-size 2 --desired-capacity 0 \
    --launch-template 'LaunchTemplateName=tools-template,Version=$Latest' --vpc-zone-identifier "$SUB_A,$SUB_B" \
    --target-group-arns "$target" --tags Key=note,Value=${AK}CANARY50A7Q2M9XK,PropagateAtLaunch=false \
    Key=password,Value=CANARY-49-tagvalue,PropagateAtLaunch=false
  run autoscaling put-lifecycle-hook --auto-scaling-group-name tools --lifecycle-hook-name start \
    --lifecycle-transition autoscaling:EC2_INSTANCE_LAUNCHING --notification-target-arn "arn:aws:sqs:$ARN:audit-log" \
    --role-arn "$TOOLS_ROLE" --notification-metadata CANARY-51-g8Vt6
  run autoscaling put-scaling-policy --auto-scaling-group-name tools --policy-name cpu --policy-type TargetTrackingScaling \
    --target-tracking-configuration 'PredefinedMetricSpecification={PredefinedMetricType=ASGAverageCPUUtilization},TargetValue=50'
  run autoscaling put-scheduled-update-group-action --auto-scaling-group-name tools --scheduled-action-name night \
    --recurrence "0 22 * * *" --min-size 0 --max-size 0
}

seed_caches() {
  run elasticache create-cache-subnet-group --cache-subnet-group-name tools --cache-subnet-group-description Tools \
    --subnet-ids "$SUB_A" "$SUB_B"
  run elasticache create-replication-group --replication-group-id tools --replication-group-description Tools \
    --engine valkey --cache-node-type cache.t3.micro --num-cache-clusters 1 --cache-subnet-group-name tools \
    --security-group-ids "$TOOLS_SG" --transit-encryption-enabled --at-rest-encryption-enabled --kms-key-id "$TOOLS_KEY" \
    --auth-token CANARY-52-authtoken-h4Bq9 --tags Key=note,Value=${AK}CANARY53A7Q2M9XK
  run elasticache create-serverless-cache --serverless-cache-name tools-small --engine valkey \
    --subnet-ids "$SUB_A" "$SUB_B" --security-group-ids "$TOOLS_SG" --kms-key-id "$TOOLS_KEY"
}

# The template, a parameter and an output each hold a secret.
seed_stack() {
  cat > "$TMP/stack.json" <<J
{"Description":"Login ${AK}CANARY57A7Q2M9XK","Metadata":{"note":"CANARY-54-template"},
 "Parameters":{"Login":{"Type":"String"}},
 "Resources":{
  "Logs":{"Type":"AWS::Logs::LogGroup","Properties":{"LogGroupName":"/tools/stack","RetentionInDays":7}},
  "Secret":{"Type":"AWS::SecretsManager::Secret","Properties":{"Name":"tools/stack","SecretString":{"Ref":"Login"}}}},
 "Outputs":{"Address":{"Value":{"Fn::Sub":"https://user:\${Login}@example.com"}},"Plain":{"Value":"CANARY-56-output"}}}
J
  run cloudformation create-stack --stack-name tools --template-body "file://$TMP/stack.json" \
    --parameters ParameterKey=Login,ParameterValue=CANARY-55-param
  aws cloudformation wait stack-create-complete --stack-name tools
}

# Fargate only takes subnets without a route to the internet.
seed_cluster() {
  local private table
  private=$(subnet private-a 10.0.3.0/24 us-east-1a)
  table=$(get ec2 create-route-table --vpc-id "$VPC" --query RouteTable.RouteTableId)
  run ec2 associate-route-table --route-table-id "$table" --subnet-id "$private"
  run eks create-cluster --name tools --role-arn "$TOOLS_ROLE" --access-config authenticationMode=API \
    --resources-vpc-config "subnetIds=$SUB_A,$SUB_B,securityGroupIds=$TOOLS_SG" \
    --encryption-config "resources=secrets,provider={keyArn=$TOOLS_KEY}" --tags note=${AK}CANARY59A7Q2M9XK
  aws eks wait cluster-active --name tools
  run eks create-nodegroup --cluster-name tools --nodegroup-name workers --node-role "$TOOLS_ROLE" --subnets "$SUB_A" \
    --scaling-config minSize=0,maxSize=1,desiredSize=0
  run eks create-addon --cluster-name tools --addon-name coredns --service-account-role-arn "$TOOLS_ROLE" \
    --configuration-values '{"podAnnotations":{"note":"CANARY-58-addon"}}'
  run eks create-fargate-profile --cluster-name tools --fargate-profile-name jobs --pod-execution-role-arn "$TOOLS_ROLE" \
    --subnets "$private" --selectors namespace=jobs
  run eks create-access-entry --cluster-name tools --principal-arn "$TOOLS_ROLE" --kubernetes-groups viewers
  run eks associate-access-policy --cluster-name tools --principal-arn "$TOOLS_ROLE" --access-scope type=cluster \
    --policy-arn arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy
  run eks create-pod-identity-association --cluster-name tools --namespace jobs --service-account runner --role-arn "$TOOLS_ROLE"
}

# None of these needs another one, so they run at the same time. An error in any of them counts.
seeding=()
for part in secrets parameters logs registry servers caches stack cluster; do
  "seed_$part" & seeding+=($!)
done
for part in "${seeding[@]}"; do
  # Without this, the others would go on after an error, maybe in the next emulator.
  wait "$part" || { kill "${seeding[@]}" 2>/dev/null; exit 1; }
done
