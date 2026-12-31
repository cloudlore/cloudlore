# Sourced by seed.sh. Topics, events, state machines, APIs, certificates, DNS and CloudFront.
# testdata/answers/a.toml describes the result.
WORKER=arn:aws:lambda:$ARN:function:worker
WORKER_URI=arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/$WORKER/invocations
# A key of its own, so that the list of what alias/main encrypts stays the same.
cat > "$TMP/key.json" <<J
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::$ACCOUNT:root"},"Action":"kms:*","Resource":"*"},
 {"Effect":"Allow","Principal":{"Service":["sns.amazonaws.com","events.amazonaws.com"]},
  "Action":["kms:Decrypt","kms:GenerateDataKey","kms:DescribeKey"],"Resource":"*"}]}
J
EVENTS_KEY=$(get kms create-key --description "Key for topics and events" --policy "file://$TMP/key.json" --query KeyMetadata.Arn)
run kms create-alias --alias-name alias/events --target-key-id "$EVENTS_KEY"
FLOW_ROLE=$(get iam create-role --role-name flow-role \
  --assume-role-policy-document "$(trust '{"Service":["states.amazonaws.com","events.amazonaws.com","apigateway.amazonaws.com"]}')" --query Role.Arn)

# --- SNS
ALERTS=$(get sns create-topic --name alerts --attributes "KmsMasterKeyId=$EVENTS_KEY" \
  --tags Key=note,Value=${AK}CANARY39A7Q2M9XK --query TopicArn)
subscribe() { run sns subscribe --topic-arn "$ALERTS" --protocol "$1" --notification-endpoint "$2"; }
subscribe sqs "arn:aws:sqs:$ARN:jobs"
subscribe lambda "$WORKER"
subscribe email CANARY-20-f4Wn7@example.com
subscribe https https://hooks.example.com/CANARY-21-k8Zr2

# --- EventBridge. "nightly" is on the default bus, "order-created" on a bus of its own.
run events create-event-bus --name orders --kms-key-identifier "$EVENTS_KEY" \
  --dead-letter-config "Arn=arn:aws:sqs:$ARN:jobs-dlq"
run events put-rule --name nightly --schedule-expression "cron(0 3 * * ? *)" --description "Starts the worker"
run events put-targets --rule nightly --targets \
  "[{\"Id\":\"worker\",\"Arn\":\"$WORKER\",\"Input\":\"{\\\"token\\\":\\\"CANARY-22-b6Xt3\\\"}\"}]"
CHAT=$(get events create-connection --name chat --authorization-type API_KEY \
  --auth-parameters "ApiKeyAuthParameters={ApiKeyName=x-key,ApiKeyValue=CANARY-23-j9Lp5}" --query ConnectionArn)
CHAT_API=$(get events create-api-destination --name chat --connection-arn "$CHAT" --http-method POST \
  --invocation-endpoint https://hooks.example.com/CANARY-24-d2Vm8 --query ApiDestinationArn)
run events put-rule --name order-created --event-bus-name orders --event-pattern '{"source":["shop"],"detail-type":["OrderCreated"]}'
cat > "$TMP/targets.json" <<J
[{"Id":"jobs","Arn":"arn:aws:sqs:$ARN:jobs","DeadLetterConfig":{"Arn":"arn:aws:sqs:$ARN:jobs-dlq"},
  "InputTransformer":{"InputPathsMap":{"id":"\$.detail.id"},"InputTemplate":"{\"id\":<id>,\"key\":\"CANARY-25-s7Hc4\"}"}},
 {"Id":"chat","Arn":"$CHAT_API","RoleArn":"$FLOW_ROLE",
  "HttpParameters":{"HeaderParameters":{"x-secret":"CANARY-26-y3Qk9"}}}]
J
run events put-targets --event-bus-name orders --rule order-created --targets "file://$TMP/targets.json"

# --- Step Functions
cat > "$TMP/flow.json" <<J
{"StartAt":"Work","States":{
 "Work":{"Type":"Task","Resource":"$WORKER","Parameters":{"token":"CANARY-27-g5Rd6"},"Next":"Queue"},
 "Queue":{"Type":"Task","Resource":"arn:aws:states:::sqs:sendMessage","Parameters":{"QueueUrl":"$JOBS","MessageBody":"x"},"End":true}}}
J
FLOW=$(get stepfunctions create-state-machine --name order-flow --role-arn "$FLOW_ROLE" \
  --definition "file://$TMP/flow.json" --query stateMachineArn)
run stepfunctions start-execution --state-machine-arn "$FLOW" --input '{"note":"CANARY-28-m1Tb7"}'
run stepfunctions create-activity --name approve

# --- ACM. Imported, because a requested one is only issued for a domain that we own.
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$TMP/key.pem" -out "$TMP/cert.pem" \
  -subj /CN=www.example.com -addext subjectAltName=DNS:www.example.com,DNS:api.example.com 2>/dev/null
CERT=$(get acm import-certificate --certificate "fileb://$TMP/cert.pem" --private-key "fileb://$TMP/key.pem" --query CertificateArn)

# --- REST API
SHOP=$(get apigateway create-rest-api --name shop --query id)
ROOT_PATH=$(get apigateway get-resources --rest-api-id "$SHOP" --query 'items[0].id')
run apigateway put-method --rest-api-id "$SHOP" --resource-id "$ROOT_PATH" --http-method GET --authorization-type NONE \
  --request-parameters method.request.header.x=false
cat > "$TMP/integration.json" <<J
{"restApiId":"$SHOP","resourceId":"$ROOT_PATH","httpMethod":"GET","type":"AWS","integrationHttpMethod":"POST","uri":"$WORKER_URI",
 "requestParameters":{"integration.request.header.x-secret":"'CANARY-29-w8Fs3'"},
 "requestTemplates":{"application/json":"{\"key\":\"CANARY-30-c4Jv2\"}"}}
J
run apigateway put-integration --cli-input-json "file://$TMP/integration.json"
run apigateway create-deployment --rest-api-id "$SHOP" --stage-name prod --variables token=CANARY-31-n6Yg9
run apigateway create-api-key --name partner --value CANARY-32-r2Dk5-0123456789 --enabled

# --- HTTP API, with a domain and a connection into the network
ORDERS=$(get apigatewayv2 create-api --name orders-api --protocol-type HTTP --query ApiId)
INTEGRATION=$(get apigatewayv2 create-integration --api-id "$ORDERS" --integration-type AWS_PROXY --integration-uri "$WORKER" \
  --payload-format-version 2.0 --request-parameters '{"append:header.x-secret":"CANARY-33-h7Bn4"}' --query IntegrationId)
run apigatewayv2 create-route --api-id "$ORDERS" --route-key "GET /orders" --target "integrations/$INTEGRATION"
# The same name as the stage of the REST API.
run apigatewayv2 create-stage --api-id "$ORDERS" --stage-name prod --stage-variables token=CANARY-34-z5Pw8
run apigatewayv2 create-domain-name --domain-name api.example.com \
  --domain-name-configurations "CertificateArn=$CERT,EndpointType=REGIONAL,SecurityPolicy=TLS_1_2"
run apigatewayv2 create-api-mapping --domain-name api.example.com --api-id "$ORDERS" --stage prod
run apigatewayv2 create-vpc-link --name inside --subnet-ids "$SUB_A" --security-group-ids "$LB_SG"

# --- CloudFront. Address of the bucket and of the load balancer as origins.
# The emulator answers 127.0.0.1. emulator-fixes.py gives these the kind of name that AWS does.
LB_HOST=web-123.us-east-1.elb.amazonaws.com
API_HOST=d-abc123.execute-api.us-east-1.amazonaws.com
CDN_HOST=d111111abcdef8.cloudfront.net
cat > "$TMP/cdn.json" <<J
{"CallerReference":"a","Comment":"CANARY-37-t3Gx6","Enabled":true,"Aliases":{"Quantity":1,"Items":["www.example.com"]},
 "ViewerCertificate":{"ACMCertificateArn":"$CERT","SSLSupportMethod":"sni-only","MinimumProtocolVersion":"TLSv1.2_2021"},
 "Origins":{"Quantity":2,"Items":[
  {"Id":"site","DomainName":"website-cloudlore.s3.us-east-1.amazonaws.com","S3OriginConfig":{"OriginAccessIdentity":""}},
  {"Id":"web","DomainName":"$LB_HOST",
   "CustomHeaders":{"Quantity":1,"Items":[{"HeaderName":"x-secret","HeaderValue":"CANARY-36-q9Mz1"}]},
   "CustomOriginConfig":{"HTTPPort":80,"HTTPSPort":443,"OriginProtocolPolicy":"http-only"}}]},
 "DefaultCacheBehavior":{"TargetOriginId":"site","ViewerProtocolPolicy":"redirect-to-https",
  "CachePolicyId":"658327ea-f89d-4fab-a63d-7e88639e58f6"}}
J
run cloudfront create-distribution --distribution-config "file://$TMP/cdn.json"

# --- Route 53. One public zone, and one that only the network can see.
ZONE=$(get route53 create-hosted-zone --name example.com --caller-reference public --query HostedZone.Id)
alias_to() { echo "{\"Action\":\"CREATE\",\"ResourceRecordSet\":{\"Name\":\"$1.example.com\",\"Type\":\"A\",\"AliasTarget\":{\"HostedZoneId\":\"$2\",\"DNSName\":\"$3\",\"EvaluateTargetHealth\":false}}}"; }
cat > "$TMP/records.json" <<J
{"Changes":[
 $(alias_to shop Z35SXDOTRQ7X7K "dualstack.$LB_HOST"),
 $(alias_to www Z2FDTNDATAQYW2 "$CDN_HOST"),
 {"Action":"CREATE","ResourceRecordSet":{"Name":"api.example.com","Type":"CNAME","TTL":300,"ResourceRecords":[{"Value":"$API_HOST"}]}},
 {"Action":"CREATE","ResourceRecordSet":{"Name":"example.com","Type":"TXT","TTL":300,"ResourceRecords":[{"Value":"\"verify=CANARY-35-l8Ck2\""}]}}]}
J
run route53 change-resource-record-sets --hosted-zone-id "$ZONE" --change-batch "file://$TMP/records.json"
run route53 change-tags-for-resource --resource-type hostedzone --resource-id "${ZONE##*/}" \
  --add-tags Key=note,Value=${AK}CANARY38A7Q2M9XK
run route53 create-hosted-zone --name inside.example --caller-reference private \
  --hosted-zone-config PrivateZone=true --vpc "VPCRegion=us-east-1,VPCId=$VPC"
