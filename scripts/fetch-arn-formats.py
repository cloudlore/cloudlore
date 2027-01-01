#!/usr/bin/env python3
"""Writes crates/cloudlore-plan/arn-formats.json: what the ARNs of each service look like.

The source is AWS's public service reference. This does not contact an AWS account. AWS does not
number its versions, so the result is kept in the project. Run this again when a plan needs a type
that is not in there, and look at the difference.
"""
import json
import pathlib
import subprocess

SERVICES = """acm apigateway application-autoscaling autoscaling cloudformation cloudfront cloudwatch
cognito-identity cognito-idp dynamodb ec2 ecr ecs eks elasticache elasticfilesystem
elasticloadbalancing events firehose iam kinesis kms lambda logs rds route53 s3 scheduler
secretsmanager sns sqs ssm states wafv2""".split()

found = {}
for service in SERVICES:
    url = f"https://servicereference.us-east-1.amazonaws.com/v1/{service}/{service}.json"
    curl = ["curl", "--fail", "--silent", "--show-error", "--max-time", "60", url]
    resources = json.loads(subprocess.run(curl, check=True, capture_output=True).stdout)["Resources"]
    found[service] = sorted({arn for one in resources for arn in one.get("ARNFormats", [])})
    assert found[service], f"no ARNs for {service}"
file = pathlib.Path(__file__).parent.parent / "crates/cloudlore-plan/arn-formats.json"
file.write_text(json.dumps(found, indent=1) + "\n")
print(f"Saved the ARNs of {len(found)} services in {file.name}")
