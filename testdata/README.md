# Test data

- `answers.toml`: what `scripts/seed.sh` creates, and the correct answers. Written by hand.
- `answers/a.toml`, `answers/b.toml` and `answers/c.toml`: the same for the files with these names in `scripts/seed/`.
- `answers/aws.toml`: what AWS makes by itself next to that. The emulator test fails on any resource or link that none of these files has.
- `links.toml`: for every link rule, a value in that field and the link it must give. Written by hand. A rule without an entry fails the test.
- `plan-mistakes.toml`: mistakes in the plans that `scripts/check-plan.sh` must refuse. `scripts/check-plan-mistakes.py` makes each one in a copy.

## Recorded or handwritten responses

`scripts/emulator-fixes.py` corrects these answers of the emulator on the way:

- **`rds:DescribeDBInstances`:** every database has the address `127.0.0.1`. AWS gives each its own name, such as `orders-db.abc123.us-east-1.rds.amazonaws.com`.
- **`elasticloadbalancing:DescribeTags`:** the default rule of a listener is "not found". The corrected answer says that it has no tags. When several are asked for at once, the error stays, and cloudlore asks for each one again.
- **`rds:ListTagsForResource`:** the subnet group `default` is on the list, but "not found" when asked for its tags. The corrected answer says that it has no tags. AWS's own announcement says that DB subnet groups can have tags. Nobody has checked this one on a real account.
- **Load balancers, API Gateway domains and CloudFront:** their addresses are `127.0.0.1`, or that with a port. The corrected answers have an address like the one AWS gives.
- **`kms:GetKeyPolicy`:** the policy name `AWS_RAM` is "invalid". The corrected answer is `NotFoundException`. AWS's own description of the call says that a key without this policy gives it. With another error, the call shows up as a gap.
- **`sqs`:** queue addresses hold the port of the corrections, which changes with every run. The corrected answer has the port of the emulator.

## Known differences from AWS

- Several services return the resources of `us-east-1` in every other region too, and asking makes default internet gateways. So the emulator cannot show that a sync of several regions is right. `crates/cloudlore-cli/tests/it/regions.rs` tests that against our own stand-in.
- `sqs` queue addresses start with the emulator's own address, not `https://sqs.us-east-1.amazonaws.com`.
- The emulator never denies requests signed with its own keys.
