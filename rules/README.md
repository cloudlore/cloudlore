# Rules

TOML files that tell cloudlore what to call, link and hide.

**Only the owner sets `approved = true` in `allowlist/`.** A new entry starts with `approved = false`. The code refuses the calls on its deny list even when they are approved.

## Folders

One file per service in each folder. WAF has a second plan, `wafv2-cloudfront.toml`, because AWS keeps what is for CloudFront apart. They are built into the binary, so they cannot go missing on a user's machine.

| Folder | Holds |
|---|---|
| `rules/allowlist/` | Calls that may be sent, with `approved`, a note on what each returns, and the address for REST services |
| `rules/plan/` | List and detail calls, and where each input comes from |
| `rules/links/` | Which field means which kind of link, such as `Role` on a Lambda function means `assumes_role` |
| `rules/sensitive/` | Fields to hide that AWS does not mark, and reviewed exceptions |
| `rules/summary/` | The few settings of each type that go into `summary.md` |
| `rules/fixes/` | Manual fixes, each with a reason: names of types that are not collected, ARNs that say something wrong, inputs that a plan leaves out on purpose, and fields that `diff` leaves out. |

Link rules can do a little more than name a field:

- `names` looks a resource up by its name and type, also in another service. `or_names` has more types to try. If several resources have the name, the link says so and leads to none of them.
- `reverse` turns the link around, for settings that are stored at the target. If the other end was not collected, the link stays on the resource that has the setting, as `used_by`.
- `detail` copies the fields next to it, such as the actions of a policy statement.
- `note` says what the link is for, such as the role that ECS uses to start containers.
- `strip` removes a fixed start before the lookup. `when` applies a rule only if another field has a given value, or the ARN of the resource itself with `{arn}`. `if_found` drops the link if the target was not collected.
- `**` in a field stands for any fields in between, also none, such as in `GetWebACL.WebACL.**.SearchString`. WAF puts rules into rules, and Firehose has the same setting in every kind of destination. `**[key=value]` only goes on at the places where that field has that value. It works in `rules/sensitive/` too, without the filter. If a type can have itself inside, a hide rule needs it, or the check fails.
- `with` fills `{with}` in `arn` from another setting near the field. An alarm names the cluster and the service apart, and only both together are one service. `or_arn` is the ARN if the other setting is missing. An ARN has `{region}`, or a fixed region if the service is global.
- `{name}` in `arn` is the name of the resource that has the field. `{parent}` is the end of the ARN of what it was listed for. AWS names some log groups after these two, such as the one of a stage. Such a rule reads the setting that turns the logs on, so there is no link without it.
- `named_by` finds a resource by one of its settings and not by its name. An alarm has the name that a web ACL uses for its metrics. `arn` is then the text to compare with.
- `below` finds a resource by the start of a path, such as the pull-through cache rule for an image. The other resource needs a ref that ends in `/`.
- `split` reads one text with several IDs, separated by commas. Other rules never split, because a role name can have a comma.
- `parent_link`, in a plan, links something to the resource it was listed for, such as a stage to its API.

An address matches in any case, with a dot at the end or with `dualstack.` in front. Addresses of S3, SQS and Cognito user pools can also have the name in the path, as in `s3.amazonaws.com/NAME`. A name, ID or address that two resources share leads to neither.

In a plan, `refs` lists other ways to write a resource, such as its ID or address. Each is a field of the answer, or a text with `{name}`, `{region}` or `{account}`. A detail call only takes the path of a field there. `after` takes an input from the answer of an earlier detail call for the same resource, and `has_more` names a field that says that AWS has more than it gave.

Link rules are expected for every service. They are counted separately from manual fixes, because only the fixes show where AWS's API models were not enough.

## How calls are chained

Many read calls need an ID that another call returns. `cloudlore-plan` works this out from the API models in these steps.

1. **Filter.** Only calls on the reviewed allowlist are considered. Everything else is ignored, whatever its name.
2. **Start** with the calls that need no input.
3. **Match** each required input to the output of a call we can already make, trying the most reliable rule first:
   1. The input and output have the same specific type in the model, such as `RoleName`.
   2. They have the same specific name, such as `VpcId`. Generic names such as `Id` or `Name` never count.
   3. They refer to the same thing, such as `cluster` and `clusterArns`.
   4. The input accepts any ARN from the service, as most tag calls do. It then gets every ARN found so far.
4. **Repeat** until nothing new can be matched.
5. **Record the rest.** Calls that cannot be matched go into the manual fixes file or `COVERAGE.md`.

The result is a call plan that is generated once per model version, reviewed by a person and shipped with the tool. Users never run a plan that nobody has reviewed.
