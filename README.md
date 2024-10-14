# terraform-guardrails

OPA/Rego policies that gate Terraform plans in CI. Run them with
[conftest](https://www.conftest.dev/) against `terraform show -json` output, or
drop in the bundled GitHub Action, and a plan that opens SSH to the internet,
hands out `iam:PassRole` on `*` or ships an unencrypted database fails before
anyone runs `apply`.

```
FAIL - tfplan.json - main - [NET_001/HIGH] aws_security_group.bastion: ingress from 0.0.0.0/0 allows port 22 (SSH). Fix: restrict the source CIDR to a VPN or bastion range, or use SSM Session Manager instead of opening the port.
FAIL - tfplan.json - main - [RDS_002/CRITICAL] aws_db_instance.orders: database is publicly accessible. Fix: set publicly_accessible = false and reach the database through private subnets.
```

Every message names the rule, the severity, the exact resource address and the fix.

## Why plan JSON

Checking HCL misses most of what matters: module inputs, `count`/`for_each`,
variables and provider `default_tags` are only resolved in the plan. Checking
the plan means the policy sees what Terraform is about to do, including resources
created inside third-party modules.

Values that are unknown until apply are handled deliberately. Where the secure
setting has to be explicit (`storage_encrypted`, `encrypted`, EKS
`public_access_cidrs`), "unknown" fails. Where the value cannot be judged at plan
time (a policy document built from an apply-time ARN), the resource is skipped.

## Rule catalog

| ID | Severity | Resources | Rule |
| --- | --- | --- | --- |
| `S3_001` | HIGH | `aws_s3_bucket`, `aws_s3_bucket_acl` | No public canned ACL (`public-read`, `public-read-write`, `authenticated-read`) and no grants to AllUsers/AuthenticatedUsers. |
| `S3_002` | HIGH | `aws_s3_bucket`, `aws_s3_bucket_public_access_block` | Every bucket has a public access block, with all four flags `true`. |
| `S3_003` | MEDIUM | `aws_s3_bucket` | Every bucket declares default server-side encryption (`aws_s3_bucket_server_side_encryption_configuration` or the legacy inline block). |
| `IAM_001` | CRITICAL | `aws_iam_policy`, `aws_iam_{role,user,group}_policy`, `aws_iam_role.inline_policy` | No `Allow` statement with `Action: "*"`. |
| `IAM_002` | MEDIUM | same | No `Allow` statement with `Resource: "*"`. |
| `IAM_003` | CRITICAL | same | No `iam:PassRole` (or a wildcard covering it, such as `iam:*`) on `Resource: "*"`. |
| `NET_001` | HIGH | `aws_security_group`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | No ingress from `0.0.0.0/0` or `::/0` to TCP 22 (SSH) or 3389 (RDP), including port ranges that cover them. |
| `NET_002` | CRITICAL | same | No ingress from `0.0.0.0/0` or `::/0` on all protocols (`-1`) or the full port range. |
| `RDS_001` | HIGH | `aws_db_instance`, `aws_rds_cluster` | `storage_encrypted = true`. |
| `RDS_002` | CRITICAL | `aws_db_instance`, `aws_rds_cluster_instance` | `publicly_accessible` is not `true`. |
| `RDS_003` | MEDIUM | `aws_db_instance`, `aws_rds_cluster` | `deletion_protection = true` when the `Environment` tag is `prod` or `production`. |
| `EBS_001` | HIGH | `aws_ebs_volume`, `aws_instance` block devices, `aws_launch_template` | Volumes are encrypted. |
| `EKS_001` | HIGH | `aws_eks_cluster` | A public API endpoint must set `public_access_cidrs`, without `0.0.0.0/0`. |
| `TAG_001` | LOW | any resource with `tags_all` | `Owner`, `Environment` and `CostCenter` are present and non-empty, `default_tags` included. |

All findings are `deny`. Expired or malformed exceptions are reported as `warn`.

## Quickstart

### Locally

Requires [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) 0.70 and
[conftest](https://www.conftest.dev/install/) 0.56 (or Docker, see below).

```sh
cd path/to/your/stack
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

conftest test tfplan.json \
  --policy path/to/terraform-guardrails/policy \
  --data guardrails-exceptions.json   # optional
```

Try it on the bundled examples:

```sh
make all            # opa fmt/check/test, then conftest on both fixtures
make DOCKER=1 all   # same, using the pinned openpolicyagent/* images
```

### GitHub Action

The action plans the given directory, runs conftest and writes a findings table
to the job summary. Configure AWS credentials first, since `terraform plan` needs them.

```yaml
jobs:
  guardrails:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/terraform-plan
          aws-region: eu-west-1
      - uses: mohamedaminehamdi/terraform-guardrails@v0.1.0
        with:
          working-directory: infra/prod
          exceptions: infra/guardrails-exceptions.json
```

| Input | Default | Description |
| --- | --- | --- |
| `working-directory` | `.` | Terraform root module to init and plan. |
| `plan-json` | | Test an existing `terraform show -json` file instead of planning. |
| `exceptions` | | Exceptions file, relative to the workspace. |
| `policy` | bundled `policy/` | Use your own policy directory instead. |
| `fail-on-warn` | `false` | Also fail on expired or malformed exceptions. |
| `terraform-version` | `1.9.8` | Terraform to install when planning. |
| `conftest-version` | `0.56.0` | conftest to install (checksum-verified). |

Outputs: `result` (`pass` or `fail`) and `plan-json`. Linux runners only.

## Exceptions

Some findings are correct and still acceptable, for example `Resource: "*"` on
`ec2:Describe*`, which has no resource-level permissions. Waive them in a JSON
file passed with `--data` (or the `exceptions` input):

```json
{
  "exceptions": [
    {
      "rule": "IAM_002",
      "address": "aws_iam_role_policy.ci_describe",
      "reason": "ec2:DescribeInstances has no resource-level permissions.",
      "expires": "2025-03-31"
    }
  ]
}
```

- `rule` and `address` must match the finding exactly. The address is the one in
  the message, including module path and instance key
  (`module.app.aws_iam_role_policy.ci["eu"]`).
- `reason` is required, so every waiver explains itself in code review.
- `expires` (`YYYY-MM-DD`) is required. The waiver holds through the end of that
  day in UTC. After that the finding fails again and a warning names the expired
  exception, so waivers cannot quietly become permanent.
- An entry missing any field waives nothing and produces a warning.

Keep the file next to the stacks it covers and protect it with CODEOWNERS, so a
waiver gets the same review as the change it unblocks. The example file in
`examples/exceptions.json` uses a long expiry so the fixtures stay green; real
waivers should be measured in weeks.

## Writing a new rule

Rule packages live under `package rules.<name>` and add objects to a `findings`
set. `policy/main.rego` collects every `data.rules.*.findings`, applies
exceptions and formats the deny message, so rules never deal with either.

```rego
# policy/rules/kms.rego
package rules.kms

import rego.v1

import data.lib.terraform as tf

findings contains {
	"id": "KMS_001",
	"severity": "MEDIUM",
	"address": rc.address,
	"msg": "automatic key rotation is disabled",
	"fix": "set enable_key_rotation = true",
} if {
	some rc in tf.resources("aws_kms_key")
	not rc.change.after.enable_key_rotation == true
}
```

1. Use `tf.resources(type)`, which skips data sources and deletes. `policy/lib/terraform.rego`
   also has helpers for effective tags, prod detection and resolving references
   between resources (`tf.refers_to`).
2. Add `policy/rules/<name>_test.rego` with at least one passing and one failing
   case. `data.lib.mock` builds minimal plan inputs.
3. Trigger it in `examples/noncompliant/main.tf`, run `make fixtures` to
   regenerate the plan JSON (no AWS account needed), and add the ID to `RULES` in
   the `Makefile` and to the catalog above.

Policies use Rego v0 syntax with `import rego.v1`, so they run on OPA 0.6x/0.70
and are ready for OPA 1.0.

## Layout

```
policy/
  main.rego              # conftest entry point: findings -> deny/warn, exceptions
  lib/terraform.rego     # plan helpers (resources, tags, references)
  rules/*.rego           # one package per area, each with *_test.rego
examples/
  compliant/             # passes (with examples/exceptions.json)
  noncompliant/          # fails on every rule
  exceptions.json
action.yml               # composite GitHub Action
```

## Roadmap

- Report stale exceptions that no longer match any finding.
- Severity threshold, so `LOW` findings can warn instead of block.
- Option to gate only resources the plan changes, leaving `no-op` legacy alone.
- SARIF output for GitHub code scanning.
- More coverage: CloudTrail, KMS rotation, OpenSearch, ElastiCache, account-level S3 public access block.

## License

[MIT](LICENSE)
