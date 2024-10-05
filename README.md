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

