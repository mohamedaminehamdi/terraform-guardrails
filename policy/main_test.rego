package main_test

import rego.v1

import data.lib.mock
import data.main

# One unencrypted volume gives exactly one finding (EBS_001) to work with.
plan := mock.plan([mock.resource("aws_ebs_volume", "data", {"encrypted": false})])

msg := "[EBS_001/HIGH] aws_ebs_volume.data: volume is not encrypted. Fix: set encrypted = true (and kms_key_id for a customer-managed key)."

exception(overrides) := object.union(
	{"rule": "EBS_001", "address": "aws_ebs_volume.data", "reason": "migrating to encrypted volume", "expires": "2025-01-31"},
	overrides,
)

# 2025-01-15T00:00:00Z
mid_january := 1736899200000000000

