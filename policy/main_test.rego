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

test_deny_names_rule_address_and_fix if {
	main.deny == {msg} with input as plan
}

test_active_exception_waives_finding if {
	result := main.deny with input as plan
		with data.exceptions as [exception({})]
		with time.now_ns as mid_january
	count(result) == 0
}

test_exception_for_other_address_does_not_waive if {
	main.deny == {msg} with input as plan
		with data.exceptions as [exception({"address": "aws_ebs_volume.other"})]
		with time.now_ns as mid_january
}

test_exception_holds_through_expiry_day if {
	last_second := time.parse_ns("2006-01-02", "2025-02-01") - 1000000000
	count(main.deny) == 0 with input as plan
		with data.exceptions as [exception({})]
		with time.now_ns as last_second
}

test_expired_exception_does_not_waive_and_warns if {
	main.deny == {msg} with input as plan
		with data.exceptions as [exception({"expires": "2025-01-14"})]
		with time.now_ns as mid_january

	warnings := main.warn with input as plan
		with data.exceptions as [exception({"expires": "2025-01-14"})]
		with time.now_ns as mid_january
	some w in warnings
	contains(w, "expired on 2025-01-14")
}

test_expired_exception_for_absent_resource_is_quiet if {
	count(main.warn) == 0 with input as plan
		with data.exceptions as [exception({"address": "aws_ebs_volume.gone", "expires": "2024-01-01"})]
		with time.now_ns as mid_january
}

test_malformed_exception_warns_and_waives_nothing if {
	bad := [
		exception({"reason": ""}),
		exception({"expires": "next month"}),
		object.remove(exception({}), ["rule"]),
	]
	main.deny == {msg} with input as plan
		with data.exceptions as bad
		with time.now_ns as mid_january
	count(main.warn) == 3 with input as plan
		with data.exceptions as bad
		with time.now_ns as mid_january
}
