# Entry point for conftest (default namespace "main").
#
# Rule packages live under data.rules.* and emit `findings`: objects with
# id, severity, address, msg and fix. This package collects them, drops the
# ones waived by an active exception and renders the rest as deny messages.
package main

import rego.v1

findings contains f if {
	some pkg
	some f in data.rules[pkg].findings
}

deny contains msg if {
	some f in findings
	not waived(f)
	msg := sprintf("[%s/%s] %s: %s. Fix: %s.", [f.id, f.severity, f.address, f.msg, f.fix])
}

# Expired or malformed exceptions waive nothing. Say so, but only for expired
# ones that match a finding in this plan: one exceptions file is usually shared
# by many stacks.
warn contains msg if {
	some e in exceptions
	valid(e)
	not active(e)
	some f in findings
	e.rule == f.id
	e.address == f.address
	msg := sprintf("exception for %s on %s expired on %s and no longer applies; fix the finding or renew the exception", [e.rule, e.address, e.expires])
}

warn contains msg if {
	some e in exceptions
	not valid(e)
	msg := sprintf("ignoring malformed exception %v; each needs rule, address, a non-empty reason and expires (YYYY-MM-DD)", [e])
}

# --- Exceptions ---------------------------------------------------------------
# Loaded with `conftest --data exceptions.json`, shaped as
#   {"exceptions": [{"rule": "IAM_002", "address": "aws_iam_role_policy.ci",
#                    "reason": "...", "expires": "2025-06-30"}]}

default exceptions := []

exceptions := data.exceptions

waived(f) if {
	some e in exceptions
	active(e)
	e.rule == f.id
	e.address == f.address
}

valid(e) if {
	is_string(e.rule)
	is_string(e.address)
	trim_space(e.reason) != ""
	expires_ns(e)
}

# An exception is good through the end of its expiry day (UTC).
active(e) if {
	valid(e)
	time.now_ns() < expires_ns(e)
}

expires_ns(e) := time.add_date(time.parse_ns("2006-01-02", e.expires), 0, 0, 1)
