# Helpers for reading `terraform show -json` plan output.
package lib.terraform

import rego.v1

# Managed resources that still exist after apply. Deletes (and `forget`) have a
# null "after" state, so there is nothing to evaluate.
managed contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	is_object(rc.change.after)
}

resources(type) := {rc | some rc in managed; rc.type == type}

# The address of the resource block in configuration, without instance keys:
# module.logs[0].aws_s3_bucket.this["a"] -> module.logs.aws_s3_bucket.this
config_address(rc) := concat(".", [regex.replace(rc.module_address, `\[[^\]]*\]`, ""), rc.type, rc.name]) if {
	rc.module_address
} else := concat(".", [rc.type, rc.name])

