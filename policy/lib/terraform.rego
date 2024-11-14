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

# Every resource block in configuration (including nested modules), keyed by
# config address. References inside a module are module-relative, so keep the
# module prefix around to resolve them.
config_resources[address] := {"prefix": prefix, "expressions": object.get(r, "expressions", {})} if {
	walk(input.configuration.root_module, [path, r])
	count(path) > 1
	path[count(path) - 2] == "resources"
	prefix := concat("", [sprintf("module.%s.", [path[i + 1]]) | some i, key in path; key == "module_calls"])
	address := concat("", [prefix, r.address])
}

# Config addresses that attribute `attr` of rc refers to, e.g.
# {"aws_s3_bucket.assets.id", "aws_s3_bucket.assets"}.
references(rc, attr) := {ref |
	cfg := config_resources[config_address(rc)]
	some r in cfg.expressions[attr].references
	ref := concat("", [cfg.prefix, r])
}

