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

# True when attribute `attr` of rc points at the resource block of target.
# Plan values for new resources are mostly unknown, so this has to go through
# configuration references rather than comparing IDs.
refers_to(rc, attr, target) if {
	addr := config_address(target)
	some ref in references(rc, attr)
	ref_matches(ref, addr)
}

ref_matches(ref, addr) if ref == addr

ref_matches(ref, addr) if startswith(ref, concat("", [addr, "."]))

ref_matches(ref, addr) if startswith(ref, concat("", [addr, "["]))

# A resource is taggable when the provider computes tags_all for it.
taggable(rc) if "tags_all" in object.keys(rc.change.after)

taggable(rc) if rc.change.after_unknown.tags_all

# Effective tags (provider default_tags merged with resource tags). tags_all is
# known at plan time unless a tag value is itself unknown.
# ponytail: when tags_all is unknown we fall back to resource tags, which
# misses default_tags; parse provider_config if that ever bites.
tags(rc) := rc.change.after.tags_all if {
	is_object(rc.change.after.tags_all)
} else := rc.change.after.tags if {
	is_object(rc.change.after.tags)
} else := {}

is_prod(rc) if lower(object.get(tags(rc), "Environment", "")) in {"prod", "production"}

# Wrap a scalar in an array; IAM and friends accept both forms.
as_array(x) := x if is_array(x)

else := [x]
