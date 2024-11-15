# Input builders shared by the unit tests.
package lib.mock

import rego.v1

# A resource_changes entry being created in the root module.
resource(type, name, after) := {
	"address": concat(".", [type, name]),
	"mode": "managed",
	"type": type,
	"name": name,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

plan(resources) := {"resource_changes": resources}

fired(findings, id, address) if {
	some f in findings
	f.id == id
	f.address == address
}
