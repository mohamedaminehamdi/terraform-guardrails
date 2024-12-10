# Security group ingress open to the whole internet.
package rules.network

import rego.v1

import data.lib.terraform as tf

admin_ports := {22: "SSH", 3389: "RDP"}

# Ingress rules from the three ways Terraform can express them. Each "rule" is
# the raw attribute object; the attribute names differ per resource type.
ingress contains {"address": rc.address, "rule": r} if {
	some rc in tf.resources("aws_security_group")
	some r in rc.change.after.ingress
}

ingress contains {"address": rc.address, "rule": rc.change.after} if {
	some rc in tf.resources("aws_security_group_rule")
	rc.change.after.type == "ingress"
}

