# EBS encryption for standalone volumes, instance block devices and launch
# templates (EKS managed node groups). Volumes left entirely to the AMI default
# are unknown at plan time and not evaluated; turn on
# aws_ebs_encryption_by_default for those.
package rules.ebs

import rego.v1

import data.lib.terraform as tf

fix := "set encrypted = true (and kms_key_id for a customer-managed key)"

findings contains {
	"id": "EBS_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": "volume is not encrypted",
	"fix": fix,
} if {
	some rc in tf.resources("aws_ebs_volume")
	not rc.change.after.encrypted == true
}

findings contains {
	"id": "EBS_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": sprintf("%s is not encrypted", [device]),
	"fix": fix,
} if {
	some rc in tf.resources("aws_instance")
	some block in ["root_block_device", "ebs_block_device"]
	some d in rc.change.after[block]
	not d.encrypted == true
	device := object.get(d, "device_name", block)
}

# Launch templates take encrypted as a string: "true", "false" or "" (unset).
findings contains {
	"id": "EBS_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": sprintf("block device %s is not encrypted", [m.device_name]),
	"fix": `set ebs { encrypted = "true" } in block_device_mappings`,
} if {
	some rc in tf.resources("aws_launch_template")
	some m in rc.change.after.block_device_mappings
	some ebs in m.ebs
	not ebs.encrypted == "true"
}
