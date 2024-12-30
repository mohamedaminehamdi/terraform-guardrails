# Required cost-allocation and ownership tags.
package rules.tagging

import rego.v1

import data.lib.terraform as tf

# Edit to match your tagging standard.
required_tags := {"Owner", "Environment", "CostCenter"}

# Checked against tags_all, so provider default_tags count.
findings contains {
	"id": "TAG_001",
	"severity": "LOW",
	"address": rc.address,
	"msg": sprintf("missing required tags: %s", [concat(", ", sort(missing))]),
	"fix": "add them to the provider default_tags block or to the resource's tags",
} if {
	some rc in tf.managed
	tf.taggable(rc)
	tags := tf.tags(rc)
	missing := {t | some t in required_tags; not present(tags, t)}
	count(missing) > 0
}

present(tags, key) if trim_space(tags[key]) != ""
