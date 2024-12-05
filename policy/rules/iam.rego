# Wildcards in IAM identity policies (managed and inline).
package rules.iam

import rego.v1

import data.lib.terraform as tf

policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

# Parsed policy documents with the address that owns them. Documents that are
# unknown at plan time are absent from "after" and skipped.
documents contains {"address": rc.address, "doc": json.unmarshal(rc.change.after.policy)} if {
	some type in policy_types
	some rc in tf.resources(type)
}

documents contains {"address": rc.address, "doc": json.unmarshal(p.policy)} if {
	some rc in tf.resources("aws_iam_role")
	some p in rc.change.after.inline_policy
}

allow_statements contains {"address": d.address, "statement": s} if {
	some d in documents
	some s in tf.as_array(d.doc.Statement)
	s.Effect == "Allow"
}

