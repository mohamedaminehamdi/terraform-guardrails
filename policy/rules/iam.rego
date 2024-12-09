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

findings contains {
	"id": "IAM_001",
	"severity": "CRITICAL",
	"address": a.address,
	"msg": sprintf(`%s allows Action "*"`, [label(a.statement)]),
	"fix": "list only the actions the workload calls",
} if {
	some a in allow_statements
	"*" in tf.as_array(a.statement.Action)
}

findings contains {
	"id": "IAM_002",
	"severity": "MEDIUM",
	"address": a.address,
	"msg": sprintf(`%s allows Resource "*"`, [label(a.statement)]),
	"fix": "scope Resource to specific ARNs, or add an exception if the actions have no resource-level permissions",
} if {
	some a in allow_statements
	"*" in tf.as_array(a.statement.Resource)
}

findings contains {
	"id": "IAM_003",
	"severity": "CRITICAL",
	"address": a.address,
	"msg": sprintf(`%s allows iam:PassRole on Resource "*"`, [label(a.statement)]),
	"fix": "restrict iam:PassRole to the role ARNs the workload hands to services (and add an iam:PassedToService condition)",
} if {
	some a in allow_statements
	passes_role(a.statement)
	"*" in tf.as_array(a.statement.Resource)
}

# Matches "iam:PassRole" itself and wildcards that cover it ("iam:*", "iam:Pass*", "*").
# IAM action names are case-insensitive.
passes_role(s) if {
	some action in tf.as_array(s.Action)
	glob.match(lower(action), [], "iam:passrole")
}

label(s) := sprintf("statement %q", [s.Sid]) if {
	is_string(s.Sid)
	s.Sid != ""
} else := "a statement"
