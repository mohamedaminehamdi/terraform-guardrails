package rules.iam_test

import rego.v1

import data.lib.mock
import data.rules.iam

policy(type, statements) := mock.resource(type, "p", {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

ids(findings) := {f.id | some f in findings}

test_scoped_policy_passes if {
	p := policy("aws_iam_policy", [
		{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::example-bucket/*"},
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::123456789012:role/app"},
	])
	count(iam.findings) == 0 with input as mock.plan([p])
}

test_wildcard_action_fails if {
	p := policy("aws_iam_policy", [{"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example-bucket"}])
	ids(iam.findings) == {"IAM_001"} with input as mock.plan([p])
}

test_wildcard_resource_fails if {
	p := policy("aws_iam_role_policy", [{"Effect": "Allow", "Action": ["ec2:DescribeInstances"], "Resource": ["*"]}])
	ids(iam.findings) == {"IAM_002"} with input as mock.plan([p])
}

test_passrole_on_any_role_fails if {
	p := policy("aws_iam_user_policy", [{"Effect": "Allow", "Action": ["ecs:RunTask", "iam:PassRole"], "Resource": "*"}])
	mock.fired(iam.findings, "IAM_003", "aws_iam_user_policy.p") with input as mock.plan([p])
}

test_passrole_via_action_wildcard_fails if {
	every action in ["IAM:*", "iam:Pass*", "iam:PassRol?"] {
		p := policy("aws_iam_group_policy", [{"Effect": "Allow", "Action": action, "Resource": "*"}])
		mock.fired(iam.findings, "IAM_003", "aws_iam_group_policy.p") with input as mock.plan([p])
	}
}

test_other_iam_actions_are_not_passrole if {
	p := policy("aws_iam_policy", [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": "*"}])
	not mock.fired(iam.findings, "IAM_003", "aws_iam_policy.p") with input as mock.plan([p])
}

test_role_inline_policy_fails if {
	statement := {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
	role := mock.resource("aws_iam_role", "app", {"inline_policy": [{"name": "admin", "policy": json.marshal(statement)}]})
	mock.fired(iam.findings, "IAM_001", "aws_iam_role.app") with input as mock.plan([role])
}

test_deny_statements_are_ignored if {
	p := policy("aws_iam_policy", [{"Effect": "Deny", "Action": "*", "Resource": "*"}])
	count(iam.findings) == 0 with input as mock.plan([p])
}

test_unknown_policy_is_skipped if {
	p := mock.resource("aws_iam_policy", "p", {})
	count(iam.findings) == 0 with input as mock.plan([p])
}
