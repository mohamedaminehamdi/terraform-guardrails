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

