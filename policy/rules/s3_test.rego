package rules.s3_test

import rego.v1

import data.lib.mock
import data.rules.s3

all_on := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

bucket := mock.resource("aws_s3_bucket", "logs", {"bucket": "example-logs"})

pab := mock.resource("aws_s3_bucket_public_access_block", "logs", object.union(all_on, {"bucket": "example-logs"}))

sse := mock.resource("aws_s3_bucket_server_side_encryption_configuration", "logs", {
	"bucket": "example-logs",
	"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}],
})

test_compliant_bucket_passes if {
	private_acl := mock.resource("aws_s3_bucket_acl", "logs", {"bucket": "example-logs", "acl": "private"})
	count(s3.findings) == 0 with input as mock.plan([bucket, pab, sse, private_acl])
}

# --- S3_001 -------------------------------------------------------------------

test_public_canned_acl_fails if {
	acl := mock.resource("aws_s3_bucket_acl", "logs", {"bucket": "example-logs", "acl": "public-read"})
	mock.fired(s3.findings, "S3_001", "aws_s3_bucket_acl.logs") with input as mock.plan([bucket, pab, sse, acl])
}

test_legacy_inline_acl_fails if {
	legacy := mock.resource("aws_s3_bucket", "logs", {"bucket": "example-logs", "acl": "public-read-write"})
	mock.fired(s3.findings, "S3_001", "aws_s3_bucket.logs") with input as mock.plan([legacy, pab, sse])
}

test_public_grant_fails if {
	acl := mock.resource("aws_s3_bucket_acl", "logs", {"access_control_policy": [{"grant": [{
		"permission": "READ",
		"grantee": [{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}],
	}]}]})
	mock.fired(s3.findings, "S3_001", "aws_s3_bucket_acl.logs") with input as mock.plan([acl])
}

# --- S3_002 -------------------------------------------------------------------

