# S3 bucket exposure and encryption.
package rules.s3

import rego.v1

import data.lib.terraform as tf

public_canned_acls := {"public-read", "public-read-write", "authenticated-read"}

public_grantees := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

pab_flags := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

# S3_001: canned ACL on the bucket (legacy inline argument) or aws_s3_bucket_acl.
findings contains {
	"id": "S3_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": sprintf("ACL %q makes the bucket public", [rc.change.after.acl]),
	"fix": `remove the ACL or set acl = "private"; prefer object_ownership = "BucketOwnerEnforced"`,
} if {
	some type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	some rc in tf.resources(type)
	rc.change.after.acl in public_canned_acls
}

# S3_001: explicit grant to AllUsers / AuthenticatedUsers.
findings contains {
	"id": "S3_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": sprintf("ACL grants %s to %s", [grant.permission, grantee.uri]),
	"fix": "remove the grant from access_control_policy",
} if {
	some rc in tf.resources("aws_s3_bucket_acl")
	some policy in rc.change.after.access_control_policy
	some grant in policy.grant
	some grantee in grant.grantee
	grantee.uri in public_grantees
}

# S3_002: a public access block that leaves any of the four flags off.
findings contains {
	"id": "S3_002",
	"severity": "HIGH",
	"address": rc.address,
	"msg": sprintf("public access block does not enable %s", [concat(", ", off)]),
	"fix": "set all four of block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets to true",
} if {
	some rc in tf.resources("aws_s3_bucket_public_access_block")
	off := [flag | some flag in pab_flags; not rc.change.after[flag] == true]
	count(off) > 0
}

# S3_002: a bucket with no public access block at all.
findings contains {
	"id": "S3_002",
	"severity": "HIGH",
	"address": bucket.address,
	"msg": "bucket has no aws_s3_bucket_public_access_block",
	"fix": "add an aws_s3_bucket_public_access_block for this bucket with all four flags set to true",
} if {
	some bucket in tf.resources("aws_s3_bucket")
	not attached(bucket, "aws_s3_bucket_public_access_block")
}

# S3_003: no default server-side encryption declared.
findings contains {
	"id": "S3_003",
	"severity": "MEDIUM",
	"address": bucket.address,
	"msg": "bucket has no server-side encryption configuration",
	"fix": `add an aws_s3_bucket_server_side_encryption_configuration with sse_algorithm "aws:kms" (or "AES256")`,
} if {
	some bucket in tf.resources("aws_s3_bucket")
	not attached(bucket, "aws_s3_bucket_server_side_encryption_configuration")
	not inline_sse(bucket)
}

