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

