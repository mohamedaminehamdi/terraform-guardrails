# RDS encryption, exposure and deletion protection.
package rules.rds

import rego.v1

import data.lib.terraform as tf

# storage_encrypted must be explicitly true; unset means unencrypted on
# aws_db_instance and "unknown" on clusters, neither of which we can accept.
findings contains {
	"id": "RDS_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": "storage is not encrypted",
	"fix": "set storage_encrypted = true (encryption cannot be added later without a snapshot restore)",
} if {
	some type in {"aws_db_instance", "aws_rds_cluster"}
	some rc in tf.resources(type)
	not rc.change.after.storage_encrypted == true
}

findings contains {
	"id": "RDS_002",
	"severity": "CRITICAL",
	"address": rc.address,
	"msg": "database is publicly accessible",
	"fix": "set publicly_accessible = false and reach the database through private subnets",
} if {
	some type in {"aws_db_instance", "aws_rds_cluster_instance"}
	some rc in tf.resources(type)
	rc.change.after.publicly_accessible == true
}

findings contains {
	"id": "RDS_003",
	"severity": "MEDIUM",
	"address": rc.address,
	"msg": "production database has deletion protection disabled",
	"fix": "set deletion_protection = true",
} if {
	some type in {"aws_db_instance", "aws_rds_cluster"}
	some rc in tf.resources(type)
	tf.is_prod(rc)
	not rc.change.after.deletion_protection == true
}
