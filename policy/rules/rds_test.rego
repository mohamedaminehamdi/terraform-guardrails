package rules.rds_test

import rego.v1

import data.lib.mock
import data.rules.rds

good := {
	"storage_encrypted": true,
	"publicly_accessible": false,
	"deletion_protection": true,
	"tags_all": {"Environment": "prod"},
}

db(overrides) := mock.resource("aws_db_instance", "db", object.union(good, overrides))

test_compliant_instance_passes if {
	count(rds.findings) == 0 with input as mock.plan([db({})])
}

test_unencrypted_instance_fails if {
	mock.fired(rds.findings, "RDS_001", "aws_db_instance.db") with input as mock.plan([db({"storage_encrypted": false})])
}

# Unset storage_encrypted on a cluster is unknown at plan time: not good enough.
test_cluster_without_explicit_encryption_fails if {
	cluster := mock.resource("aws_rds_cluster", "c", {"deletion_protection": true})
	mock.fired(rds.findings, "RDS_001", "aws_rds_cluster.c") with input as mock.plan([cluster])
}

test_public_instance_fails if {
	mock.fired(rds.findings, "RDS_002", "aws_db_instance.db") with input as mock.plan([db({"publicly_accessible": true})])
}

test_public_cluster_instance_fails if {
	member := mock.resource("aws_rds_cluster_instance", "m", {"publicly_accessible": true})
	mock.fired(rds.findings, "RDS_002", "aws_rds_cluster_instance.m") with input as mock.plan([member])
}

test_prod_without_deletion_protection_fails if {
	mock.fired(rds.findings, "RDS_003", "aws_db_instance.db") with input as mock.plan([db({"deletion_protection": null})])
}

test_non_prod_without_deletion_protection_passes if {
	dev := db({"deletion_protection": false, "tags_all": {"Environment": "dev"}})
	count(rds.findings) == 0 with input as mock.plan([dev])
}
